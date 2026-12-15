// SPDX-License-Identifier: MPL-2.0
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#![forbid(unsafe_code)]

//! QEMU D-Bus chardev discovery and zero-copy descriptor handover for `usbredir`.
//!
//! `GetManagedObjects` finds chardevs named `org.qemu.usbredir`. Registering one
//! passes the peer end of a Unix socket pair to QEMU and leaves the local end
//! ready for the SPICE `usbredir` session, without a QEMU patch or an intermediate
//! socket server.

use std::collections::HashMap;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::time::Duration;

use log::{debug, info, warn};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::sleep;
use zbus::{Connection, OwnedObjectPath, OwnedVariant};

use crate::usbredir::{UsbRole, UsbRoleHandles, serve_stream};

/// Object-manager root for QEMU's display objects.
pub const DISPLAY_ROOT_PATH: &str = "/org/qemu/Display1";
/// QEMU chardev object interface.
pub const CHARDEV_INTERFACE: &str = "org.qemu.Display1.Chardev";
/// Chardev name QEMU assigns to `usb-redir` frontends.
pub const USBREDIR_CHARDEV_NAME: &str = "org.qemu.usbredir";
const OBJECT_MANAGER_INTERFACE: &str = "org.freedesktop.DBus.ObjectManager";
const CHARDEV_PATH_PREFIX: &str = "/org/qemu/Display1/Chardev_";
const RETRY_INTERVAL: Duration = Duration::from_millis(500);

type ManagedObjects = HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedVariant>>>;

/// One discovered QEMU `org.qemu.usbredir` chardev.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbredirChardev {
    /// Suffix of `/org/qemu/Display1/Chardev_<id>`.
    pub id: String,
    /// Full D-Bus object path.
    pub path: String,
    /// Value of `org.qemu.Display1.Chardev.Name`.
    pub name: String,
    /// Optional frontend-open property reported by QEMU.
    pub fe_opened: Option<bool>,
    /// Optional frontend owner reported by QEMU.
    pub owner: Option<String>,
}

/// Discovers QEMU's named `usbredir` chardevs in lexical ID order.
///
/// # Errors
///
/// Returns an error if the peer has no object manager, the reply is malformed,
/// or the method cannot be called. Callers supporting older peers may treat
/// this as an empty capability set.
pub async fn discover_usbredir_chardevs(
    control: &Connection,
    destination: Option<&str>,
) -> Result<Vec<UsbredirChardev>, String> {
    let reply = control
        .call_method(
            destination,
            DISPLAY_ROOT_PATH,
            Some(OBJECT_MANAGER_INTERFACE),
            "GetManagedObjects",
            &(),
        )
        .await
        .map_err(|error| format!("GetManagedObjects for QEMU chardevs: {error}"))?;
    let objects: ManagedObjects = reply
        .body()
        .deserialize()
        .map_err(|error| format!("decode QEMU managed objects: {error}"))?;
    let mut chardevs = Vec::new();
    for (path, interfaces) in objects {
        let path_string = path.to_string();
        let Some(id) = path_string.strip_prefix(CHARDEV_PATH_PREFIX) else {
            continue;
        };
        if id.is_empty() || id.contains('/') {
            continue;
        }
        let Some(properties) = interfaces.get(CHARDEV_INTERFACE) else {
            continue;
        };
        let name = properties
            .get("Name")
            .cloned()
            .and_then(|value| String::try_from(value).ok());
        if name.as_deref() != Some(USBREDIR_CHARDEV_NAME) {
            continue;
        }
        let fe_opened = properties
            .get("FEOpened")
            .cloned()
            .and_then(|value| bool::try_from(value).ok());
        let owner = properties
            .get("Owner")
            .cloned()
            .and_then(|value| String::try_from(value).ok());
        chardevs.push(UsbredirChardev {
            id: id.to_owned(),
            path: path_string,
            name: name.unwrap_or_default(),
            fe_opened,
            owner,
        });
    }
    chardevs.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(chardevs)
}

/// Resolves one role per chardev using explicit, keyword, and ordered tiers.
///
/// Explicit IDs not present in `chardevs` produce a warning. Unmatched chardevs
/// receive each still-unused fallback role in HID, gamepad, webcam order; any
/// remaining chardevs are left unused.
pub fn resolve_usbredir_roles(
    chardevs: &[UsbredirChardev],
    explicit_map: &[(String, UsbRole)],
) -> Vec<(UsbredirChardev, UsbRole)> {
    let mut sorted = chardevs.to_vec();
    sorted.sort_by(|left, right| left.id.cmp(&right.id));
    for (id, _) in explicit_map {
        if !sorted.iter().any(|chardev| chardev.id == *id) {
            warn!(
                target: "usbredir",
                "explicit usbredir chardev {id:?} was not discovered"
            );
        }
    }

    let mut assignments: Vec<(UsbredirChardev, Option<UsbRole>)> = sorted
        .into_iter()
        .map(|chardev| {
            let explicit = explicit_map
                .iter()
                .find(|(id, _)| *id == chardev.id)
                .map(|(_, role)| *role);
            (chardev, explicit)
        })
        .collect();
    for (chardev, role) in &mut assignments {
        if role.is_none() {
            *role = keyword_role(&chardev.id);
        }
    }

    let mut used: Vec<UsbRole> = assignments.iter().filter_map(|(_, role)| *role).collect();
    for (chardev, role) in &mut assignments {
        if role.is_some() {
            continue;
        }
        if let Some(fallback) = [UsbRole::HidComposite, UsbRole::Gamepad, UsbRole::Webcam]
            .into_iter()
            .find(|candidate| !used.contains(candidate))
        {
            *role = Some(fallback);
            used.push(fallback);
        } else {
            debug!(
                target: "usbredir",
                "leaving usbredir chardev {:?} unassigned: all fallback roles are in use",
                chardev.id
            );
        }
    }
    assignments
        .into_iter()
        .filter_map(|(chardev, role)| role.map(|role| (chardev, role)))
        .collect()
}

fn keyword_role(id: &str) -> Option<UsbRole> {
    let id = id.to_ascii_lowercase();
    for (keywords, role) in [
        (&["hid", "input"][..], UsbRole::HidComposite),
        (&["gamepad", "ds4", "pad"][..], UsbRole::Gamepad),
        (&["webcam", "cam", "uvc"][..], UsbRole::Webcam),
        (&["kbd", "keyboard"][..], UsbRole::Keyboard),
        (&["tab", "tablet"][..], UsbRole::Tablet),
        (&["mouse"][..], UsbRole::Mouse),
    ] {
        if keywords.iter().any(|keyword| id.contains(keyword)) {
            return Some(role);
        }
    }
    None
}

/// Registers a Unix stream with `org.qemu.Display1.Chardev.Register`.
///
/// The peer descriptor is dropped after the method returns; the retained local
/// descriptor is switched to nonblocking mode and adopted by Tokio.
pub async fn register_chardev(
    control: &Connection,
    destination: Option<&str>,
    path: &str,
) -> Result<UnixStream, String> {
    let (local, peer) = StdUnixStream::pair()
        .map_err(|error| format!("create usbredir chardev socket pair: {error}"))?;
    let fd = zbus::Fd::from(&peer);
    control
        .call_method(destination, path, Some(CHARDEV_INTERFACE), "Register", &fd)
        .await
        .map_err(|error| format!("register QEMU chardev {path}: {error}"))?;
    drop(fd);
    drop(peer);
    local
        .set_nonblocking(true)
        .map_err(|error| format!("set usbredir chardev nonblocking: {error}"))?;
    UnixStream::from_std(local).map_err(|error| format!("adopt usbredir chardev stream: {error}"))
}

/// Runs and re-registers one D-Bus `usbredir` session until shutdown or disconnect.
///
/// A cleanly closed session is retried after 500 ms while the control connection
/// remains open. Both the retry delay and registration are interruptible.
pub async fn run_chardev_bridge(
    control: Connection,
    destination: Option<String>,
    chardev: UsbredirChardev,
    role: UsbRole,
    handles: UsbRoleHandles,
    mut shutdown: watch::Receiver<bool>,
) {
    while !*shutdown.borrow() {
        let registered = tokio::select! {
            result = register_chardev(&control, destination.as_deref(), &chardev.path) => result,
            _ = control.closed() => return,
            result = shutdown.changed() => {
                if result.is_err() || *shutdown.borrow() {
                    return;
                }
                continue;
            }
        };
        match registered {
            Ok(stream) => {
                info!(
                    target: "usbredir",
                    "QEMU chardev {:?} registered as {}",
                    chardev.id,
                    role.as_str()
                );
                if let Err(error) =
                    serve_stream(stream, role, handles.clone(), shutdown.clone()).await
                {
                    debug!(
                        target: "usbredir",
                        "QEMU chardev {:?} session ended: {error}",
                        chardev.id
                    );
                }
            }
            Err(error) => {
                debug!(
                    target: "usbredir",
                    "QEMU chardev {:?} registration failed: {error}",
                    chardev.id
                );
            }
        }
        if *shutdown.borrow() {
            return;
        }
        tokio::select! {
            () = sleep(RETRY_INTERVAL) => {}
            _ = control.closed() => return,
            result = shutdown.changed() => {
                if result.is_err() || *shutdown.borrow() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chardev(id: &str) -> UsbredirChardev {
        UsbredirChardev {
            id: id.to_owned(),
            path: format!("{CHARDEV_PATH_PREFIX}{id}"),
            name: USBREDIR_CHARDEV_NAME.to_owned(),
            fe_opened: Some(true),
            owner: Some("usb-redir".to_owned()),
        }
    }

    #[test]
    fn explicit_roles_override_keywords_and_output_is_lexically_sorted() {
        let resolved = resolve_usbredir_roles(
            &[chardev("z_camera"), chardev("a_custom"), chardev("m_hid")],
            &[
                ("a_custom".to_owned(), UsbRole::Gamepad),
                ("missing".to_owned(), UsbRole::Mouse),
            ],
        );
        let actual: Vec<(&str, UsbRole)> = resolved
            .iter()
            .map(|(chardev, role)| (chardev.id.as_str(), *role))
            .collect();
        assert_eq!(
            actual,
            vec![
                ("a_custom", UsbRole::Gamepad),
                ("m_hid", UsbRole::HidComposite),
                ("z_camera", UsbRole::Webcam),
            ]
        );
    }

    #[test]
    fn every_case_insensitive_keyword_selects_its_documented_role() {
        let resolved = resolve_usbredir_roles(
            &[
                chardev("USB_INPUT"),
                chardev("USB_DS4"),
                chardev("USB_UVC"),
                chardev("USB_KBD"),
                chardev("USB_TABLET"),
                chardev("USB_MOUSE"),
            ],
            &[],
        );
        let roles: Vec<UsbRole> = resolved.into_iter().map(|(_, role)| role).collect();
        assert_eq!(
            roles,
            vec![
                UsbRole::Gamepad,
                UsbRole::HidComposite,
                UsbRole::Keyboard,
                UsbRole::Mouse,
                UsbRole::Tablet,
                UsbRole::Webcam,
            ]
        );
    }

    #[test]
    fn ordered_fallback_skips_assigned_roles_and_excess_chardevs() {
        let resolved = resolve_usbredir_roles(
            &[
                chardev("z"),
                chardev("a"),
                chardev("extra"),
                chardev("middle"),
            ],
            &[("a".to_owned(), UsbRole::Webcam)],
        );
        let actual: Vec<(&str, UsbRole)> = resolved
            .iter()
            .map(|(chardev, role)| (chardev.id.as_str(), *role))
            .collect();
        assert_eq!(
            actual,
            vec![
                ("a", UsbRole::Webcam),
                ("extra", UsbRole::HidComposite),
                ("middle", UsbRole::Gamepad),
            ]
        );
    }
}
