// SPDX-License-Identifier: MPL-2.0
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
#![forbid(unsafe_code)]

//! Pure-Rust host-side SPICE `usbredir` engine exposing virtual USB devices to
//! QEMU's `usb-redir` device (`hw/usb/redirect.c`) over a Unix chardev stream.
//!
//! The stream comes from `org.qemu.Display1.Chardev.Register` or a QEMU socket
//! server. This process is the `usbredir` **usb-host** peer and reconnects with
//! backoff until shutdown:
//!
//! ```text
//! -device qemu-xhci,id=xhci
//! -chardev dbus,id=usbredir0,name=org.qemu.usbredir
//! -device usb-redir,chardev=usbredir0,bus=xhci.0
//! ```
//!
//! # Wire protocol (`usbredirproto.h`, protocol version 0.7+)
//!
//! Every packet starts with a little-endian `usb_redir_header`:
//! `type: u32, length: u32, id: u32|u64`. The `id` is 32-bit (12-byte header)
//! until **both** peers advertised `usb_redir_cap_64bits_ids` in their `hello`,
//! after which every packet uses the 16-byte header. `hello` itself is therefore
//! always sent and parsed with the 12-byte header; its payload is
//! `version: [u8; 64]` followed by `caps: [u32; USB_REDIR_CAPS_SIZE = 1]` (68
//! bytes).
//!
//! Capability bit positions (verified against `usbredirproto.h`, whose enum
//! starts with `usb_redir_cap_bulk_streams = 0`): `connect_device_version` = 1,
//! `filter` = 2, `device_disconnect_ack` = 3, `ep_info_max_packet_size` = 4,
//! `64bits_ids` = 5, `32bits_bulk_length` = 6. QEMU's xHCI attach path
//! (`usbredir_do_attach`) rejects a host lacking bits 4, 5 and 6, so all three
//! are advertised.
//!
//! After `hello`, the host announces the device with `interface_info`,
//! `ep_info` (with per-endpoint `max_packet_size`) and `device_connect` (with
//! `device_version_bcd`), mirroring `usbredirhost`. QEMU then forwards guest
//! control transfers as `control_packet`s, interrupt IN polling as
//! `start_interrupt_receiving`, interrupt OUT as `interrupt_packet`s and bulk
//! IN reads as data-less `bulk_packet` requests that the host completes later.
//!
//! # Devices ([`UsbRole`])
//!
//! * `gamepad` — Sony DualShock 4 v2 (`054C:09CC`, full speed, single HID
//!   interface, EP `0x84` IN / `0x03` OUT, 64-byte input report `0x01`,
//!   32-byte output report `0x05`, feature reports `0x02`/`0x05`/`0x12`/`0xA3`).
//!   The real pad also exposes USB-audio interfaces; they are omitted (Linux
//!   `hid-playstation`, SDL/Steam and macOS `GCController` only use the HID
//!   interface).
//! * `mouse` — boot-compatible 5-button relative mouse (`1D6B:0106`) with
//!   16-bit signed `X`/`Y`, vertical wheel and horizontal AC Pan.
//! * `keyboard` / `tablet` — dedicated 1000 Hz boot keyboard and absolute tablet.
//! * `hid` / `hid-composite` — high-speed 1000 Hz keyboard, absolute tablet, and
//!   relative mouse (`1D6B:0109`) on one chardev, selected independently by
//!   `--usbredir-map` or `--usbredir-socket` with pre-boot D-Bus fallback.
//! * `webcam` — UVC 1.1 MJPEG camera (`1D6B:0107`, high speed, bulk streaming
//!   EP `0x81`, `640x480` and `1280x720` @ 30 fps).
//!
//! A session can run over a descriptor registered with QEMU's D-Bus chardev
//! interface or over a Unix socket. [`UsbRoleHandles`] shares the device state
//! with the Selkies input, gamepad, and webcam adapters.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use log::{debug, info, warn};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout};

const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_ABS: u16 = 0x03;
const SYN_REPORT: u16 = 0;
const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const ABS_Z: u16 = 0x02;
const ABS_RX: u16 = 0x03;
const ABS_RY: u16 = 0x04;
const ABS_RZ: u16 = 0x05;
const ABS_HAT0X: u16 = 0x10;
const ABS_HAT0Y: u16 = 0x11;
const BTN_A: u16 = 0x130;
const BTN_B: u16 = 0x131;
const BTN_X: u16 = 0x133;
const BTN_Y: u16 = 0x134;
const BTN_TL: u16 = 0x136;
const BTN_TR: u16 = 0x137;
const BTN_SELECT: u16 = 0x13a;
const BTN_START: u16 = 0x13b;
const BTN_MODE: u16 = 0x13c;
const BTN_THUMBL: u16 = 0x13d;
const BTN_THUMBR: u16 = 0x13e;

/// Virtual USB device exposed by one `usbredir` session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UsbRole {
    /// High-speed NKRO keyboard, absolute tablet, and relative mouse interfaces.
    HidComposite,
    /// Sony DualShock 4 v2 with input, feature, and rumble reports.
    Gamepad,
    /// UVC MJPEG webcam with UVC 1.0, 1.1, and 1.5 negotiation.
    Webcam,
    /// Standalone NKRO keyboard.
    Keyboard,
    /// Standalone absolute tablet.
    Tablet,
    /// Standalone relative mouse.
    Mouse,
}

impl UsbRole {
    /// Parses a command-line or environment role name.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hid" | "hid-composite" | "input" => Ok(Self::HidComposite),
            "gamepad" | "ds4" => Ok(Self::Gamepad),
            "webcam" | "uvc" => Ok(Self::Webcam),
            "keyboard" | "kbd" => Ok(Self::Keyboard),
            "tablet" => Ok(Self::Tablet),
            "mouse" => Ok(Self::Mouse),
            _ => Err(format!(
                "USB role {raw:?} must be hid, gamepad, webcam, keyboard, tablet, or mouse"
            )),
        }
    }

    /// Canonical role name used in diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HidComposite => "hid",
            Self::Gamepad => "gamepad",
            Self::Webcam => "webcam",
            Self::Keyboard => "keyboard",
            Self::Tablet => "tablet",
            Self::Mouse => "mouse",
        }
    }
}

// ---------------------------------------------------------------------------
// Protocol constants (`usbredirproto.h`)
// ---------------------------------------------------------------------------

/// Version string advertised in our `hello` packet.
pub const USBREDIR_VERSION_STRING: &str =
    concat!("selkies-qemu usbredir-host ", env!("CARGO_PKG_VERSION"));

pub const PKT_HELLO: u32 = 0;
pub const PKT_DEVICE_CONNECT: u32 = 1;
pub const PKT_DEVICE_DISCONNECT: u32 = 2;
pub const PKT_RESET: u32 = 3;
pub const PKT_INTERFACE_INFO: u32 = 4;
pub const PKT_EP_INFO: u32 = 5;
pub const PKT_SET_CONFIGURATION: u32 = 6;
pub const PKT_GET_CONFIGURATION: u32 = 7;
pub const PKT_CONFIGURATION_STATUS: u32 = 8;
pub const PKT_SET_ALT_SETTING: u32 = 9;
pub const PKT_GET_ALT_SETTING: u32 = 10;
pub const PKT_ALT_SETTING_STATUS: u32 = 11;
pub const PKT_START_ISO_STREAM: u32 = 12;
pub const PKT_STOP_ISO_STREAM: u32 = 13;
pub const PKT_ISO_STREAM_STATUS: u32 = 14;
pub const PKT_START_INTERRUPT_RECEIVING: u32 = 15;
pub const PKT_STOP_INTERRUPT_RECEIVING: u32 = 16;
pub const PKT_INTERRUPT_RECEIVING_STATUS: u32 = 17;
pub const PKT_ALLOC_BULK_STREAMS: u32 = 18;
pub const PKT_FREE_BULK_STREAMS: u32 = 19;
pub const PKT_BULK_STREAMS_STATUS: u32 = 20;
pub const PKT_CANCEL_DATA_PACKET: u32 = 21;
pub const PKT_FILTER_REJECT: u32 = 22;
pub const PKT_FILTER_FILTER: u32 = 23;
pub const PKT_DEVICE_DISCONNECT_ACK: u32 = 24;
pub const PKT_START_BULK_RECEIVING: u32 = 25;
pub const PKT_STOP_BULK_RECEIVING: u32 = 26;
pub const PKT_BULK_RECEIVING_STATUS: u32 = 27;
pub const PKT_CONTROL_PACKET: u32 = 100;
pub const PKT_BULK_PACKET: u32 = 101;
pub const PKT_ISO_PACKET: u32 = 102;
pub const PKT_INTERRUPT_PACKET: u32 = 103;
pub const PKT_BUFFERED_BULK_PACKET: u32 = 104;

pub const CAP_BULK_STREAMS: u32 = 0;
pub const CAP_CONNECT_DEVICE_VERSION: u32 = 1;
pub const CAP_FILTER: u32 = 2;
pub const CAP_DEVICE_DISCONNECT_ACK: u32 = 3;
pub const CAP_EP_INFO_MAX_PACKET_SIZE: u32 = 4;
pub const CAP_64BITS_IDS: u32 = 5;
pub const CAP_32BITS_BULK_LENGTH: u32 = 6;
pub const CAP_BULK_RECEIVING: u32 = 7;

/// Capabilities advertised by our usb-host `hello` (bits 1..=6 = `0x7E`).
pub const HOST_CAPS: u32 = (1 << CAP_CONNECT_DEVICE_VERSION)
    | (1 << CAP_FILTER)
    | (1 << CAP_DEVICE_DISCONNECT_ACK)
    | (1 << CAP_EP_INFO_MAX_PACKET_SIZE)
    | (1 << CAP_64BITS_IDS)
    | (1 << CAP_32BITS_BULK_LENGTH);

pub const STATUS_SUCCESS: u8 = 0;
pub const STATUS_CANCELLED: u8 = 1;
pub const STATUS_INVAL: u8 = 2;
pub const STATUS_IOERROR: u8 = 3;
pub const STATUS_STALL: u8 = 4;
pub const STATUS_TIMEOUT: u8 = 5;
pub const STATUS_BABBLE: u8 = 6;

pub const EP_TYPE_CONTROL: u8 = 0;
pub const EP_TYPE_ISO: u8 = 1;
pub const EP_TYPE_BULK: u8 = 2;
pub const EP_TYPE_INTERRUPT: u8 = 3;
pub const EP_TYPE_INVALID: u8 = 255;

pub const SPEED_LOW: u8 = 0;
pub const SPEED_FULL: u8 = 1;
pub const SPEED_HIGH: u8 = 2;
pub const SPEED_SUPER: u8 = 3;

/// `usb_redir_header` length before `64bits_ids` is negotiated (and for `hello`).
pub const HEADER_LEN_32BIT_IDS: usize = 12;
/// `usb_redir_header` length once both peers advertise `64bits_ids`.
pub const HEADER_LEN_64BIT_IDS: usize = 16;
/// `usb_redir_hello_header.version` length.
pub const HELLO_VERSION_LEN: usize = 64;
/// `hello` payload: `version[64]` + `caps[1]`.
pub const HELLO_PAYLOAD_LEN: usize = HELLO_VERSION_LEN + 4;
/// `usb_redir_interface_info_header` length.
pub const INTERFACE_INFO_LEN: usize = 4 + 4 * 32;
/// `usb_redir_ep_info_header` length with `max_packet_size` (no bulk streams).
pub const EP_INFO_LEN: usize = 3 * 32 + 2 * 32;
/// `usb_redir_ep_info_header` length without `max_packet_size`.
pub const EP_INFO_LEN_NO_MAX_PKTSZ: usize = 3 * 32;
/// `usb_redir_control_packet_header` length.
pub const CONTROL_HEADER_LEN: usize = 10;

const MAX_PACKET_PAYLOAD: usize = 16 << 20;
/// Maximum number of bulk IN requests awaiting UVC data.
pub const MAX_PENDING_BULK: usize = 64;
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const DISCONNECT_ACK_TIMEOUT: Duration = Duration::from_millis(500);

/// Maps a USB endpoint address to `usbredir`'s 32-entry endpoint index
/// (`EP2I`: OUT `0x00..0x0F` -> `0..15`, IN `0x80..0x8F` -> `16..31`).
pub fn ep_to_index(ep: u8) -> usize {
    usize::from(((ep & 0x80) >> 3) | (ep & 0x0f))
}

// ---------------------------------------------------------------------------
// Packet framing
// ---------------------------------------------------------------------------

/// Capabilities negotiated with the peer's `hello`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Negotiated {
    /// Peer capability word (`0` until the peer's `hello` arrives).
    pub peer_caps: u32,
}

impl Negotiated {
    /// Returns `true` when both we and the peer advertise `cap`.
    pub fn both(self, cap: u32) -> bool {
        HOST_CAPS & (1 << cap) != 0 && self.peer_caps & (1 << cap) != 0
    }

    /// Returns `true` once 16-byte headers with 64-bit ids are in effect.
    pub fn ids64(self) -> bool {
        self.both(CAP_64BITS_IDS)
    }

    /// Returns the active `usb_redir_header` length.
    pub fn header_len(self) -> usize {
        if self.ids64() {
            HEADER_LEN_64BIT_IDS
        } else {
            HEADER_LEN_32BIT_IDS
        }
    }

    /// `usb_redir_device_connect_header` length (`device_version_bcd` optional).
    pub fn device_connect_len(self) -> usize {
        if self.both(CAP_CONNECT_DEVICE_VERSION) {
            10
        } else {
            8
        }
    }

    /// `usb_redir_ep_info_header` length.
    pub fn ep_info_len(self) -> usize {
        if self.both(CAP_EP_INFO_MAX_PACKET_SIZE) {
            EP_INFO_LEN
        } else {
            EP_INFO_LEN_NO_MAX_PKTSZ
        }
    }

    /// `usb_redir_bulk_packet_header` length (`length_high` optional).
    pub fn bulk_header_len(self) -> usize {
        if self.both(CAP_32BITS_BULK_LENGTH) {
            10
        } else {
            8
        }
    }
}

/// Appends a little-endian `usb_redir_header` (12 or 16 bytes) to `out`.
pub fn encode_header(out: &mut Vec<u8>, ptype: u32, length: u32, id: u64, ids64: bool) {
    out.extend_from_slice(&ptype.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
    if ids64 {
        out.extend_from_slice(&id.to_le_bytes());
    } else {
        out.extend_from_slice(&(id as u32).to_le_bytes());
    }
}

/// Encodes a complete packet (`header` + `payload`).
pub fn encode_packet(ptype: u32, id: u64, payload: &[u8], ids64: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN_64BIT_IDS + payload.len());
    encode_header(&mut out, ptype, payload.len() as u32, id, ids64);
    out.extend_from_slice(payload);
    out
}

/// Decodes `(type, length, id)` from the start of `buf`, or `None` if short.
pub fn decode_header(buf: &[u8], ids64: bool) -> Option<(u32, u32, u64)> {
    let need = if ids64 {
        HEADER_LEN_64BIT_IDS
    } else {
        HEADER_LEN_32BIT_IDS
    };
    if buf.len() < need {
        return None;
    }
    let ptype = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let length = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let id = if ids64 {
        u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ])
    } else {
        u64::from(u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]))
    };
    Some((ptype, length, id))
}

/// Encodes our `hello` packet (always with the 12-byte 32-bit-id header).
pub fn encode_hello(version: &str, caps: u32) -> Vec<u8> {
    let mut payload = [0u8; HELLO_PAYLOAD_LEN];
    let v = version.as_bytes();
    let n = v.len().min(HELLO_VERSION_LEN - 1);
    payload[..n].copy_from_slice(&v[..n]);
    payload[HELLO_VERSION_LEN..].copy_from_slice(&caps.to_le_bytes());
    encode_packet(PKT_HELLO, 0, &payload, false)
}

/// Parses a `hello` payload into `(version, caps[0])`.
pub fn parse_hello(payload: &[u8]) -> Option<(String, u32)> {
    if payload.len() < HELLO_VERSION_LEN {
        return None;
    }
    let raw = &payload[..HELLO_VERSION_LEN];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let version = String::from_utf8_lossy(&raw[..end]).into_owned();
    let caps = payload
        .get(HELLO_VERSION_LEN..HELLO_VERSION_LEN + 4)
        .map_or(0, |c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
    Some((version, caps))
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Outgoing packet accumulator bound to the negotiated header format.
#[derive(Debug, Default)]
struct Wire {
    buf: Vec<u8>,
    neg: Negotiated,
}

impl Wire {
    fn packet(&mut self, ptype: u32, id: u64, hdr: &[u8], data: &[u8]) {
        encode_header(
            &mut self.buf,
            ptype,
            (hdr.len() + data.len()) as u32,
            id,
            self.neg.ids64(),
        );
        self.buf.extend_from_slice(hdr);
        self.buf.extend_from_slice(data);
    }

    fn interrupt(&mut self, id: u64, ep: u8, status: u8, length: u16, data: &[u8]) {
        let l = length.to_le_bytes();
        self.packet(PKT_INTERRUPT_PACKET, id, &[ep, status, l[0], l[1]], data);
    }

    fn bulk(&mut self, id: u64, ep: u8, status: u8, length: u32, data: &[u8]) {
        let lo = (length as u16).to_le_bytes();
        let hi = ((length >> 16) as u16).to_le_bytes();
        let hdr = [ep, status, lo[0], lo[1], 0, 0, 0, 0, hi[0], hi[1]];
        let n = self.neg.bulk_header_len();
        self.packet(PKT_BULK_PACKET, id, &hdr[..n], data);
    }
}

// ---------------------------------------------------------------------------
// Device descriptors
// ---------------------------------------------------------------------------

pub const DS4_VENDOR_ID: u16 = 0x054C;
pub const DS4_PRODUCT_ID: u16 = 0x09CC;
pub const SELKIES_USB_VENDOR_ID: u16 = 0x1D6B;
pub const MOUSE_PRODUCT_ID: u16 = 0x0106;
pub const WEBCAM_PRODUCT_ID: u16 = 0x0107;
pub const HID_COMPOSITE_PRODUCT_ID: u16 = 0x0109;
pub const KEYBOARD_PRODUCT_ID: u16 = 0x010A;
pub const TABLET_PRODUCT_ID: u16 = 0x010B;

const DT_DEVICE: u8 = 0x01;
const DT_CONFIG: u8 = 0x02;
const DT_STRING: u8 = 0x03;
const DT_INTERFACE: u8 = 0x04;
const DT_ENDPOINT: u8 = 0x05;
const DT_IAD: u8 = 0x0B;
const DT_HID: u8 = 0x21;
const DT_HID_REPORT: u8 = 0x22;
const CS_INTERFACE: u8 = 0x24;

/// DualShock 4 v2 HID report descriptor: input `0x01` (63 B payload), output
/// `0x05` (31 B), and the DS4 feature reports queried by guest drivers.
pub const DS4_REPORT_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x05, // Usage (Game Pad)
    0xA1, 0x01, // Collection (Application)
    0x85, 0x01, //   Report ID (1)
    0x09, 0x30, 0x09, 0x31, 0x09, 0x32, 0x09, 0x35, // X, Y, Z, Rz
    0x15, 0x00, 0x26, 0xFF, 0x00, // Logical 0..255
    0x75, 0x08, 0x95, 0x04, 0x81, 0x02, // 4 x 8-bit Input (Data,Var,Abs)
    0x09, 0x39, // Usage (Hat switch)
    0x15, 0x00, 0x25, 0x07, 0x35, 0x00, 0x46, 0x3B, 0x01, 0x65, 0x14, // 0..7, 0..315 deg
    0x75, 0x04, 0x95, 0x01, 0x81, 0x42, // 4-bit Input (Null state)
    0x65, 0x00, // Unit (None)
    0x05, 0x09, 0x19, 0x01, 0x29, 0x0E, // Buttons 1..14
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x0E, 0x81, 0x02, //
    0x06, 0x00, 0xFF, 0x09, 0x20, // Vendor counter
    0x75, 0x06, 0x95, 0x01, 0x15, 0x00, 0x25, 0x7F, 0x81, 0x02, //
    0x05, 0x01, 0x09, 0x33, 0x09, 0x34, // Rx, Ry (L2/R2)
    0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x02, 0x81, 0x02, //
    0x06, 0x00, 0xFF, 0x09, 0x21, 0x95, 0x36, 0x81, 0x02, // 54 B vendor (IMU/touch)
    0x85, 0x05, 0x09, 0x22, 0x95, 0x1F, 0x91, 0x02, // Output 0x05 (31 B)
    0x85, 0x05, 0x09, 0x22, 0x95, 0x1F, 0xB1, 0x02, // Feature 0x05 (31 B)
    0x85, 0x04, 0x09, 0x23, 0x95, 0x24, 0xB1, 0x02, // Feature 0x04 (36 B)
    0x85, 0x02, 0x09, 0x24, 0x95, 0x24, 0xB1, 0x02, // Feature 0x02 (36 B)
    0x85, 0x08, 0x09, 0x25, 0x95, 0x03, 0xB1, 0x02, // Feature 0x08
    0x85, 0x10, 0x09, 0x26, 0x95, 0x04, 0xB1, 0x02, // Feature 0x10
    0x85, 0x11, 0x09, 0x27, 0x95, 0x02, 0xB1, 0x02, // Feature 0x11
    0x85, 0x12, 0x06, 0x02, 0xFF, 0x09, 0x21, 0x95, 0x0F, 0xB1, 0x02, // Feature 0x12 (15 B)
    0x85, 0x13, 0x09, 0x22, 0x95, 0x16, 0xB1, 0x02, // Feature 0x13
    0x85, 0x14, 0x06, 0x05, 0xFF, 0x09, 0x20, 0x95, 0x10, 0xB1, 0x02, // Feature 0x14
    0x85, 0x15, 0x09, 0x21, 0x95, 0x2C, 0xB1, 0x02, // Feature 0x15
    0x06, 0x80, 0xFF, // Usage Page (Vendor 0xFF80)
    0x85, 0x80, 0x09, 0x20, 0x95, 0x06, 0xB1, 0x02, // Feature 0x80
    0x85, 0x81, 0x09, 0x21, 0x95, 0x06, 0xB1, 0x02, // Feature 0x81 (MAC)
    0x85, 0xA3, 0x09, 0x25, 0x95, 0x30, 0xB1, 0x02, // Feature 0xA3 (48 B)
    0xC0, // End Collection
];

/// `(report_id, total_len_including_id)` for every declared DS4 feature report.
const DS4_FEATURE_REPORTS: &[(u8, usize)] = &[
    (0x02, 37),
    (0x04, 37),
    (0x05, 32),
    (0x08, 4),
    (0x10, 5),
    (0x11, 3),
    (0x12, 16),
    (0x13, 23),
    (0x14, 17),
    (0x15, 45),
    (0x80, 7),
    (0x81, 7),
    (0xA3, 49),
];

/// Locally administered MAC reported by the virtual DS4 (`02:53:4B:00:00:01`).
const DS4_MAC: [u8; 6] = [0x02, 0x53, 0x4B, 0x00, 0x00, 0x01];

/// 5-button, 16-bit relative mouse with wheel + AC Pan (7-byte report, no ID).
pub const MOUSE_REPORT_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x02, // Usage (Mouse)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x01, //   Usage (Pointer)
    0xA1, 0x00, //   Collection (Physical)
    0x05, 0x09, 0x19, 0x01, 0x29, 0x05, // Buttons 1..5
    0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02, //
    0x95, 0x01, 0x75, 0x03, 0x81, 0x03, // 3-bit padding
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, // X, Y
    0x16, 0x01, 0x80, 0x26, 0xFF, 0x7F, // Logical -32767..32767
    0x75, 0x10, 0x95, 0x02, 0x81, 0x06, // 2 x 16-bit Input (Data,Var,Rel)
    0x09, 0x38, // Usage (Wheel)
    0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, //
    0x05, 0x0C, 0x0A, 0x38, 0x02, // Usage Page (Consumer), Usage (AC Pan)
    0x95, 0x01, 0x81, 0x06, //
    0xC0, //   End Collection
    0xC0, // End Collection
];

/// Length of a report-protocol mouse input report.
pub const MOUSE_REPORT_LEN: usize = 7;

/// QEMU's 63-byte boot-keyboard report descriptor (no report ID).
pub const KEYBOARD_REPORT_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x06, // Usage (Keyboard)
    0xA1, 0x01, // Collection (Application)
    0x75, 0x01, 0x95, 0x08, // 8 x 1-bit modifiers
    0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, // Keyboard LeftCtrl..RightGUI
    0x15, 0x00, 0x25, 0x01, 0x81, 0x02, // Input (Data,Var,Abs)
    0x95, 0x01, 0x75, 0x08, 0x81, 0x01, // Reserved byte
    0x95, 0x05, 0x75, 0x01, // 5 LED bits
    0x05, 0x08, 0x19, 0x01, 0x29, 0x05, // Num Lock..Kana
    0x91, 0x02, // Output (Data,Var,Abs)
    0x95, 0x01, 0x75, 0x03, 0x91, 0x01, // 3-bit output padding
    0x95, 0x06, 0x75, 0x08, // Six keycode array bytes
    0x15, 0x00, 0x25, 0xFF, // Logical 0..255
    0x05, 0x07, 0x19, 0x00, 0x29, 0xFF, // Usage Page 0x07, usages 0..255
    0x81, 0x00, // Input (Data,Array,Abs)
    0xC0, // End Collection
];

/// Length of a boot/report-protocol keyboard input report.
pub const KEYBOARD_REPORT_LEN: usize = 8;

/// Absolute five-button tablet with vertical wheel and horizontal AC Pan.
/// The layout extends QEMU's proven absolute-tablet descriptor with AC Pan.
pub const TABLET_REPORT_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x02, // Usage (Mouse)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x01, //   Usage (Pointer)
    0xA1, 0x00, //   Collection (Physical)
    0x05, 0x09, 0x19, 0x01, 0x29, 0x05, // Buttons 1..5
    0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x03, 0x81,
    0x01, // 3-bit padding
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, // X, Y
    0x15, 0x00, 0x26, 0xFF, 0x7F, // Logical 0..32767
    0x35, 0x00, 0x46, 0xFF, 0x7F, // Physical 0..32767
    0x75, 0x10, 0x95, 0x02, 0x81, 0x02, // 2 x 16-bit Input (Data,Var,Abs)
    0x05, 0x01, 0x09, 0x38, // Wheel
    0x15, 0x81, 0x25, 0x7F, // Logical -127..127
    0x35, 0x00, 0x45, 0x00, // Reset physical range
    0x75, 0x08, 0x95, 0x01, 0x81, 0x06, // 8-bit relative wheel
    0x05, 0x0C, 0x0A, 0x38, 0x02, // Consumer AC Pan
    0x95, 0x01, 0x81, 0x06, // 8-bit relative horizontal wheel
    0xC0, //   End Collection
    0xC0, // End Collection
];

/// Length of an absolute-tablet input report.
pub const TABLET_REPORT_LEN: usize = 7;

/// UVC frame sizes exposed by the webcam (`bFrameIndex` = position + 1).
pub const UVC_FRAME_SIZES: [(u16, u16); 2] = [(640, 480), (1280, 720)];
/// 30 fps in 100 ns units.
pub const UVC_FRAME_INTERVAL: u32 = 333_333;
/// `dwMaxPayloadTransferSize` offered for bulk streaming.
pub const UVC_MAX_PAYLOAD_TRANSFER: u32 = 16 * 1024;
const UVC_CLOCK_HZ: u32 = 48_000_000;
const UVC_BULK_MAX_PACKET: u16 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Func {
    Ds4 {
        iface: u8,
        ep_in: u8,
        ep_out: u8,
    },
    Mouse {
        iface: u8,
        ep_in: u8,
    },
    Keyboard {
        iface: u8,
        ep_in: u8,
    },
    Tablet {
        iface: u8,
        ep_in: u8,
    },
    Uvc {
        vc_iface: u8,
        vs_iface: u8,
        ep_in: u8,
    },
}

/// One `interface_info` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub number: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
}

/// One non-control `ep_info` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointInfo {
    pub address: u8,
    pub ep_type: u8,
    pub interval: u8,
    pub max_packet_size: u16,
    pub interface: u8,
}

/// Complete static description of one virtual USB device.
#[derive(Debug, Clone)]
pub struct DeviceModel {
    pub kind: UsbRole,
    pub speed: u8,
    pub device_descriptor: Vec<u8>,
    pub config_descriptor: Vec<u8>,
    /// String descriptors `1..=strings.len()` (index 0 is the LANGID table).
    pub strings: Vec<&'static str>,
    pub interfaces: Vec<InterfaceInfo>,
    pub endpoints: Vec<EndpointInfo>,
    funcs: Vec<Func>,
}

fn hid_class_descriptor(report_len: usize) -> [u8; 9] {
    let l = (report_len as u16).to_le_bytes();
    [9, DT_HID, 0x11, 0x01, 0x00, 0x01, DT_HID_REPORT, l[0], l[1]]
}

impl DeviceModel {
    /// Builds the model for `kind`.
    pub fn for_device(kind: UsbRole) -> Self {
        match kind {
            UsbRole::Gamepad => Self::build(
                kind,
                SPEED_FULL,
                DS4_VENDOR_ID,
                DS4_PRODUCT_ID,
                vec![
                    "Sony Interactive Entertainment",
                    "Wireless Controller",
                    "selkies-ds4-0001",
                ],
                vec![Func::Ds4 {
                    iface: 0,
                    ep_in: 0x84,
                    ep_out: 0x03,
                }],
            ),
            UsbRole::Mouse => Self::build(
                kind,
                SPEED_FULL,
                SELKIES_USB_VENDOR_ID,
                MOUSE_PRODUCT_ID,
                vec!["Selkies", "Selkies USB Relative Mouse", "SQ-MOUSE-0001"],
                vec![Func::Mouse {
                    iface: 0,
                    ep_in: 0x81,
                }],
            ),
            UsbRole::Webcam => Self::build(
                kind,
                SPEED_HIGH,
                SELKIES_USB_VENDOR_ID,
                WEBCAM_PRODUCT_ID,
                vec!["Selkies", "Selkies UVC Webcam", "SQ-UVC-0001"],
                vec![Func::Uvc {
                    vc_iface: 0,
                    vs_iface: 1,
                    ep_in: 0x81,
                }],
            ),
            UsbRole::Keyboard => Self::build(
                kind,
                SPEED_FULL,
                SELKIES_USB_VENDOR_ID,
                KEYBOARD_PRODUCT_ID,
                vec!["Selkies", "Selkies 1000Hz USB Keyboard", "SQ-KBD-0001"],
                vec![Func::Keyboard {
                    iface: 0,
                    ep_in: 0x81,
                }],
            ),
            UsbRole::Tablet => Self::build(
                kind,
                SPEED_FULL,
                SELKIES_USB_VENDOR_ID,
                TABLET_PRODUCT_ID,
                vec!["Selkies", "Selkies 1000Hz USB Tablet", "SQ-TABLET-0001"],
                vec![Func::Tablet {
                    iface: 0,
                    ep_in: 0x81,
                }],
            ),
            UsbRole::HidComposite => Self::build(
                kind,
                SPEED_HIGH,
                SELKIES_USB_VENDOR_ID,
                HID_COMPOSITE_PRODUCT_ID,
                vec!["Selkies", "Selkies 1000Hz HID Composite", "SQ-HID-0001"],
                vec![
                    Func::Keyboard {
                        iface: 0,
                        ep_in: 0x81,
                    },
                    Func::Tablet {
                        iface: 1,
                        ep_in: 0x82,
                    },
                    Func::Mouse {
                        iface: 2,
                        ep_in: 0x83,
                    },
                ],
            ),
        }
    }

    fn build(
        kind: UsbRole,
        speed: u8,
        vid: u16,
        pid: u16,
        strings: Vec<&'static str>,
        funcs: Vec<Func>,
    ) -> Self {
        let high = speed == SPEED_HIGH;
        let has_iad = funcs.iter().any(|f| matches!(f, Func::Uvc { .. }));
        let mut cfg = vec![9, DT_CONFIG, 0, 0, 0, 1, 0, 0x80, 0xFA];
        let mut interfaces = Vec::new();
        let mut endpoints = Vec::new();

        let mut ep = |cfg: &mut Vec<u8>, iface: u8, addr: u8, ep_type: u8, mps: u16, ival: u8| {
            let m = mps.to_le_bytes();
            cfg.extend_from_slice(&[7, DT_ENDPOINT, addr, ep_type, m[0], m[1], ival]);
            endpoints.push(EndpointInfo {
                address: addr,
                ep_type,
                interval: ival,
                max_packet_size: mps,
                interface: iface,
            });
        };

        for f in &funcs {
            match *f {
                Func::Ds4 {
                    iface,
                    ep_in,
                    ep_out,
                } => {
                    // Full speed: 5 ms (genuine DS4). High speed: 2^(6-1) uframes = 4 ms.
                    let ival = if high { 6 } else { 5 };
                    cfg.extend_from_slice(&[9, DT_INTERFACE, iface, 0, 2, 0x03, 0x00, 0x00, 0]);
                    cfg.extend_from_slice(&hid_class_descriptor(DS4_REPORT_DESCRIPTOR.len()));
                    ep(&mut cfg, iface, ep_in, EP_TYPE_INTERRUPT, 64, ival);
                    ep(&mut cfg, iface, ep_out, EP_TYPE_INTERRUPT, 64, ival);
                    interfaces.push(InterfaceInfo {
                        number: iface,
                        class: 0x03,
                        subclass: 0,
                        protocol: 0,
                    });
                }
                Func::Mouse { iface, ep_in } => {
                    // 1 ms polling at either speed (HS: 2^(4-1) uframes).
                    let ival = if high { 4 } else { 1 };
                    cfg.extend_from_slice(&[9, DT_INTERFACE, iface, 0, 1, 0x03, 0x01, 0x02, 0]);
                    cfg.extend_from_slice(&hid_class_descriptor(MOUSE_REPORT_DESCRIPTOR.len()));
                    ep(&mut cfg, iface, ep_in, EP_TYPE_INTERRUPT, 8, ival);
                    interfaces.push(InterfaceInfo {
                        number: iface,
                        class: 0x03,
                        subclass: 0x01,
                        protocol: 0x02,
                    });
                }
                Func::Keyboard { iface, ep_in } => {
                    let ival = if high { 4 } else { 1 };
                    cfg.extend_from_slice(&[9, DT_INTERFACE, iface, 0, 1, 0x03, 0x01, 0x01, 0]);
                    cfg.extend_from_slice(&hid_class_descriptor(KEYBOARD_REPORT_DESCRIPTOR.len()));
                    ep(&mut cfg, iface, ep_in, EP_TYPE_INTERRUPT, 8, ival);
                    interfaces.push(InterfaceInfo {
                        number: iface,
                        class: 0x03,
                        subclass: 0x01,
                        protocol: 0x01,
                    });
                }
                Func::Tablet { iface, ep_in } => {
                    let ival = if high { 4 } else { 1 };
                    cfg.extend_from_slice(&[9, DT_INTERFACE, iface, 0, 1, 0x03, 0x00, 0x00, 0]);
                    cfg.extend_from_slice(&hid_class_descriptor(TABLET_REPORT_DESCRIPTOR.len()));
                    ep(&mut cfg, iface, ep_in, EP_TYPE_INTERRUPT, 8, ival);
                    interfaces.push(InterfaceInfo {
                        number: iface,
                        class: 0x03,
                        subclass: 0,
                        protocol: 0,
                    });
                }
                Func::Uvc {
                    vc_iface,
                    vs_iface,
                    ep_in,
                } => {
                    push_uvc_descriptors(&mut cfg, vc_iface, vs_iface, ep_in);
                    ep(
                        &mut cfg,
                        vs_iface,
                        ep_in,
                        EP_TYPE_BULK,
                        UVC_BULK_MAX_PACKET,
                        0,
                    );
                    interfaces.push(InterfaceInfo {
                        number: vc_iface,
                        class: 0x0E,
                        subclass: 0x01,
                        protocol: 0,
                    });
                    interfaces.push(InterfaceInfo {
                        number: vs_iface,
                        class: 0x0E,
                        subclass: 0x02,
                        protocol: 0,
                    });
                }
            }
        }
        let total = (cfg.len() as u16).to_le_bytes();
        cfg[2] = total[0];
        cfg[3] = total[1];
        cfg[4] = interfaces.len() as u8;

        let (class, subclass, protocol) = if has_iad {
            (0xEF, 0x02, 0x01)
        } else {
            (0, 0, 0)
        };
        let v = vid.to_le_bytes();
        let p = pid.to_le_bytes();
        let device_descriptor = vec![
            18, DT_DEVICE, 0x00, 0x02, // bcdUSB 2.00
            class, subclass, protocol, 64, // bMaxPacketSize0
            v[0], v[1], p[0], p[1], 0x00, 0x01, // bcdDevice 1.00
            1, 2, 3, 1,
        ];
        Self {
            kind,
            speed,
            device_descriptor,
            config_descriptor: cfg,
            strings,
            interfaces,
            endpoints,
            funcs,
        }
    }

    pub fn vendor_id(&self) -> u16 {
        le16(&self.device_descriptor, 8)
    }

    pub fn product_id(&self) -> u16 {
        le16(&self.device_descriptor, 10)
    }

    /// Returns string descriptor `index` (0 = LANGID `0x0409`).
    pub fn string_descriptor(&self, index: u8) -> Option<Vec<u8>> {
        if index == 0 {
            return Some(vec![4, DT_STRING, 0x09, 0x04]);
        }
        let s = self.strings.get(usize::from(index) - 1)?;
        let mut out = vec![0, DT_STRING];
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out[0] = out.len() as u8;
        Some(out)
    }

    fn func_for_iface(&self, iface: u8) -> Option<Func> {
        self.funcs.iter().copied().find(|f| match *f {
            Func::Ds4 { iface: i, .. }
            | Func::Mouse { iface: i, .. }
            | Func::Keyboard { iface: i, .. }
            | Func::Tablet { iface: i, .. } => i == iface,
            Func::Uvc {
                vc_iface, vs_iface, ..
            } => vc_iface == iface || vs_iface == iface,
        })
    }

    fn hid_report_descriptor(&self, iface: u8) -> Option<&'static [u8]> {
        match self.func_for_iface(iface)? {
            Func::Ds4 { .. } => Some(DS4_REPORT_DESCRIPTOR),
            Func::Mouse { .. } => Some(MOUSE_REPORT_DESCRIPTOR),
            Func::Keyboard { .. } => Some(KEYBOARD_REPORT_DESCRIPTOR),
            Func::Tablet { .. } => Some(TABLET_REPORT_DESCRIPTOR),
            Func::Uvc { .. } => None,
        }
    }

    fn has_interface(&self, iface: u8) -> bool {
        self.interfaces.iter().any(|i| i.number == iface)
    }

    fn endpoint(&self, addr: u8) -> Option<EndpointInfo> {
        self.endpoints.iter().copied().find(|e| e.address == addr)
    }

    /// Minimum spacing between interrupt reports matching the endpoint's
    /// polling interval (full speed: ms; high speed: `2^(b-1)` x 125 us).
    fn poll_interval(&self, ep: u8) -> Duration {
        let ival = self.endpoint(ep).map_or(1, |e| e.interval.max(1));
        if self.speed == SPEED_HIGH {
            Duration::from_micros(125u64 << (ival.min(16) - 1))
        } else {
            Duration::from_millis(u64::from(ival))
        }
    }

    /// Encodes the `interface_info` packet payload.
    pub fn interface_info_payload(&self) -> Vec<u8> {
        let mut out = vec![0u8; INTERFACE_INFO_LEN];
        out[..4].copy_from_slice(&(self.interfaces.len() as u32).to_le_bytes());
        for (i, intf) in self.interfaces.iter().enumerate().take(32) {
            out[4 + i] = intf.number;
            out[36 + i] = intf.class;
            out[68 + i] = intf.subclass;
            out[100 + i] = intf.protocol;
        }
        out
    }

    /// Encodes the `ep_info` packet payload (`len` = 96 or 160 bytes).
    pub fn ep_info_payload(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; EP_INFO_LEN];
        out[..32].fill(EP_TYPE_INVALID);
        for idx in [0usize, 16] {
            out[idx] = EP_TYPE_CONTROL;
            out[96 + idx * 2..98 + idx * 2].copy_from_slice(&64u16.to_le_bytes());
        }
        for e in &self.endpoints {
            let i = ep_to_index(e.address);
            out[i] = e.ep_type;
            out[32 + i] = e.interval;
            out[64 + i] = e.interface;
            out[96 + i * 2..98 + i * 2].copy_from_slice(&e.max_packet_size.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    /// Encodes the `device_connect` payload (`len` = 8 or 10 bytes).
    pub fn device_connect_payload(&self, len: usize) -> Vec<u8> {
        let d = &self.device_descriptor;
        let mut out = vec![
            self.speed, d[4], d[5], d[6], d[8], d[9], d[10], d[11], d[12], d[13],
        ];
        out.truncate(len);
        out
    }
}

fn push_uvc_descriptors(cfg: &mut Vec<u8>, vc: u8, vs: u8, ep: u8) {
    // Interface Association: Video Interface Collection.
    cfg.extend_from_slice(&[8, DT_IAD, vc, 2, 0x0E, 0x03, 0x00, 2]);
    // Standard VideoControl interface.
    cfg.extend_from_slice(&[9, DT_INTERFACE, vc, 0, 0, 0x0E, 0x01, 0x00, 2]);
    // Class-specific VC header (UVC 1.10) covering CT + PU + OT.
    let vc_total = (13u16 + 18 + 11 + 9).to_le_bytes();
    cfg.extend_from_slice(&[13, CS_INTERFACE, 0x01, 0x10, 0x01, vc_total[0], vc_total[1]]);
    cfg.extend_from_slice(&UVC_CLOCK_HZ.to_le_bytes());
    cfg.extend_from_slice(&[1, vs]);
    // Input Terminal: camera (ITT_CAMERA 0x0201), no controls.
    cfg.extend_from_slice(&[
        18,
        CS_INTERFACE,
        0x02,
        1,
        0x01,
        0x02,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        3,
        0,
        0,
        0,
    ]);
    // Processing Unit 2 (source 1), no controls.
    cfg.extend_from_slice(&[11, CS_INTERFACE, 0x05, 2, 1, 0, 0, 2, 0, 0, 0]);
    // Output Terminal 3: USB streaming (TT_STREAMING 0x0101), source 2.
    cfg.extend_from_slice(&[9, CS_INTERFACE, 0x03, 3, 0x01, 0x01, 0, 2, 0]);
    // Standard VideoStreaming interface (alt 0, one bulk endpoint).
    cfg.extend_from_slice(&[9, DT_INTERFACE, vs, 0, 1, 0x0E, 0x02, 0x00, 0]);
    // VS input header: 1 format, terminal link 3.
    let n_frames = UVC_FRAME_SIZES.len() as u16;
    let vs_total = (14u16 + 11 + 30 * n_frames + 6).to_le_bytes();
    cfg.extend_from_slice(&[
        14,
        CS_INTERFACE,
        0x01,
        1,
        vs_total[0],
        vs_total[1],
        ep,
        0,
        3,
        0,
        0,
        0,
        1,
        0,
    ]);
    // MJPEG format: index 1, N frames, variable-size samples, default frame 1.
    cfg.extend_from_slice(&[11, CS_INTERFACE, 0x06, 1, n_frames as u8, 0, 1, 0, 0, 0, 0]);
    for (i, &(w, h)) in UVC_FRAME_SIZES.iter().enumerate() {
        let max_frame = u32::from(w) * u32::from(h) * 2;
        let bitrate = max_frame * 8 * 30;
        cfg.extend_from_slice(&[30, CS_INTERFACE, 0x07, i as u8 + 1, 0]);
        cfg.extend_from_slice(&w.to_le_bytes());
        cfg.extend_from_slice(&h.to_le_bytes());
        cfg.extend_from_slice(&bitrate.to_le_bytes());
        cfg.extend_from_slice(&bitrate.to_le_bytes());
        cfg.extend_from_slice(&max_frame.to_le_bytes());
        cfg.extend_from_slice(&UVC_FRAME_INTERVAL.to_le_bytes());
        cfg.push(1);
        cfg.extend_from_slice(&UVC_FRAME_INTERVAL.to_le_bytes());
    }
    // Color matching: BT.709 primaries/transfer, SMPTE 170M matrix.
    cfg.extend_from_slice(&[6, CS_INTERFACE, 0x0D, 1, 1, 4]);
}

// ---------------------------------------------------------------------------
// DualShock 4
// ---------------------------------------------------------------------------

/// Logical DualShock 4 controller state encoded into input report `0x01`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ds4State {
    pub lx: u8,
    pub ly: u8,
    pub rx: u8,
    pub ry: u8,
    pub l2: u8,
    pub r2: u8,
    /// D-pad hat: `0` = N, clockwise to `7` = NW, `8` = released.
    pub hat: u8,
    /// Button bitmask (see the `Ds4State::*` button constants).
    pub buttons: u32,
    /// 6-bit report counter (set by the engine).
    pub counter: u8,
    /// Sensor timestamp in 5.33 us units (set by the engine).
    pub timestamp: u16,
}

impl Default for Ds4State {
    fn default() -> Self {
        Self {
            lx: 128,
            ly: 128,
            rx: 128,
            ry: 128,
            l2: 0,
            r2: 0,
            hat: 8,
            buttons: 0,
            counter: 0,
            timestamp: 0,
        }
    }
}

impl Ds4State {
    pub const SQUARE: u32 = 1 << 4;
    pub const CROSS: u32 = 1 << 5;
    pub const CIRCLE: u32 = 1 << 6;
    pub const TRIANGLE: u32 = 1 << 7;
    pub const L1: u32 = 1 << 8;
    pub const R1: u32 = 1 << 9;
    pub const L2: u32 = 1 << 10;
    pub const R2: u32 = 1 << 11;
    pub const SHARE: u32 = 1 << 12;
    pub const OPTIONS: u32 = 1 << 13;
    pub const L3: u32 = 1 << 14;
    pub const R3: u32 = 1 << 15;
    pub const PS: u32 = 1 << 16;
    pub const TOUCHPAD: u32 = 1 << 17;

    /// Returns `true` if the input-relevant fields differ (ignores counters).
    fn same_input(&self, other: &Self) -> bool {
        Self {
            counter: 0,
            timestamp: 0,
            ..*self
        } == Self {
            counter: 0,
            timestamp: 0,
            ..*other
        }
    }
}

/// Encodes the 64-byte DS4 USB input report `0x01` (`hid-playstation`
/// `struct dualshock4_input_report_usb` layout).
pub fn encode_ds4_input_report(st: &Ds4State) -> [u8; 64] {
    let mut r = [0u8; 64];
    r[0] = 0x01;
    r[1] = st.lx;
    r[2] = st.ly;
    r[3] = st.rx;
    r[4] = st.ry;
    r[5] = (st.hat.min(8) & 0x0F) | (st.buttons & 0xF0) as u8;
    r[6] = (st.buttons >> 8) as u8;
    r[7] = ((st.buttons >> 16) & 0x03) as u8 | (st.counter << 2);
    r[8] = st.l2;
    r[9] = st.r2;
    r[10..12].copy_from_slice(&st.timestamp.to_le_bytes());
    // Gyro (13..19) at rest; accelerometer (19..25) reports +1 g on Y.
    r[21..23].copy_from_slice(&8192i16.to_le_bytes());
    // Status: cable connected (0x10) + battery full (0x0B).
    r[30] = 0x1B;
    // One touch report with both contacts inactive (bit 7 set).
    r[33] = 1;
    for contact in [35, 39, 44, 48, 53, 57] {
        r[contact] = 0x80;
    }
    r
}

/// Rumble + lightbar state decoded from DS4 output report `0x05`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RumbleState {
    /// Weak / high-frequency (right) motor, `report[4]`.
    pub weak: u8,
    /// Strong / low-frequency (left) motor, `report[5]`.
    pub strong: u8,
    /// Lightbar RGB, `report[6..9]`.
    pub led: [u8; 3],
    /// `valid_flag0` (`0x01` motors, `0x02` lightbar, `0x04` blink).
    pub flags: u8,
}

/// Decodes a DS4 USB output report `0x05` (32 bytes on the wire).
pub fn decode_ds4_rumble(report: &[u8]) -> Option<RumbleState> {
    decode_ds4_rumble_with_previous(report, RumbleState::default())
}

/// Applies only fields selected by `valid_flag0`, preserving all other prior state.
pub fn decode_ds4_rumble_with_previous(
    report: &[u8],
    previous: RumbleState,
) -> Option<RumbleState> {
    if report.len() < 32 || report[0] != 0x05 {
        return None;
    }
    let flags = report[1];
    Some(RumbleState {
        weak: if flags & 0x01 != 0 {
            report[4]
        } else {
            previous.weak
        },
        strong: if flags & 0x01 != 0 {
            report[5]
        } else {
            previous.strong
        },
        led: if flags & 0x02 != 0 {
            [report[6], report[7], report[8]]
        } else {
            previous.led
        },
        flags,
    })
}

/// Builds the DS4 feature report `id` (including the leading ID byte).
pub fn ds4_feature_report(id: u8) -> Option<Vec<u8>> {
    let len = DS4_FEATURE_REPORTS
        .iter()
        .find(|(rid, _)| *rid == id)
        .map(|(_, l)| *l)?;
    let mut r = vec![0u8; len];
    r[0] = id;
    let mut put = |off: usize, v: i16| r[off..off + 2].copy_from_slice(&v.to_le_bytes());
    match id {
        0x02 => {
            // IMU calibration: zero bias, symmetric +/- ranges (USB layout).
            for off in [7, 11, 15] {
                put(off, 8800);
                put(off + 2, -8800);
            }
            put(19, 540);
            put(21, 540);
            for off in [23, 27, 31] {
                put(off, 8192);
                put(off + 2, -8192);
            }
        }
        0xA3 => {
            r[1..12].copy_from_slice(b"Sep 21 2018");
            r[17..25].copy_from_slice(b"04:50:51");
            r[35..37].copy_from_slice(&0xB400u16.to_le_bytes());
            r[41..43].copy_from_slice(&0x0702u16.to_le_bytes());
        }
        0x12 => {
            for (i, b) in DS4_MAC.iter().rev().enumerate() {
                r[1 + i] = *b;
            }
            r[7..10].copy_from_slice(&[0x08, 0x25, 0x00]);
        }
        0x81 => {
            for (i, b) in DS4_MAC.iter().rev().enumerate() {
                r[1 + i] = *b;
            }
        }
        _ => {}
    }
    Some(r)
}

const BTN_TL2: u16 = 0x138;
const BTN_TR2: u16 = 0x139;

/// Translates Selkies' Xbox 360 evdev stream (`EV_KEY`/`EV_ABS`, axes
/// `-32767..=32767`, triggers released at `-32767`) into [`Ds4State`].
#[derive(Debug, Clone, Default)]
pub struct EvdevDs4Translator {
    state: Ds4State,
    hat_x: i32,
    hat_y: i32,
}

fn abs_to_u8(v: i32) -> u8 {
    let x = i64::from(v.clamp(-32767, 32767)) + 32767;
    ((x * 255 + 32767) / 65534) as u8
}

fn hat_from_axes(x: i32, y: i32) -> u8 {
    match (x.signum(), y.signum()) {
        (0, -1) => 0,
        (1, -1) => 1,
        (1, 0) => 2,
        (1, 1) => 3,
        (0, 1) => 4,
        (-1, 1) => 5,
        (-1, 0) => 6,
        (-1, -1) => 7,
        _ => 8,
    }
}

impl EvdevDs4Translator {
    /// Applies one evdev event; returns the new state on `SYN_REPORT`.
    pub fn apply(&mut self, ev_type: u16, code: u16, value: i32) -> Option<Ds4State> {
        match ev_type {
            EV_SYN if code == SYN_REPORT => return Some(self.state),
            EV_KEY => {
                let bit = match code {
                    BTN_A => Ds4State::CROSS,
                    BTN_B => Ds4State::CIRCLE,
                    BTN_X => Ds4State::SQUARE,
                    BTN_Y => Ds4State::TRIANGLE,
                    BTN_TL => Ds4State::L1,
                    BTN_TR => Ds4State::R1,
                    BTN_TL2 => Ds4State::L2,
                    BTN_TR2 => Ds4State::R2,
                    BTN_SELECT => Ds4State::SHARE,
                    BTN_START => Ds4State::OPTIONS,
                    BTN_MODE => Ds4State::PS,
                    BTN_THUMBL => Ds4State::L3,
                    BTN_THUMBR => Ds4State::R3,
                    _ => return None,
                };
                if value != 0 {
                    self.state.buttons |= bit;
                } else {
                    self.state.buttons &= !bit;
                }
            }
            EV_ABS => match code {
                ABS_X => self.state.lx = abs_to_u8(value),
                ABS_Y => self.state.ly = abs_to_u8(value),
                ABS_RX => self.state.rx = abs_to_u8(value),
                ABS_RY => self.state.ry = abs_to_u8(value),
                ABS_Z | ABS_RZ => {
                    let v = abs_to_u8(value);
                    let (analog, bit) = if code == ABS_Z {
                        (&mut self.state.l2, Ds4State::L2)
                    } else {
                        (&mut self.state.r2, Ds4State::R2)
                    };
                    *analog = v;
                    if v > 0 {
                        self.state.buttons |= bit;
                    } else {
                        self.state.buttons &= !bit;
                    }
                }
                ABS_HAT0X | ABS_HAT0Y => {
                    if code == ABS_HAT0X {
                        self.hat_x = value;
                    } else {
                        self.hat_y = value;
                    }
                    self.state.hat = hat_from_axes(self.hat_x, self.hat_y);
                }
                _ => {}
            },
            _ => {}
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Relative mouse
// ---------------------------------------------------------------------------

/// Encodes a report-protocol mouse input report.
pub fn encode_mouse_report(buttons: u8, dx: i16, dy: i16, wheel: i8, pan: i8) -> [u8; 7] {
    let x = dx.to_le_bytes();
    let y = dy.to_le_bytes();
    [
        buttons & 0x1F,
        x[0],
        x[1],
        y[0],
        y[1],
        wheel as u8,
        pan as u8,
    ]
}

#[derive(Debug, Default)]
struct MouseAccum {
    dx: i64,
    dy: i64,
    wheel: i64,
    pan: i64,
    buttons: u8,
    buttons_dirty: bool,
}

impl MouseAccum {
    fn pending(&self) -> bool {
        self.dx != 0 || self.dy != 0 || self.wheel != 0 || self.pan != 0 || self.buttons_dirty
    }

    /// Pops one coalesced report, carrying any overflow beyond the 16-bit /
    /// 8-bit report ranges into the next report.
    fn take_report(&mut self, boot: bool) -> Option<Vec<u8>> {
        if !self.pending() {
            return None;
        }
        let lim = if boot { 127 } else { 32767 };
        let x = self.dx.clamp(-lim, lim);
        let y = self.dy.clamp(-lim, lim);
        self.dx -= x;
        self.dy -= y;
        self.buttons_dirty = false;
        if boot {
            self.wheel = 0;
            self.pan = 0;
            return Some(vec![self.buttons & 0x07, x as i8 as u8, y as i8 as u8]);
        }
        let w = self.wheel.clamp(-127, 127);
        let p = self.pan.clamp(-127, 127);
        self.wheel -= w;
        self.pan -= p;
        Some(encode_mouse_report(self.buttons, x as i16, y as i16, w as i8, p as i8).to_vec())
    }
}

#[derive(Debug, Default)]
struct MouseShared {
    accum: Mutex<MouseAccum>,
    notify: Notify,
    ready: AtomicBool,
}

impl MouseShared {
    fn with<R>(&self, f: impl FnOnce(&mut MouseAccum) -> R) -> R {
        let mut g = self.accum.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }
}

/// Non-blocking handle feeding the virtual USB relative mouse. Deltas are
/// coalesced and flushed as interrupt IN reports at the endpoint poll rate.
#[derive(Clone, Debug)]
pub struct UsbRedirMouseHandle {
    shared: Arc<MouseShared>,
}

impl UsbRedirMouseHandle {
    /// Returns `true` while QEMU is connected and the guest polls the mouse.
    pub fn is_ready(&self) -> bool {
        self.shared.ready.load(Ordering::Acquire)
    }

    /// Queues a relative motion delta. Returns `false` (dropping the delta)
    /// when the guest is not polling, so callers can fall back.
    pub fn send_delta(&self, dx: i32, dy: i32) -> bool {
        if !self.is_ready() {
            return false;
        }
        if dx != 0 || dy != 0 {
            self.shared.with(|a| {
                a.dx = a.dx.saturating_add(i64::from(dx));
                a.dy = a.dy.saturating_add(i64::from(dy));
            });
            self.shared.notify.notify_one();
        }
        true
    }

    /// Sets the 5-button mask (bit 0 = left, 1 = right, 2 = middle, 3/4 = side).
    pub fn send_button(&self, mask: u8) -> bool {
        if !self.is_ready() {
            return false;
        }
        let changed = self.shared.with(|a| {
            let m = mask & 0x1F;
            let changed = a.buttons != m;
            a.buttons = m;
            a.buttons_dirty |= changed;
            changed
        });
        if changed {
            self.shared.notify.notify_one();
        }
        true
    }

    /// Queues vertical / horizontal wheel detents.
    pub fn send_wheel(&self, vertical: i32, horizontal: i32) -> bool {
        if !self.is_ready() {
            return false;
        }
        if vertical != 0 || horizontal != 0 {
            self.shared.with(|a| {
                a.wheel = a.wheel.saturating_add(i64::from(vertical));
                a.pan = a.pan.saturating_add(i64::from(horizontal));
            });
            self.shared.notify.notify_one();
        }
        true
    }
}

// ---------------------------------------------------------------------------
// Composite keyboard / tablet input
// ---------------------------------------------------------------------------

/// Maps a Linux evdev keycode to its USB HID Usage Tables 1.4 page-0x07 usage.
pub fn evdev_to_hid_usage(evdev_code: u32) -> Option<u8> {
    let usage = match evdev_code {
        1 => 0x29,                            // ESC
        2..=10 => (evdev_code + 0x1C) as u8,  // 1..9
        11 => 0x27,                           // 0
        12 => 0x2D,                           // MINUS
        13 => 0x2E,                           // EQUAL
        14 => 0x2A,                           // BACKSPACE
        15 => 0x2B,                           // TAB
        16 => 0x14,                           // Q
        17 => 0x1A,                           // W
        18 => 0x08,                           // E
        19 => 0x15,                           // R
        20 => 0x17,                           // T
        21 => 0x1C,                           // Y
        22 => 0x18,                           // U
        23 => 0x0C,                           // I
        24 => 0x12,                           // O
        25 => 0x13,                           // P
        26 => 0x2F,                           // LEFTBRACE
        27 => 0x30,                           // RIGHTBRACE
        28 => 0x28,                           // ENTER
        29 => 0xE0,                           // LEFTCTRL
        30 => 0x04,                           // A
        31 => 0x16,                           // S
        32 => 0x07,                           // D
        33 => 0x09,                           // F
        34 => 0x0A,                           // G
        35 => 0x0B,                           // H
        36 => 0x0D,                           // J
        37 => 0x0E,                           // K
        38 => 0x0F,                           // L
        39 => 0x33,                           // SEMICOLON
        40 => 0x34,                           // APOSTROPHE
        41 => 0x35,                           // GRAVE
        42 => 0xE1,                           // LEFTSHIFT
        43 => 0x31,                           // BACKSLASH
        44 => 0x1D,                           // Z
        45 => 0x1B,                           // X
        46 => 0x06,                           // C
        47 => 0x19,                           // V
        48 => 0x05,                           // B
        49 => 0x11,                           // N
        50 => 0x10,                           // M
        51 => 0x36,                           // COMMA
        52 => 0x37,                           // DOT
        53 => 0x38,                           // SLASH
        54 => 0xE5,                           // RIGHTSHIFT
        55 => 0x55,                           // KPASTERISK
        56 => 0xE2,                           // LEFTALT
        57 => 0x2C,                           // SPACE
        58 => 0x39,                           // CAPSLOCK
        59..=68 => (evdev_code - 1) as u8,    // F1..F10 = 0x3A..0x43
        69 => 0x53,                           // NUMLOCK
        70 => 0x47,                           // SCROLLLOCK
        71 => 0x5F,                           // KP7
        72 => 0x60,                           // KP8
        73 => 0x61,                           // KP9
        74 => 0x56,                           // KPMINUS
        75 => 0x5C,                           // KP4
        76 => 0x5D,                           // KP5
        77 => 0x5E,                           // KP6
        78 => 0x57,                           // KPPLUS
        79 => 0x59,                           // KP1
        80 => 0x5A,                           // KP2
        81 => 0x5B,                           // KP3
        82 => 0x62,                           // KP0
        83 => 0x63,                           // KPDOT
        86 => 0x64,                           // 102ND / Keyboard Non-US Backslash
        87 => 0x44,                           // F11
        88 => 0x45,                           // F12
        89 => 0x87,                           // RO / Keyboard International1
        96 => 0x58,                           // KPENTER
        97 => 0xE4,                           // RIGHTCTRL
        98 => 0x54,                           // KPSLASH
        99 | 210 => 0x46,                     // SYSRQ / PRINT -> PrintScreen
        100 => 0xE6,                          // RIGHTALT
        102 => 0x4A,                          // HOME
        103 => 0x52,                          // UP
        104 => 0x4B,                          // PAGEUP
        105 => 0x50,                          // LEFT
        106 => 0x4F,                          // RIGHT
        107 => 0x4D,                          // END
        108 => 0x51,                          // DOWN
        109 => 0x4E,                          // PAGEDOWN
        110 => 0x49,                          // INSERT
        111 => 0x4C,                          // DELETE
        117 => 0x67,                          // KPEQUAL
        119 => 0x48,                          // PAUSE
        121 => 0x85,                          // KPCOMMA / Keypad Comma
        124 => 0x89,                          // YEN / Keyboard International3
        125 => 0xE3,                          // LEFTMETA / Left GUI (Super / Command)
        126 => 0xE7,                          // RIGHTMETA / Right GUI
        127 | 139 => 0x65,                    // COMPOSE / MENU -> Application
        183..=194 => (evdev_code - 79) as u8, // F13..F24 = 0x68..0x73
        _ => return None,
    };
    Some(usage)
}

pub const KEYBOARD_QUEUE_CAPACITY: usize = 256;
pub const TABLET_QUEUE_CAPACITY: usize = 256;
const MAX_TRACKED_KEYS: usize = 16;

#[derive(Debug, Default)]
struct KeyboardState {
    modifiers: u8,
    held: Vec<u8>,
    queue: VecDeque<[u8; KEYBOARD_REPORT_LEN]>,
    leds: u8,
}

impl KeyboardState {
    fn report(&self) -> [u8; KEYBOARD_REPORT_LEN] {
        let mut report = [0u8; KEYBOARD_REPORT_LEN];
        report[0] = self.modifiers;
        if self.held.len() > 6 {
            report[2..].fill(0x01);
        } else {
            report[2..2 + self.held.len()].copy_from_slice(&self.held);
        }
        report
    }

    fn enqueue_current(&mut self) {
        if self.queue.len() == KEYBOARD_QUEUE_CAPACITY {
            self.queue.pop_front();
        }
        self.queue.push_back(self.report());
    }

    fn key_usage(&mut self, usage: u8, down: bool) -> bool {
        if (0xE0..=0xE7).contains(&usage) {
            let bit = 1 << (usage - 0xE0);
            let held = self.modifiers & bit != 0;
            if down == held {
                return false;
            }
            if down {
                self.modifiers |= bit;
            } else {
                self.modifiers &= !bit;
            }
        } else {
            let position = self.held.iter().position(|&key| key == usage);
            match (down, position) {
                (true, Some(_)) | (false, None) => return false,
                (true, None) => {
                    if self.held.len() == MAX_TRACKED_KEYS {
                        return false;
                    }
                    self.held.push(usage);
                }
                (false, Some(index)) => {
                    self.held.remove(index);
                }
            }
        }
        self.enqueue_current();
        true
    }

    fn release_all(&mut self) -> bool {
        if self.modifiers == 0 && self.held.is_empty() {
            return false;
        }
        self.modifiers = 0;
        self.held.clear();
        self.enqueue_current();
        true
    }
}

/// Encodes `[buttons, x_lo, x_hi, y_lo, y_hi, wheel, hwheel]`.
pub fn encode_tablet_report(
    buttons: u8,
    x: u16,
    y: u16,
    wheel: i8,
    hwheel: i8,
) -> [u8; TABLET_REPORT_LEN] {
    let x = x.min(32767).to_le_bytes();
    let y = y.min(32767).to_le_bytes();
    [
        buttons & 0x1F,
        x[0],
        x[1],
        y[0],
        y[1],
        wheel as u8,
        hwheel as u8,
    ]
}

#[derive(Debug, Default)]
struct TabletState {
    x: u16,
    y: u16,
    pending_xy: bool,
    wheel: i64,
    hwheel: i64,
    buttons: u8,
    discrete: VecDeque<[u8; TABLET_REPORT_LEN]>,
}

impl TabletState {
    fn pending(&self) -> bool {
        !self.discrete.is_empty() || self.pending_xy || self.wheel != 0 || self.hwheel != 0
    }

    fn enqueue_button_report(&mut self) {
        let wheel = self.wheel.clamp(-127, 127);
        let hwheel = self.hwheel.clamp(-127, 127);
        self.wheel -= wheel;
        self.hwheel -= hwheel;
        self.pending_xy = false;
        if self.discrete.len() == TABLET_QUEUE_CAPACITY {
            self.discrete.pop_front();
        }
        self.discrete.push_back(encode_tablet_report(
            self.buttons,
            self.x,
            self.y,
            wheel as i8,
            hwheel as i8,
        ));
    }

    fn abs(&mut self, x: u16, y: u16) {
        self.x = x.min(32767);
        self.y = y.min(32767);
        self.pending_xy = true;
    }

    fn button(&mut self, btn: u8, down: bool) -> bool {
        if btn >= 5 {
            return false;
        }
        let bit = 1 << btn;
        let held = self.buttons & bit != 0;
        if down == held {
            return false;
        }
        if down {
            self.buttons |= bit;
        } else {
            self.buttons &= !bit;
        }
        self.enqueue_button_report();
        true
    }

    fn wheel(&mut self, vertical: i8, horizontal: i8) {
        self.wheel = self.wheel.saturating_add(i64::from(vertical));
        self.hwheel = self.hwheel.saturating_add(i64::from(horizontal));
    }

    fn take_report(&mut self) -> Option<[u8; TABLET_REPORT_LEN]> {
        if let Some(report) = self.discrete.pop_front() {
            return Some(report);
        }
        if !self.pending() {
            return None;
        }
        let wheel = self.wheel.clamp(-127, 127);
        let hwheel = self.hwheel.clamp(-127, 127);
        self.wheel -= wheel;
        self.hwheel -= hwheel;
        self.pending_xy = false;
        Some(encode_tablet_report(
            self.buttons,
            self.x,
            self.y,
            wheel as i8,
            hwheel as i8,
        ))
    }

    fn release_all(&mut self) -> bool {
        let changed = self.buttons != 0;
        self.buttons = 0;
        self.pending_xy = false;
        self.wheel = 0;
        self.hwheel = 0;
        if changed {
            self.enqueue_button_report();
        }
        changed
    }
}

#[derive(Debug, Default)]
struct RelativeInputState {
    accum: MouseAccum,
    discrete_buttons: VecDeque<u8>,
}

impl RelativeInputState {
    fn pending(&self) -> bool {
        !self.discrete_buttons.is_empty() || self.accum.pending()
    }

    fn button(&mut self, btn: u8, down: bool) -> bool {
        if btn >= 5 {
            return false;
        }
        let bit = 1 << btn;
        let held = self.accum.buttons & bit != 0;
        if down == held {
            return false;
        }
        if down {
            self.accum.buttons |= bit;
        } else {
            self.accum.buttons &= !bit;
        }
        if self.discrete_buttons.len() == TABLET_QUEUE_CAPACITY {
            self.discrete_buttons.pop_front();
        }
        self.discrete_buttons.push_back(self.accum.buttons);
        true
    }

    fn take_report(&mut self, boot: bool) -> Option<Vec<u8>> {
        if let Some(buttons) = self.discrete_buttons.pop_front() {
            self.accum.buttons = buttons;
            self.accum.buttons_dirty = false;
            return Some(if boot {
                vec![buttons & 0x07, 0, 0]
            } else {
                encode_mouse_report(buttons, 0, 0, 0, 0).to_vec()
            });
        }
        self.accum.take_report(boot)
    }

    fn release_all(&mut self) -> bool {
        let changed = self.accum.buttons != 0 || !self.discrete_buttons.is_empty();
        self.accum.dx = 0;
        self.accum.dy = 0;
        self.accum.wheel = 0;
        self.accum.pan = 0;
        self.accum.buttons = 0;
        self.accum.buttons_dirty = false;
        if changed {
            if self.discrete_buttons.len() == TABLET_QUEUE_CAPACITY {
                self.discrete_buttons.pop_front();
            }
            self.discrete_buttons.push_back(0);
        }
        changed
    }
}

#[derive(Debug, Default)]
struct InputShared {
    keyboard: Mutex<KeyboardState>,
    tablet: Mutex<TabletState>,
    relative: Mutex<RelativeInputState>,
    notify: Notify,
}

fn linux_button_index(linux_button: u32) -> Option<u8> {
    match linux_button {
        0x110..=0x114 => u8::try_from(linux_button - 0x110).ok(),
        _ => None,
    }
}

/// Thread-safe host-input handle for keyboard, absolute tablet, and relative HID.
#[derive(Clone, Debug)]
pub struct UsbRedirInput {
    shared: Arc<InputShared>,
    connected: Arc<AtomicBool>,
}

impl UsbRedirInput {
    fn new() -> Self {
        Self {
            shared: Arc::new(InputShared::default()),
            connected: Arc::new(AtomicBool::new(false)),
        }
    }

    fn clear(&self) {
        self.connected.store(false, Ordering::Release);
        *self
            .shared
            .keyboard
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = KeyboardState::default();
        *self.shared.tablet.lock().unwrap_or_else(|e| e.into_inner()) = TabletState::default();
        *self
            .shared
            .relative
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = RelativeInputState::default();
    }

    /// Returns `true` after guest configuration and the first HID interrupt poll.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// Queues an evdev key transition for the NKRO keyboard interface.
    pub fn key(&self, evdev_code: u32, pressed: bool) {
        if !self.is_connected() {
            return;
        }
        let Some(usage) = evdev_to_hid_usage(evdev_code) else {
            return;
        };
        let changed = self
            .shared
            .keyboard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .key_usage(usage, pressed);
        if changed {
            self.shared.notify.notify_one();
        }
    }

    /// Moves the absolute tablet in the inclusive `0..=32767` coordinate space.
    pub fn tablet_move(&self, x: u16, y: u16) {
        if !self.is_connected() {
            return;
        }
        self.shared
            .tablet
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .abs(x, y);
        self.shared.notify.notify_one();
    }

    /// Changes one of the tablet's five buttons using its Linux button code.
    pub fn tablet_button(&self, linux_button: u32, pressed: bool) {
        if !self.is_connected() {
            return;
        }
        let Some(button) = linux_button_index(linux_button) else {
            return;
        };
        let changed = self
            .shared
            .tablet
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .button(button, pressed);
        if changed {
            self.shared.notify.notify_one();
        }
    }

    /// Queues vertical and horizontal tablet wheel detents.
    pub fn tablet_wheel(&self, vertical: i8, horizontal: i8) {
        if !self.is_connected() || (vertical == 0 && horizontal == 0) {
            return;
        }
        self.shared
            .tablet
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .wheel(vertical, horizontal);
        self.shared.notify.notify_one();
    }

    /// Accumulates signed 16-bit relative mouse motion.
    pub fn rel_move(&self, dx: i16, dy: i16) {
        if !self.is_connected() || (dx == 0 && dy == 0) {
            return;
        }
        let mut state = self
            .shared
            .relative
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.accum.dx = state.accum.dx.saturating_add(i64::from(dx));
        state.accum.dy = state.accum.dy.saturating_add(i64::from(dy));
        drop(state);
        self.shared.notify.notify_one();
    }

    /// Changes one of the relative mouse's five buttons using its Linux button code.
    pub fn rel_button(&self, linux_button: u32, pressed: bool) {
        if !self.is_connected() {
            return;
        }
        let Some(button) = linux_button_index(linux_button) else {
            return;
        };
        let changed = self
            .shared
            .relative
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .button(button, pressed);
        if changed {
            self.shared.notify.notify_one();
        }
    }

    /// Queues vertical and horizontal relative-mouse wheel detents.
    pub fn rel_wheel(&self, vertical: i8, horizontal: i8) {
        if !self.is_connected() || (vertical == 0 && horizontal == 0) {
            return;
        }
        let mut state = self
            .shared
            .relative
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.accum.wheel = state.accum.wheel.saturating_add(i64::from(vertical));
        state.accum.pan = state.accum.pan.saturating_add(i64::from(horizontal));
        drop(state);
        self.shared.notify.notify_one();
    }

    /// Releases all held input on every interface and discards pending motion.
    pub fn release_all(&self) {
        let keyboard = self
            .shared
            .keyboard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release_all();
        let tablet = self
            .shared
            .tablet
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release_all();
        let relative = self
            .shared
            .relative
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release_all();
        if keyboard || tablet || relative {
            self.shared.notify.notify_one();
        }
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(connected: bool) -> Arc<Self> {
        Arc::new(Self {
            shared: Arc::new(InputShared::default()),
            connected: Arc::new(AtomicBool::new(connected)),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_connected_for_test(&self, connected: bool) {
        self.connected.store(connected, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn take_keyboard_reports_for_test(&self) -> Vec<[u8; KEYBOARD_REPORT_LEN]> {
        self.shared
            .keyboard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queue
            .drain(..)
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn take_tablet_reports_for_test(&self) -> Vec<[u8; TABLET_REPORT_LEN]> {
        let mut state = self.shared.tablet.lock().unwrap_or_else(|e| e.into_inner());
        let mut reports = Vec::new();
        while let Some(report) = state.take_report() {
            reports.push(report);
        }
        reports
    }

    #[cfg(test)]
    pub(crate) fn take_relative_reports_for_test(&self) -> Vec<Vec<u8>> {
        let mut state = self
            .shared
            .relative
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut reports = Vec::new();
        while state.pending() {
            if let Some(report) = state.take_report(false) {
                reports.push(report);
            }
        }
        reports
    }
}

// ---------------------------------------------------------------------------
// Gamepad / webcam handles
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct RumbleShared {
    tx: watch::Sender<RumbleState>,
}

impl RumbleShared {
    fn publish(&self, state: RumbleState) {
        self.tx.send_if_modified(|current| {
            let changed = (current.weak, current.strong, current.led)
                != (state.weak, state.strong, state.led);
            if *current != state {
                *current = state;
            }
            changed
        });
    }
}

/// Reusable, non-blocking receive handle for guest DS4 motor/lightbar updates.
#[derive(Clone, Debug)]
pub struct UsbRedirRumbleHandle {
    shared: Arc<RumbleShared>,
}

impl UsbRedirRumbleHandle {
    /// Subscribes to coalesced changes. The initial value is already seen;
    /// call `changed()` to await the first guest output report.
    pub fn subscribe(&self) -> watch::Receiver<RumbleState> {
        self.shared.tx.subscribe()
    }

    /// Returns the most recently decoded output report.
    pub fn state(&self) -> RumbleState {
        *self.shared.tx.borrow()
    }

    #[cfg(test)]
    pub(crate) fn publish_for_test(&self, state: RumbleState) {
        self.shared.publish(state);
    }
}

#[derive(Debug)]
struct GamepadShared {
    tx: watch::Sender<Ds4State>,
    ready: AtomicBool,
}

/// Handle publishing the latest [`Ds4State`] to the virtual DS4.
#[derive(Clone, Debug)]
pub struct UsbRedirGamepadHandle {
    shared: Arc<GamepadShared>,
}

impl UsbRedirGamepadHandle {
    /// Publishes `state` (no-op if unchanged).
    pub fn set_state(&self, state: Ds4State) {
        self.shared.tx.send_if_modified(|cur| {
            if cur.same_input(&state) {
                false
            } else {
                *cur = state;
                true
            }
        });
    }

    /// Returns the last published state.
    pub fn state(&self) -> Ds4State {
        *self.shared.tx.borrow()
    }

    /// Subscribes to state changes from the Selkies gamepad socket.
    pub fn subscribe(&self) -> watch::Receiver<Ds4State> {
        self.shared.tx.subscribe()
    }

    /// Returns `true` while the guest polls the DS4 interrupt IN endpoint.
    pub fn is_ready(&self) -> bool {
        self.shared.ready.load(Ordering::Acquire)
    }
}

type FrameSlot = Option<Arc<[u8]>>;

/// Maximum accepted size of one MJPEG frame, including SOI and EOI markers.
pub const MAX_MJPEG_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
struct WebcamShared {
    tx: watch::Sender<FrameSlot>,
    streaming: AtomicBool,
    resolution: AtomicU32,
}

/// Handle feeding MJPEG frames to the virtual UVC webcam.
#[derive(Clone, Debug)]
pub struct UsbRedirWebcamHandle {
    shared: Arc<WebcamShared>,
}

impl UsbRedirWebcamHandle {
    /// Publishes the latest MJPEG frame; it should match
    /// [`Self::negotiated_resolution`]. The engine repeats the last frame at
    /// 30 fps and shows a neutral grey placeholder until the first push.
    pub fn push_jpeg(&self, frame: Vec<u8>) {
        if frame.len() > MAX_MJPEG_FRAME_BYTES {
            warn!(
                target: "usbredir",
                "dropping oversized MJPEG frame ({} bytes)",
                frame.len()
            );
            return;
        }
        let committed = self.shared.resolution.load(Ordering::Acquire);
        if committed != 0
            && let Some((width, height)) = parse_jpeg_dimensions(&frame)
        {
            let expected = ((committed >> 16) as u16, committed as u16);
            if (width, height) != expected {
                warn!(
                    target: "usbredir",
                    "dropping MJPEG frame {width}x{height} outside UVC commit {}x{}",
                    expected.0,
                    expected.1
                );
                return;
            }
        }
        self.shared.tx.send_replace(Some(Arc::from(frame)));
    }

    /// Returns the most recently accepted JPEG frame.
    pub fn latest_jpeg(&self) -> Option<Arc<[u8]>> {
        self.shared.tx.borrow().clone()
    }

    /// Returns `true` while the guest has a committed, running stream.
    pub fn is_streaming(&self) -> bool {
        self.shared.streaming.load(Ordering::Acquire)
    }

    /// Returns the `(width, height)` committed by the guest, if streaming.
    pub fn negotiated_resolution(&self) -> Option<(u16, u16)> {
        let v = self.shared.resolution.load(Ordering::Acquire);
        (self.is_streaming() && v != 0).then_some(((v >> 16) as u16, v as u16))
    }
}

/// Shared host-side handles consumed by one virtual USB role.
///
/// Construct a bundle with [`UsbRoleHandles::for_role`] and clone it into the
/// session and its Selkies source adapter. The handles use watch channels and
/// atomics, so publishing never waits for the USB session.
#[derive(Clone, Debug, Default)]
pub struct UsbRoleHandles {
    /// Keyboard, tablet, and mouse state for HID roles.
    pub input: Option<UsbRedirInput>,
    /// Latest DS4 input state.
    pub gamepad: Option<UsbRedirGamepadHandle>,
    /// Guest DS4 rumble and lightbar updates.
    pub rumble: Option<UsbRedirRumbleHandle>,
    /// Latest webcam JPEG frame.
    pub webcam: Option<UsbRedirWebcamHandle>,
}

impl UsbRoleHandles {
    /// Creates the handles required by `role`.
    pub fn for_role(role: UsbRole) -> Self {
        match role {
            UsbRole::HidComposite | UsbRole::Keyboard | UsbRole::Tablet | UsbRole::Mouse => Self {
                input: Some(UsbRedirInput::new()),
                ..Self::default()
            },
            UsbRole::Gamepad => Self {
                gamepad: Some(UsbRedirGamepadHandle {
                    shared: Arc::new(GamepadShared {
                        tx: watch::channel(Ds4State::default()).0,
                        ready: AtomicBool::new(false),
                    }),
                }),
                rumble: Some(UsbRedirRumbleHandle {
                    shared: Arc::new(RumbleShared {
                        tx: watch::channel(RumbleState::default()).0,
                    }),
                }),
                ..Self::default()
            },
            UsbRole::Webcam => Self {
                webcam: Some(UsbRedirWebcamHandle {
                    shared: Arc::new(WebcamShared {
                        tx: watch::channel(None).0,
                        streaming: AtomicBool::new(false),
                        resolution: AtomicU32::new(0),
                    }),
                }),
                ..Self::default()
            },
        }
    }
}

/// Reads JPEG dimensions from the first valid SOF0, SOF1, or SOF2 marker.
/// Returns `None` for malformed input and for synthetic frames without a SOF marker.
pub fn parse_jpeg_dimensions(jpeg: &[u8]) -> Option<(u16, u16)> {
    if jpeg.get(..2)? != [0xFF, 0xD8] {
        return None;
    }
    let mut offset = 2usize;
    while offset < jpeg.len() {
        if jpeg[offset] != 0xFF {
            return None;
        }
        while jpeg.get(offset) == Some(&0xFF) {
            offset += 1;
        }
        let marker = *jpeg.get(offset)?;
        offset += 1;
        if marker == 0xD9 || marker == 0xDA || marker == 0x00 {
            return None;
        }
        if marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        let length = usize::from(u16::from_be_bytes([
            *jpeg.get(offset)?,
            *jpeg.get(offset + 1)?,
        ]));
        if length < 2 || offset.checked_add(length)? > jpeg.len() {
            return None;
        }
        if (0xC0..=0xC2).contains(&marker) {
            if length < 11 {
                return None;
            }
            let components = usize::from(jpeg[offset + 7]);
            if components == 0 || length != 8 + 3 * components {
                return None;
            }
            let height = u16::from_be_bytes([jpeg[offset + 3], jpeg[offset + 4]]);
            let width = u16::from_be_bytes([jpeg[offset + 5], jpeg[offset + 6]]);
            return (width > 0 && height > 0).then_some((width, height));
        }
        offset += length;
    }
    None
}

fn jpeg_matches_resolution(jpeg: &[u8], expected: (u16, u16)) -> bool {
    parse_jpeg_dimensions(jpeg).is_none_or(|dimensions| dimensions == expected)
}

/// Incremental SOI..EOI splitter for raw MJPEG streams. Garbage between frames
/// and oversized frames are discarded without allowing the input buffer to
/// exceed [`MAX_MJPEG_FRAME_BYTES`].
#[derive(Debug, Default)]
pub struct MjpegStreamParser {
    buf: Vec<u8>,
    previous: u8,
    in_frame: bool,
    discarding: bool,
}

impl MjpegStreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes an arbitrary byte chunk and returns every complete JPEG frame.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        for &byte in chunk {
            if self.discarding {
                if self.previous == 0xFF && byte == 0xD9 {
                    self.discarding = false;
                    self.previous = 0;
                } else {
                    self.previous = byte;
                }
                continue;
            }
            if !self.in_frame {
                if self.previous == 0xFF && byte == 0xD8 {
                    self.buf.clear();
                    self.buf.extend_from_slice(&[0xFF, 0xD8]);
                    self.in_frame = true;
                }
                self.previous = byte;
                continue;
            }

            if self.previous == 0xFF && byte == 0xD9 {
                if self.buf.len() < MAX_MJPEG_FRAME_BYTES {
                    self.buf.push(byte);
                    frames.push(std::mem::take(&mut self.buf));
                } else {
                    self.buf.clear();
                }
                self.in_frame = false;
                self.previous = 0;
                continue;
            }
            if self.buf.len() == MAX_MJPEG_FRAME_BYTES {
                self.buf.clear();
                self.in_frame = false;
                self.discarding = true;
                self.previous = byte;
                continue;
            }
            self.buf.push(byte);
            self.previous = byte;
        }
        frames
    }
}

// ---------------------------------------------------------------------------
// UVC
// ---------------------------------------------------------------------------

/// UVC 1.1 video probe & commit control (26 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UvcProbe {
    pub hint: u16,
    pub format_index: u8,
    pub frame_index: u8,
    pub frame_interval: u32,
    pub key_frame_rate: u16,
    pub p_frame_rate: u16,
    pub comp_quality: u16,
    pub comp_window_size: u16,
    pub delay: u16,
    pub max_video_frame_size: u32,
    pub max_payload_transfer_size: u32,
}

/// UVC 1.0 probe/commit control length (minimum valid payload).
pub const UVC_PROBE_LEN: usize = 26;
/// UVC 1.1 probe/commit control length (advertised by `bcdUVC = 0x0110`).
pub const UVC_PROBE_LEN_1_1: usize = 34;
/// UVC 1.5 probe/commit control length (accepted and zero-padded on `GET_*`).
pub const UVC_PROBE_LEN_1_5: usize = 48;
pub const UVC_REQUEST_ERROR_NONE: u8 = 0x00;
pub const UVC_REQUEST_ERROR_OUT_OF_RANGE: u8 = 0x04;
pub const UVC_REQUEST_ERROR_INVALID_REQUEST: u8 = 0x06;

impl UvcProbe {
    /// Returns the device's preferred settings for `frame_index` (1-based).
    pub fn for_frame(frame_index: u8) -> Self {
        let idx = if (1..=UVC_FRAME_SIZES.len() as u8).contains(&frame_index) {
            frame_index
        } else {
            1
        };
        let (w, h) = UVC_FRAME_SIZES[usize::from(idx) - 1];
        Self {
            hint: 0x0001,
            format_index: 1,
            frame_index: idx,
            frame_interval: UVC_FRAME_INTERVAL,
            max_video_frame_size: u32::from(w) * u32::from(h) * 2,
            max_payload_transfer_size: UVC_MAX_PAYLOAD_TRANSFER,
            ..Self::default()
        }
    }

    /// Clamps a host proposal onto supported values (format 1, known frame,
    /// 30 fps) keeping host-chosen hints.
    pub fn negotiate(proposed: &Self) -> Self {
        Self {
            hint: proposed.hint,
            key_frame_rate: proposed.key_frame_rate,
            p_frame_rate: proposed.p_frame_rate,
            comp_quality: proposed.comp_quality,
            comp_window_size: proposed.comp_window_size,
            ..Self::for_frame(proposed.frame_index)
        }
    }

    pub fn resolution(&self) -> (u16, u16) {
        UVC_FRAME_SIZES[usize::from(self.frame_index.clamp(1, UVC_FRAME_SIZES.len() as u8)) - 1]
    }

    pub fn encode(&self) -> [u8; UVC_PROBE_LEN] {
        let mut o = [0u8; UVC_PROBE_LEN];
        o[0..2].copy_from_slice(&self.hint.to_le_bytes());
        o[2] = self.format_index;
        o[3] = self.frame_index;
        o[4..8].copy_from_slice(&self.frame_interval.to_le_bytes());
        o[8..10].copy_from_slice(&self.key_frame_rate.to_le_bytes());
        o[10..12].copy_from_slice(&self.p_frame_rate.to_le_bytes());
        o[12..14].copy_from_slice(&self.comp_quality.to_le_bytes());
        o[14..16].copy_from_slice(&self.comp_window_size.to_le_bytes());
        o[16..18].copy_from_slice(&self.delay.to_le_bytes());
        o[18..22].copy_from_slice(&self.max_video_frame_size.to_le_bytes());
        o[22..26].copy_from_slice(&self.max_payload_transfer_size.to_le_bytes());
        o
    }

    /// Encodes the probe/commit control for a host `GET_*` request of `wLength`
    /// bytes: 26-byte UVC 1.0 base, 34-byte UVC 1.1 extension (48 MHz clock +
    /// FID/EOF framing info), and zero-padded up to 48 bytes for UVC 1.5 hosts.
    pub fn encode_for_len(&self, requested_len: usize) -> Vec<u8> {
        let len = if requested_len == 0 {
            UVC_PROBE_LEN_1_1
        } else {
            requested_len.clamp(UVC_PROBE_LEN, UVC_PROBE_LEN_1_5)
        };
        let mut out = vec![0u8; len];
        out[..UVC_PROBE_LEN].copy_from_slice(&self.encode());
        if len >= UVC_PROBE_LEN_1_1 {
            out[26..30].copy_from_slice(&48_000_000u32.to_le_bytes()); // dwClockFrequency
            out[30] = 0x03; // bmFramingInfo: FID + EOF supported
            out[31] = 1; // bPreferedVersion
            out[32] = 1; // bMinVersion
            out[33] = 1; // bMaxVersion
        }
        out
    }

    /// Decodes up to 26 bytes (missing trailing fields read as zero).
    pub fn decode(data: &[u8]) -> Self {
        let mut b = [0u8; UVC_PROBE_LEN];
        let n = data.len().min(UVC_PROBE_LEN);
        b[..n].copy_from_slice(&data[..n]);
        Self {
            hint: le16(&b, 0),
            format_index: b[2],
            frame_index: b[3],
            frame_interval: le32(&b, 4),
            key_frame_rate: le16(&b, 8),
            p_frame_rate: le16(&b, 10),
            comp_quality: le16(&b, 12),
            comp_window_size: le16(&b, 14),
            delay: le16(&b, 16),
            max_video_frame_size: le32(&b, 18),
            max_payload_transfer_size: le32(&b, 22),
        }
    }
}

fn decode_uvc_set_cur(data: &[u8]) -> Result<UvcProbe, u8> {
    if !matches!(
        data.len(),
        UVC_PROBE_LEN | UVC_PROBE_LEN_1_1 | UVC_PROBE_LEN_1_5
    ) {
        return Err(UVC_REQUEST_ERROR_INVALID_REQUEST);
    }
    let probe = UvcProbe::decode(data);
    if probe.format_index != 1 || !(1..=UVC_FRAME_SIZES.len() as u8).contains(&probe.frame_index) {
        return Err(UVC_REQUEST_ERROR_OUT_OF_RANGE);
    }
    Ok(probe)
}

/// UVC payload header length used by this device (PTS + SCR present).
pub const UVC_PAYLOAD_HEADER_LEN: usize = 12;
pub const UVC_BFH_FID: u8 = 0x01;
pub const UVC_BFH_EOF: u8 = 0x02;
pub const UVC_BFH_PTS: u8 = 0x04;
pub const UVC_BFH_SCR: u8 = 0x08;
pub const UVC_BFH_EOH: u8 = 0x80;

/// Splits one MJPEG frame into UVC payloads of at most `max_payload` bytes,
/// each prefixed by a 12-byte header carrying `fid` and, on the last
/// payload, the EOF bit.
pub fn frame_uvc_mjpeg_packets(mjpeg: &[u8], fid: bool, max_payload: usize) -> Vec<Vec<u8>> {
    frame_uvc_mjpeg_packets_at(mjpeg, fid, max_payload, 0, 0, 0)
}

/// Pads a complete JPEG (`0xFF 0xD8` .. `0xFF 0xD9`) with one or more valid
/// ITU-T T.81 COM segments (`0xFF 0xFE`) right before EOI so its byte length is
/// a non-zero multiple of `body` (`dwMaxPayloadTransferSize - 12`). This ensures
/// every UVC Bulk IN transfer fills `dwMaxPayloadTransferSize` (required by
/// macOS Sonoma `UVCAssistant` / `AppleUSBVideo`, which drops short bulk
/// transfers). Non-JPEG slices are returned unchanged.
fn pad_jpeg_for_uvc_bulk<'a>(mjpeg: &'a [u8], body: usize) -> std::borrow::Cow<'a, [u8]> {
    if body < 4
        || mjpeg.len() < 4
        || !mjpeg.starts_with(&[0xFF, 0xD8])
        || !mjpeg.ends_with(&[0xFF, 0xD9])
    {
        return std::borrow::Cow::Borrowed(mjpeg);
    }
    let rem = mjpeg.len() % body;
    if rem == 0 {
        return std::borrow::Cow::Borrowed(mjpeg);
    }
    let mut pad = body - rem;
    if pad < 4 {
        pad += body;
    }
    let mut out = Vec::with_capacity(mjpeg.len() + pad);
    out.extend_from_slice(&mjpeg[..mjpeg.len() - 2]);
    let mut remaining = pad;
    while remaining > 0 {
        // Max single COM segment: 2-byte marker + 65535-byte length field = 65537 bytes.
        // Leave >= 4 bytes if another segment will follow.
        let seg_total = if remaining <= 65_537 {
            remaining
        } else {
            65_537.min(remaining - 4)
        };
        let seg_len = (seg_total - 2) as u16;
        out.extend_from_slice(&[0xFF, 0xFE]);
        out.extend_from_slice(&seg_len.to_be_bytes());
        out.resize(out.len() + (seg_total - 4), 0);
        remaining -= seg_total;
    }
    out.extend_from_slice(&[0xFF, 0xD9]);
    std::borrow::Cow::Owned(out)
}

fn frame_uvc_mjpeg_packets_at(
    mjpeg: &[u8],
    fid: bool,
    max_payload: usize,
    pts: u32,
    stc: u32,
    sof: u16,
) -> Vec<Vec<u8>> {
    let body = max_payload.max(UVC_PAYLOAD_HEADER_LEN + 1) - UVC_PAYLOAD_HEADER_LEN;
    let base = UVC_BFH_EOH | UVC_BFH_PTS | UVC_BFH_SCR | if fid { UVC_BFH_FID } else { 0 };
    let mut chunks: Vec<&[u8]> = mjpeg.chunks(body).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    let last = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            let mut p = Vec::with_capacity(UVC_PAYLOAD_HEADER_LEN + c.len());
            let flags = if i == last { base | UVC_BFH_EOF } else { base };
            p.extend_from_slice(&[UVC_PAYLOAD_HEADER_LEN as u8, flags]);
            p.extend_from_slice(&pts.to_le_bytes());
            p.extend_from_slice(&stc.to_le_bytes());
            p.extend_from_slice(&sof.to_le_bytes());
            p.extend_from_slice(c);
            p
        })
        .collect()
}

/// Builds a valid baseline 4:2:0 YCbCr JPEG of a uniform mid-grey frame
/// (single-code Huffman tables: every 8x8 block is DC-diff 0 + EOB).
pub fn placeholder_mjpeg(width: u16, height: u16) -> Vec<u8> {
    let mut j = vec![0xFF, 0xD8];
    // DQT: table 0, all ones.
    j.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    j.extend_from_slice(&[1u8; 64]);
    // SOF0: 8-bit, 3 components, Y 2x2, Cb/Cr 1x1, all quant table 0.
    let h = height.to_be_bytes();
    let w = width.to_be_bytes();
    j.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x11, 0x08, h[0], h[1], w[0], w[1], 0x03, 0x01, 0x22, 0x00, 0x02, 0x11,
        0x00, 0x03, 0x11, 0x00,
    ]);
    // DHT: DC table 0 and AC table 0, each a single 1-bit code for symbol 0.
    j.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x26]);
    for class in [0x00u8, 0x10] {
        j.push(class);
        let mut counts = [0u8; 16];
        counts[0] = 1;
        j.extend_from_slice(&counts);
        j.push(0x00);
    }
    // SOS: 3 components, all using table pair 0, full spectral range.
    j.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x0C, 0x03, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x3F, 0x00,
    ]);
    let mcus = usize::from(width).div_ceil(16) * usize::from(height).div_ceil(16);
    let bits = mcus * 6 * 2;
    let mut data = vec![0u8; bits.div_ceil(8)];
    let rem = bits % 8;
    if rem != 0
        && let Some(last) = data.last_mut()
    {
        *last = 0xFF >> rem;
    }
    j.extend_from_slice(&data);
    j.extend_from_slice(&[0xFF, 0xD9]);
    j
}

// ---------------------------------------------------------------------------
// Session state machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Setup {
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    length: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ctrl {
    In(Vec<u8>),
    Out,
    Stall,
}

#[derive(Debug, Clone, Copy)]
struct BulkRequest {
    id: u64,
    ep: u8,
    len: u32,
}

#[derive(Debug)]
struct Ds4Session {
    ep_in: u8,
    ep_out: u8,
    interval: Duration,
    next_at: Instant,
    dirty: bool,
    state: Ds4State,
    counter: u8,
    epoch: Instant,
}

#[derive(Debug)]
struct HidSession {
    iface: u8,
    ep_in: u8,
    interval: Duration,
    next_at: Instant,
}

#[derive(Debug)]
struct UvcSession {
    vs_iface: u8,
    ep_in: u8,
    probe: UvcProbe,
    commit: UvcProbe,
    vc_error: u8,
    streaming: bool,
    fid: bool,
    chunks: VecDeque<Vec<u8>>,
    offset: usize,
    next_frame_at: Instant,
    epoch: Instant,
    frame_rx: watch::Receiver<FrameSlot>,
    last_frame: FrameSlot,
    placeholder: Option<(u8, Arc<[u8]>)>,
}

impl UvcSession {
    fn stop(&mut self) {
        self.streaming = false;
        self.chunks.clear();
        self.offset = 0;
    }

    fn reset_transfer(&mut self, now: Instant) {
        self.chunks.clear();
        self.offset = 0;
        self.fid = false;
        self.next_frame_at = now;
    }

    fn load_next_frame(&mut self, now: Instant) {
        let expected = self.commit.resolution();
        if let Some(f) = self.frame_rx.borrow_and_update().clone() {
            if jpeg_matches_resolution(&f, expected) {
                self.last_frame = Some(f);
            } else {
                warn!(
                    target: "usbredir",
                    "ignoring MJPEG frame outside UVC commit {}x{}",
                    expected.0,
                    expected.1
                );
            }
        }
        let frame = match &self.last_frame {
            Some(f) if jpeg_matches_resolution(f, expected) => Arc::clone(f),
            _ => {
                let idx = self.commit.frame_index;
                match &self.placeholder {
                    Some((i, f)) if *i == idx => Arc::clone(f),
                    _ => {
                        let f: Arc<[u8]> = Arc::from(placeholder_mjpeg(expected.0, expected.1));
                        self.placeholder = Some((idx, Arc::clone(&f)));
                        f
                    }
                }
            }
        };
        let elapsed = now.saturating_duration_since(self.epoch);
        let pts = (elapsed.as_nanos() / 100) as u32;
        let stc = (elapsed.as_nanos() * u128::from(UVC_CLOCK_HZ) / 1_000_000_000) as u32;
        let sof = ((elapsed.as_micros() / 125) & 0x7FF) as u16;
        let max_payload = self.commit.max_payload_transfer_size.max(512) as usize;
        let body = max_payload.max(UVC_PAYLOAD_HEADER_LEN + 1) - UVC_PAYLOAD_HEADER_LEN;
        let padded = pad_jpeg_for_uvc_bulk(&frame, body);
        self.chunks.extend(frame_uvc_mjpeg_packets_at(
            &padded,
            self.fid,
            max_payload,
            pts,
            stc,
            sof,
        ));
        self.fid = !self.fid;
        let interval = Duration::from_nanos(u64::from(self.commit.frame_interval.max(1)) * 100);
        self.next_frame_at = (self.next_frame_at + interval).max(now);
    }
}

/// Per-device state shared across reconnects.
#[derive(Debug)]
struct DeviceRuntime {
    model: DeviceModel,
    gamepad: Option<Arc<GamepadShared>>,
    mouse: Option<Arc<MouseShared>>,
    input: Option<UsbRedirInput>,
    webcam: Option<Arc<WebcamShared>>,
    rumble: Option<Arc<RumbleShared>>,
}

impl DeviceRuntime {
    fn from_handles(role: UsbRole, handles: UsbRoleHandles) -> Result<Self, String> {
        let missing = |name: &str| format!("{} role is missing its {name} handle", role.as_str());
        let mut runtime = Self {
            model: DeviceModel::for_device(role),
            gamepad: None,
            mouse: None,
            input: None,
            webcam: None,
            rumble: None,
        };
        match role {
            UsbRole::HidComposite | UsbRole::Keyboard | UsbRole::Tablet | UsbRole::Mouse => {
                runtime.input = Some(handles.input.ok_or_else(|| missing("input"))?);
            }
            UsbRole::Gamepad => {
                let gamepad = handles.gamepad.ok_or_else(|| missing("gamepad"))?;
                let rumble = handles.rumble.ok_or_else(|| missing("rumble"))?;
                runtime.gamepad = Some(gamepad.shared);
                runtime.rumble = Some(rumble.shared);
            }
            UsbRole::Webcam => {
                let webcam = handles.webcam.ok_or_else(|| missing("webcam"))?;
                runtime.webcam = Some(webcam.shared);
            }
        }
        Ok(runtime)
    }

    fn clear_ready(&self) {
        if let Some(g) = &self.gamepad {
            g.ready.store(false, Ordering::Release);
        }
        if let Some(m) = &self.mouse {
            m.ready.store(false, Ordering::Release);
        }
        if let Some(input) = &self.input {
            input.clear();
        }
        if let Some(w) = &self.webcam {
            w.streaming.store(false, Ordering::Release);
            w.resolution.store(0, Ordering::Release);
        }
    }
}

/// One connected `usbredir` session (protocol state machine, no I/O).
struct Session<'a> {
    rt: &'a DeviceRuntime,
    wire: Wire,
    hello_done: bool,
    hello_deadline: Instant,
    peer_version: String,
    configuration: u8,
    alt: [u8; 8],
    hid_idle: [u8; 8],
    hid_protocol: [u8; 8],
    irq_active: u16,
    next_irq_id: u64,
    pending_bulk: VecDeque<BulkRequest>,
    disconnect_acked: bool,
    rumble_state: RumbleState,
    ds4: Option<Ds4Session>,
    mouse: Option<HidSession>,
    keyboard: Option<HidSession>,
    tablet: Option<HidSession>,
    uvc: Option<UvcSession>,
}

impl<'a> Session<'a> {
    fn new(rt: &'a DeviceRuntime, now: Instant) -> Self {
        let mut ds4 = None;
        let mut mouse = None;
        let mut keyboard = None;
        let mut tablet = None;
        let mut uvc = None;
        for f in &rt.model.funcs {
            match *f {
                Func::Ds4 {
                    iface: _,
                    ep_in,
                    ep_out,
                } => {
                    let state = rt
                        .gamepad
                        .as_ref()
                        .map_or_else(Ds4State::default, |g| *g.tx.borrow());
                    ds4 = Some(Ds4Session {
                        ep_in,
                        ep_out,
                        interval: rt.model.poll_interval(ep_in),
                        next_at: now,
                        dirty: false,
                        state,
                        counter: 0,
                        epoch: now,
                    });
                }
                Func::Mouse { iface, ep_in } => {
                    mouse = Some(HidSession {
                        iface,
                        ep_in,
                        interval: rt.model.poll_interval(ep_in),
                        next_at: now,
                    });
                }
                Func::Keyboard { iface, ep_in } => {
                    keyboard = Some(HidSession {
                        iface,
                        ep_in,
                        interval: rt.model.poll_interval(ep_in),
                        next_at: now,
                    });
                }
                Func::Tablet { iface, ep_in } => {
                    tablet = Some(HidSession {
                        iface,
                        ep_in,
                        interval: rt.model.poll_interval(ep_in),
                        next_at: now,
                    });
                }
                Func::Uvc {
                    vc_iface: _,
                    vs_iface,
                    ep_in,
                } => {
                    let frame_rx = rt.webcam.as_ref().map_or_else(
                        || watch::channel(None).1,
                        |w| {
                            let mut rx = w.tx.subscribe();
                            rx.mark_changed();
                            rx
                        },
                    );
                    uvc = Some(UvcSession {
                        vs_iface,
                        ep_in,
                        probe: UvcProbe::for_frame(1),
                        commit: UvcProbe::for_frame(1),
                        vc_error: UVC_REQUEST_ERROR_NONE,
                        streaming: false,
                        fid: false,
                        chunks: VecDeque::new(),
                        offset: 0,
                        next_frame_at: now,
                        epoch: now,
                        frame_rx,
                        last_frame: None,
                        placeholder: None,
                    });
                }
            }
        }
        let mut wire = Wire::default();
        wire.buf
            .extend_from_slice(&encode_hello(USBREDIR_VERSION_STRING, HOST_CAPS));
        Self {
            rt,
            wire,
            hello_done: false,
            hello_deadline: now + HELLO_TIMEOUT,
            peer_version: String::new(),
            configuration: 0,
            alt: [0; 8],
            hid_idle: [0; 8],
            hid_protocol: [1; 8],
            irq_active: 0,
            next_irq_id: 1,
            pending_bulk: VecDeque::new(),
            disconnect_acked: false,
            rumble_state: rt
                .rumble
                .as_ref()
                .map_or_else(RumbleState::default, |r| *r.tx.borrow()),
            ds4,
            mouse,
            keyboard,
            tablet,
            uvc,
        }
    }

    fn model(&self) -> &DeviceModel {
        &self.rt.model
    }

    fn irq_is_active(&self, ep: u8) -> bool {
        self.irq_active & (1 << (ep & 0x0F)) != 0
    }

    fn set_irq_active(&mut self, ep: u8, on: bool) {
        let bit = 1u16 << (ep & 0x0F);
        if on {
            self.irq_active |= bit;
        } else {
            self.irq_active &= !bit;
        }
        if let (Some(d), Some(g)) = (&mut self.ds4, &self.rt.gamepad)
            && d.ep_in == ep
        {
            g.ready.store(on, Ordering::Release);
            if on {
                d.dirty = true;
            }
        }
        if let (Some(m), Some(shared)) = (&self.mouse, &self.rt.mouse)
            && m.ep_in == ep
        {
            shared.ready.store(on, Ordering::Release);
            if !on {
                shared.with(|a| *a = MouseAccum::default());
            }
        }
        self.sync_input_ready();
    }

    fn sync_input_ready(&self) {
        let Some(input) = &self.rt.input else {
            return;
        };
        let polled = self.model().funcs.iter().any(|f| {
            let ep = match *f {
                Func::Keyboard { ep_in, .. }
                | Func::Tablet { ep_in, .. }
                | Func::Mouse { ep_in, .. } => ep_in,
                _ => return false,
            };
            self.irq_is_active(ep)
        });
        let ready = self.configuration == 1 && polled;
        let previous = input.connected.swap(ready, Ordering::AcqRel);
        if previous != ready {
            info!(
                target: "usbredir",
                "usbredir HID input readiness changed to {ready}"
            );
        }
    }

    fn set_uvc_streaming(&mut self, on: bool, now: Instant) {
        let Some(u) = &mut self.uvc else { return };
        if on {
            u.stop();
            u.streaming = true;
            u.next_frame_at = now;
        } else {
            u.stop();
        }
        if let Some(w) = &self.rt.webcam {
            let (width, height) = u.commit.resolution();
            w.resolution.store(
                (u32::from(width) << 16) | u32::from(height),
                Ordering::Release,
            );
            w.streaming.store(on, Ordering::Release);
        }
    }

    fn stop_all_streams(&mut self, now: Instant) {
        let eps: Vec<u8> = (0..16u8)
            .filter(|i| self.irq_active & (1 << i) != 0)
            .map(|i| 0x80 | i)
            .collect();
        for ep in eps {
            self.set_irq_active(ep, false);
        }
        self.set_uvc_streaming(false, now);
    }

    fn cancel_pending_bulk(&mut self) {
        while let Some(req) = self.pending_bulk.pop_front() {
            self.wire.bulk(req.id, req.ep, STATUS_CANCELLED, 0, &[]);
        }
    }

    fn set_alt_setting(&mut self, iface: u8, alt: u8, now: Instant) -> bool {
        if !self.model().has_interface(iface) || alt != 0 {
            return false;
        }
        self.alt[usize::from(iface & 7)] = alt;
        if self.uvc.as_ref().is_some_and(|u| u.vs_iface == iface) {
            self.set_uvc_streaming(false, now);
        }
        true
    }

    fn set_ds4_state(&mut self, st: Ds4State) {
        if let Some(d) = &mut self.ds4 {
            d.state = st;
            d.dirty = true;
        }
    }

    fn announce_device(&mut self) {
        let neg = self.wire.neg;
        let intf = self.model().interface_info_payload();
        let ep = self.model().ep_info_payload(neg.ep_info_len());
        let conn = self
            .model()
            .device_connect_payload(neg.device_connect_len());
        self.wire.packet(PKT_INTERFACE_INFO, 0, &intf, &[]);
        self.wire.packet(PKT_EP_INFO, 0, &ep, &[]);
        self.wire.packet(PKT_DEVICE_CONNECT, 0, &conn, &[]);
    }

    fn handle_packet(&mut self, ptype: u32, id: u64, p: &[u8], now: Instant) -> Result<(), String> {
        if !self.hello_done {
            if ptype != PKT_HELLO {
                return Err(format!("expected usbredir hello, got packet type {ptype}"));
            }
            let (version, caps) = parse_hello(p).ok_or("malformed usbredir hello")?;
            self.wire.neg = Negotiated { peer_caps: caps };
            self.hello_done = true;
            let neg = self.wire.neg;
            for (cap, name) in [
                (CAP_EP_INFO_MAX_PACKET_SIZE, "ep_info_max_packet_size"),
                (CAP_64BITS_IDS, "64bits_ids"),
                (CAP_32BITS_BULK_LENGTH, "32bits_bulk_length"),
            ] {
                if !neg.both(cap) {
                    warn!(
                        target: "usbredir",
                        "usbredir peer {version} lacks {name} capability required by xHCI"
                    );
                }
            }
            debug!(
                target: "usbredir",
                "usbredir hello received from {version} with caps {caps:#x}"
            );
            self.peer_version = version;
            self.announce_device();
            return Ok(());
        }

        let short = |what: &str| {
            warn!(
                target: "usbredir",
                "short usbredir {what} packet ignored ({} bytes)",
                p.len()
            )
        };
        match ptype {
            PKT_HELLO => warn!(target: "usbredir", "duplicate usbredir hello ignored"),
            PKT_RESET => {
                self.stop_all_streams(now);
                self.cancel_pending_bulk();
                self.configuration = 0;
                if let Some(input) = &self.rt.input {
                    input.clear();
                }
                self.alt = [0; 8];
                self.hid_protocol = [1; 8];
                self.hid_idle = [0; 8];
                self.rumble_state = RumbleState::default();
                if let Some(u) = &mut self.uvc {
                    u.probe = UvcProbe::for_frame(1);
                    u.commit = UvcProbe::for_frame(1);
                    u.vc_error = UVC_REQUEST_ERROR_NONE;
                    u.reset_transfer(now);
                }
                self.set_uvc_streaming(false, now);
            }
            PKT_SET_CONFIGURATION => {
                let Some(&cfg) = p.first() else {
                    short("set_configuration");
                    return Ok(());
                };
                let status = if cfg <= 1 {
                    self.stop_all_streams(now);
                    self.configuration = cfg;
                    if let Some(input) = &self.rt.input {
                        input.clear();
                    }
                    self.alt = [0; 8];
                    STATUS_SUCCESS
                } else {
                    STATUS_STALL
                };
                self.wire.packet(
                    PKT_CONFIGURATION_STATUS,
                    id,
                    &[status, self.configuration],
                    &[],
                );
            }
            PKT_GET_CONFIGURATION => {
                self.wire.packet(
                    PKT_CONFIGURATION_STATUS,
                    id,
                    &[STATUS_SUCCESS, self.configuration],
                    &[],
                );
            }
            PKT_SET_ALT_SETTING => {
                if p.len() < 2 {
                    short("set_alt_setting");
                    return Ok(());
                }
                let (iface, alt) = (p[0], p[1]);
                let ok = self.set_alt_setting(iface, alt, now);
                let status = if ok { STATUS_SUCCESS } else { STATUS_STALL };
                let cur = if ok { alt } else { 0xFF };
                self.wire
                    .packet(PKT_ALT_SETTING_STATUS, id, &[status, iface, cur], &[]);
            }
            PKT_GET_ALT_SETTING => {
                let Some(&iface) = p.first() else {
                    short("get_alt_setting");
                    return Ok(());
                };
                let (status, alt) = if self.model().has_interface(iface) {
                    (STATUS_SUCCESS, self.alt[usize::from(iface & 7)])
                } else {
                    (STATUS_INVAL, 0xFF)
                };
                self.wire
                    .packet(PKT_ALT_SETTING_STATUS, id, &[status, iface, alt], &[]);
            }
            PKT_START_ISO_STREAM | PKT_STOP_ISO_STREAM => {
                let ep = p.first().copied().unwrap_or(0);
                let status = if ptype == PKT_START_ISO_STREAM {
                    STATUS_STALL
                } else {
                    STATUS_SUCCESS
                };
                self.wire
                    .packet(PKT_ISO_STREAM_STATUS, id, &[status, ep], &[]);
            }
            PKT_START_INTERRUPT_RECEIVING => {
                let Some(&ep) = p.first() else {
                    short("start_interrupt_receiving");
                    return Ok(());
                };
                let valid = ep & 0x80 != 0
                    && self
                        .model()
                        .endpoint(ep)
                        .is_some_and(|e| e.ep_type == EP_TYPE_INTERRUPT);
                if valid {
                    self.set_irq_active(ep, true);
                }
                let status = if valid { STATUS_SUCCESS } else { STATUS_INVAL };
                self.wire
                    .packet(PKT_INTERRUPT_RECEIVING_STATUS, id, &[status, ep], &[]);
            }
            PKT_STOP_INTERRUPT_RECEIVING => {
                let Some(&ep) = p.first() else {
                    short("stop_interrupt_receiving");
                    return Ok(());
                };
                self.set_irq_active(ep, false);
                self.wire.packet(
                    PKT_INTERRUPT_RECEIVING_STATUS,
                    id,
                    &[STATUS_SUCCESS, ep],
                    &[],
                );
            }
            PKT_ALLOC_BULK_STREAMS | PKT_FREE_BULK_STREAMS => {
                // Not advertised (no `bulk_streams` cap): `bulk_streams_status`
                // = {endpoints: u32, no_streams: u32, status: u8} with a failure.
                let mut hdr = [0u8; 9];
                if let Some(eps) = p.get(..4) {
                    hdr[..4].copy_from_slice(eps);
                }
                hdr[8] = STATUS_STALL;
                self.wire.packet(PKT_BULK_STREAMS_STATUS, id, &hdr, &[]);
            }
            PKT_CANCEL_DATA_PACKET => {
                if let Some(pos) = self.pending_bulk.iter().position(|r| r.id == id) {
                    let req = self.pending_bulk.remove(pos).expect("index in range");
                    self.wire.bulk(req.id, req.ep, STATUS_CANCELLED, 0, &[]);
                }
            }
            PKT_FILTER_REJECT => {
                warn!(target: "usbredir", "QEMU usb-redir filter rejected the virtual device")
            }
            PKT_FILTER_FILTER => debug!(target: "usbredir", "usbredir peer filter rules received"),
            PKT_DEVICE_DISCONNECT_ACK => self.disconnect_acked = true,
            PKT_START_BULK_RECEIVING | PKT_STOP_BULK_RECEIVING => {
                debug!(
                    target: "usbredir",
                    "bulk receiving packet type {ptype} ignored because its capability was not advertised"
                );
            }
            PKT_CONTROL_PACKET => self.on_control(id, p, now),
            PKT_BULK_PACKET => self.on_bulk(id, p),
            PKT_ISO_PACKET => debug!(target: "usbredir", "iso packet ignored (no iso endpoints)"),
            PKT_INTERRUPT_PACKET => self.on_interrupt(id, p),
            other => debug!(
                target: "usbredir",
                "unhandled usbredir packet type {other} ignored"
            ),
        }
        Ok(())
    }

    fn on_control(&mut self, id: u64, p: &[u8], now: Instant) {
        if p.len() < CONTROL_HEADER_LEN {
            warn!(
                target: "usbredir",
                "short usbredir control packet ignored ({} bytes)",
                p.len()
            );
            return;
        }
        let setup = Setup {
            request_type: p[2],
            request: p[1],
            value: le16(p, 4),
            index: le16(p, 6),
            length: le16(p, 8),
        };
        let data = &p[CONTROL_HEADER_LEN..];
        let result = self.handle_control(setup, data, now);
        let v = setup.value.to_le_bytes();
        let i = setup.index.to_le_bytes();
        let mut hdr = [
            0,
            setup.request,
            setup.request_type,
            STATUS_SUCCESS,
            v[0],
            v[1],
            i[0],
            i[1],
            0,
            0,
        ];
        match result {
            Ctrl::In(mut d) => {
                d.truncate(usize::from(setup.length));
                hdr[0] = 0x80;
                hdr[8..10].copy_from_slice(&(d.len() as u16).to_le_bytes());
                self.wire.packet(PKT_CONTROL_PACKET, id, &hdr, &d);
            }
            Ctrl::Out => {
                hdr[8..10].copy_from_slice(&(data.len() as u16).to_le_bytes());
                self.wire.packet(PKT_CONTROL_PACKET, id, &hdr, &[]);
            }
            Ctrl::Stall => {
                hdr[0] = setup.request_type & 0x80;
                hdr[3] = STATUS_STALL;
                self.wire.packet(PKT_CONTROL_PACKET, id, &hdr, &[]);
            }
        }
    }

    fn handle_control(&mut self, s: Setup, data: &[u8], now: Instant) -> Ctrl {
        let dir_in = s.request_type & 0x80 != 0;
        let kind = (s.request_type >> 5) & 0x03;
        let recipient = s.request_type & 0x1F;
        match (kind, s.request) {
            (0, 0x06) if dir_in => self.get_descriptor(recipient, s.value, s.index),
            (0, 0x00) if dir_in => Ctrl::In(vec![0, 0]),
            (0, 0x01) => {
                if recipient == 2
                    && s.value == 0
                    && let Some(u) = &mut self.uvc
                    && u.ep_in == s.index as u8
                {
                    u.reset_transfer(now);
                }
                Ctrl::Out
            }
            (0, 0x03) | (0, 0x05) => Ctrl::Out,
            (0, 0x08) if dir_in => Ctrl::In(vec![self.configuration]),
            (0, 0x09) if s.value <= 1 => {
                self.stop_all_streams(now);
                self.configuration = s.value as u8;
                if let Some(input) = &self.rt.input {
                    input.clear();
                }
                Ctrl::Out
            }
            (0, 0x0A) if dir_in && self.model().has_interface(s.index as u8) => {
                Ctrl::In(vec![self.alt[usize::from(s.index & 7)]])
            }
            (0, 0x0B) => {
                if self.set_alt_setting(s.index as u8, s.value as u8, now) {
                    Ctrl::Out
                } else {
                    Ctrl::Stall
                }
            }
            (1, _) if recipient == 1 => self.class_interface_request(s, data, now),
            _ => Ctrl::Stall,
        }
    }

    fn get_descriptor(&self, recipient: u8, value: u16, index: u16) -> Ctrl {
        let dtype = (value >> 8) as u8;
        let didx = value as u8;
        let m = self.model();
        let out = match (recipient, dtype) {
            (0, DT_DEVICE) => Some(m.device_descriptor.clone()),
            (0, DT_CONFIG) if didx == 0 => Some(m.config_descriptor.clone()),
            (0, DT_STRING) => m.string_descriptor(didx),
            (1, DT_HID_REPORT) => m.hid_report_descriptor(index as u8).map(<[u8]>::to_vec),
            (1, DT_HID) => m
                .hid_report_descriptor(index as u8)
                .map(|d| hid_class_descriptor(d.len()).to_vec()),
            _ => None,
        };
        out.map_or(Ctrl::Stall, Ctrl::In)
    }

    fn class_interface_request(&mut self, s: Setup, data: &[u8], now: Instant) -> Ctrl {
        let iface = s.index as u8;
        match self.model().func_for_iface(iface) {
            Some(Func::Ds4 { .. })
            | Some(Func::Mouse { .. })
            | Some(Func::Keyboard { .. })
            | Some(Func::Tablet { .. }) => self.hid_request(s, data),
            Some(Func::Uvc { vc_iface, .. }) if vc_iface == iface => self.uvc_vc_request(s),
            Some(Func::Uvc { vs_iface, .. }) if vs_iface == iface => self.uvc_request(s, data, now),
            _ => Ctrl::Stall,
        }
    }

    fn hid_request(&mut self, s: Setup, data: &[u8]) -> Ctrl {
        let iface = s.index as u8;
        let slot = usize::from(iface & 7);
        let func = self.model().func_for_iface(iface);
        let report_type = (s.value >> 8) as u8;
        let report_id = s.value as u8;
        match s.request {
            0x01 => match (func, report_type) {
                (Some(Func::Ds4 { .. }), 1) => {
                    let st = self.ds4.as_ref().map(|d| d.state).unwrap_or_default();
                    Ctrl::In(encode_ds4_input_report(&st).to_vec())
                }
                (Some(Func::Ds4 { .. }), 3) => {
                    ds4_feature_report(report_id).map_or(Ctrl::Stall, Ctrl::In)
                }
                (Some(Func::Mouse { .. }), 1) => {
                    let buttons = self.rt.mouse.as_ref().map_or_else(
                        || {
                            self.rt.input.as_ref().map_or(0, |input| {
                                input
                                    .shared
                                    .relative
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .accum
                                    .buttons
                            })
                        },
                        |m| m.with(|a| a.buttons),
                    );
                    if self.hid_protocol[slot] == 0 {
                        Ctrl::In(vec![buttons & 0x07, 0, 0])
                    } else {
                        Ctrl::In(encode_mouse_report(buttons, 0, 0, 0, 0).to_vec())
                    }
                }
                (Some(Func::Keyboard { .. }), 1) => {
                    let state = self.rt.input.as_ref().map(|input| {
                        input
                            .shared
                            .keyboard
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .report()
                    });
                    state.map_or(Ctrl::Stall, |report| Ctrl::In(report.to_vec()))
                }
                (Some(Func::Keyboard { .. }), 2) => {
                    let leds = self.rt.input.as_ref().map(|input| {
                        input
                            .shared
                            .keyboard
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .leds
                    });
                    leds.map_or(Ctrl::Stall, |leds| Ctrl::In(vec![leds]))
                }
                (Some(Func::Tablet { .. }), 1) => {
                    let report = self.rt.input.as_ref().map(|input| {
                        let state = input
                            .shared
                            .tablet
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        encode_tablet_report(state.buttons, state.x, state.y, 0, 0)
                    });
                    report.map_or(Ctrl::Stall, |report| Ctrl::In(report.to_vec()))
                }
                _ => Ctrl::Stall,
            },
            0x02 => Ctrl::In(vec![self.hid_idle[slot]]),
            0x03 if !matches!(func, Some(Func::Tablet { .. })) => {
                Ctrl::In(vec![self.hid_protocol[slot]])
            }
            0x09 => match func {
                Some(Func::Ds4 { .. }) => {
                    if report_type == 2 && report_id == 0x05 && !self.forward_rumble(data) {
                        Ctrl::Stall
                    } else {
                        Ctrl::Out
                    }
                }
                Some(Func::Keyboard { .. }) if report_type == 2 => {
                    let Some(&leds) = data.first() else {
                        return Ctrl::Stall;
                    };
                    let Some(input) = &self.rt.input else {
                        return Ctrl::Stall;
                    };
                    input
                        .shared
                        .keyboard
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .leds = leds & 0x1F;
                    Ctrl::Out
                }
                Some(Func::Mouse { .. }) => Ctrl::Out,
                _ => Ctrl::Stall,
            },
            0x0A => {
                self.hid_idle[slot] = (s.value >> 8) as u8;
                Ctrl::Out
            }
            0x0B if !matches!(func, Some(Func::Tablet { .. })) => {
                self.hid_protocol[slot] = (s.value & 1) as u8;
                Ctrl::Out
            }
            _ => Ctrl::Stall,
        }
    }

    fn uvc_vc_request(&mut self, s: Setup) -> Ctrl {
        const GET_CUR: u8 = 0x81;
        const GET_INFO: u8 = 0x86;
        const VC_REQUEST_ERROR_CODE_CONTROL: u8 = 0x02;

        let selector = (s.value >> 8) as u8;
        let Some(u) = &mut self.uvc else {
            return Ctrl::Stall;
        };
        match (selector, s.request) {
            (VC_REQUEST_ERROR_CODE_CONTROL, GET_CUR) => Ctrl::In(vec![u.vc_error]),
            (VC_REQUEST_ERROR_CODE_CONTROL, GET_INFO) => Ctrl::In(vec![0x01]),
            _ => {
                u.vc_error = UVC_REQUEST_ERROR_INVALID_REQUEST;
                Ctrl::Stall
            }
        }
    }

    fn uvc_request(&mut self, s: Setup, data: &[u8], now: Instant) -> Ctrl {
        const SET_CUR: u8 = 0x01;
        const GET_CUR: u8 = 0x81;
        const GET_MIN: u8 = 0x82;
        const GET_MAX: u8 = 0x83;
        const GET_RES: u8 = 0x84;
        const GET_LEN: u8 = 0x85;
        const GET_INFO: u8 = 0x86;
        const GET_DEF: u8 = 0x87;
        const VS_PROBE_CONTROL: u8 = 0x01;
        const VS_COMMIT_CONTROL: u8 = 0x02;

        let selector = (s.value >> 8) as u8;
        let Some(u) = &mut self.uvc else {
            return Ctrl::Stall;
        };
        let req_len = usize::from(s.length);
        match (selector, s.request) {
            (VS_PROBE_CONTROL | VS_COMMIT_CONTROL, GET_LEN) => {
                Ctrl::In((UVC_PROBE_LEN_1_1 as u16).to_le_bytes().to_vec())
            }
            (VS_PROBE_CONTROL | VS_COMMIT_CONTROL, GET_INFO) => Ctrl::In(vec![0x03]),
            (VS_PROBE_CONTROL, SET_CUR) => match decode_uvc_set_cur(data) {
                Ok(proposed) => {
                    u.probe = UvcProbe::negotiate(&proposed);
                    u.vc_error = UVC_REQUEST_ERROR_NONE;
                    Ctrl::Out
                }
                Err(code) => {
                    u.vc_error = code;
                    Ctrl::Stall
                }
            },
            (VS_PROBE_CONTROL, GET_CUR) => Ctrl::In(u.probe.encode_for_len(req_len)),
            (VS_PROBE_CONTROL, GET_MIN | GET_DEF) => {
                Ctrl::In(UvcProbe::for_frame(1).encode_for_len(req_len))
            }
            (VS_PROBE_CONTROL, GET_MAX) => {
                Ctrl::In(UvcProbe::for_frame(UVC_FRAME_SIZES.len() as u8).encode_for_len(req_len))
            }
            (VS_PROBE_CONTROL, GET_RES) => {
                Ctrl::In(vec![0; req_len.clamp(UVC_PROBE_LEN, UVC_PROBE_LEN_1_5)])
            }
            (VS_COMMIT_CONTROL, SET_CUR) => match decode_uvc_set_cur(data) {
                Ok(proposed) => {
                    u.commit = UvcProbe::negotiate(&proposed);
                    u.probe = u.commit;
                    u.vc_error = UVC_REQUEST_ERROR_NONE;
                    self.set_uvc_streaming(true, now);
                    Ctrl::Out
                }
                Err(code) => {
                    u.vc_error = code;
                    Ctrl::Stall
                }
            },
            (VS_COMMIT_CONTROL, GET_CUR) => Ctrl::In(u.commit.encode_for_len(req_len)),
            _ => {
                u.vc_error = UVC_REQUEST_ERROR_INVALID_REQUEST;
                Ctrl::Stall
            }
        }
    }

    fn forward_rumble(&mut self, report: &[u8]) -> bool {
        let Some(state) = decode_ds4_rumble_with_previous(report, self.rumble_state) else {
            return false;
        };
        self.rumble_state = state;
        if let Some(shared) = &self.rt.rumble {
            shared.publish(state);
        }
        true
    }

    fn on_interrupt(&mut self, id: u64, p: &[u8]) {
        if p.len() < 4 {
            warn!(
                target: "usbredir",
                "short usbredir interrupt packet ignored ({} bytes)",
                p.len()
            );
            return;
        }
        let ep = p[0];
        let len = le16(p, 2);
        let data = &p[4..];
        if ep & 0x80 != 0 {
            debug!(
                target: "usbredir",
                "unexpected interrupt IN packet from usb-guest on endpoint {ep:#x} ignored"
            );
            return;
        }
        let is_ds4_out = self.ds4.as_ref().is_some_and(|d| d.ep_out == ep);
        let status = if is_ds4_out && self.forward_rumble(data) {
            STATUS_SUCCESS
        } else {
            STATUS_STALL
        };
        self.wire.interrupt(id, ep, status, len, &[]);
    }

    fn on_bulk(&mut self, id: u64, p: &[u8]) {
        if p.len() < 8 {
            warn!(
                target: "usbredir",
                "short usbredir bulk packet ignored ({} bytes)",
                p.len()
            );
            return;
        }
        let ep = p[0];
        let mut len = u32::from(le16(p, 2));
        if self.wire.neg.both(CAP_32BITS_BULK_LENGTH) && p.len() >= 10 {
            len |= u32::from(le16(p, 8)) << 16;
        }
        let is_uvc = self.uvc.as_ref().is_some_and(|u| u.ep_in == ep);
        if is_uvc && self.pending_bulk.len() < MAX_PENDING_BULK {
            self.pending_bulk.push_back(BulkRequest { id, ep, len });
        } else {
            self.wire.bulk(id, ep, STATUS_STALL, 0, &[]);
        }
    }

    /// Emits due interrupt/bulk data; returns the next wake-up deadline.
    fn service(&mut self, now: Instant) -> Option<Instant> {
        let mut deadline: Option<Instant> = None;
        let mut want = |t: Instant| {
            deadline = Some(deadline.map_or(t, |d| d.min(t)));
        };
        if !self.hello_done {
            want(self.hello_deadline);
            return deadline;
        }

        // DualShock 4 input report.
        let ds4_active = self
            .ds4
            .as_ref()
            .is_some_and(|d| self.irq_is_active(d.ep_in));
        if ds4_active
            && let Some(d) = &mut self.ds4
            && d.dirty
        {
            if now >= d.next_at {
                let elapsed = now.saturating_duration_since(d.epoch);
                let st = Ds4State {
                    counter: d.counter,
                    timestamp: (elapsed.as_micros() * 3 / 16) as u16,
                    ..d.state
                };
                d.counter = (d.counter + 1) & 0x3F;
                d.dirty = false;
                d.next_at = now + d.interval;
                let report = encode_ds4_input_report(&st);
                let rid = self.next_irq_id;
                self.next_irq_id += 1;
                self.wire
                    .interrupt(rid, d.ep_in, STATUS_SUCCESS, 64, &report);
            } else {
                want(d.next_at);
            }
        }

        // Boot keyboard reports preserve every queued key transition.
        let keyboard_active = self
            .keyboard
            .as_ref()
            .is_some_and(|k| self.irq_is_active(k.ep_in));
        if keyboard_active && let (Some(k), Some(input)) = (&mut self.keyboard, &self.rt.input) {
            let pending = !input
                .shared
                .keyboard
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .queue
                .is_empty();
            if pending {
                if now >= k.next_at {
                    let report = input
                        .shared
                        .keyboard
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .queue
                        .pop_front();
                    if let Some(report) = report {
                        let rid = self.next_irq_id;
                        self.next_irq_id += 1;
                        self.wire.interrupt(
                            rid,
                            k.ep_in,
                            STATUS_SUCCESS,
                            report.len() as u16,
                            &report,
                        );
                    }
                    k.next_at = now + k.interval;
                    let more = !input
                        .shared
                        .keyboard
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .queue
                        .is_empty();
                    if more {
                        want(k.next_at);
                    }
                } else {
                    want(k.next_at);
                }
            }
        }

        // Absolute tablet motion coalesces independently of discrete clicks.
        let tablet_active = self
            .tablet
            .as_ref()
            .is_some_and(|t| self.irq_is_active(t.ep_in));
        if tablet_active && let (Some(t), Some(input)) = (&mut self.tablet, &self.rt.input) {
            let pending = input
                .shared
                .tablet
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pending();
            if pending {
                if now >= t.next_at {
                    let report = input
                        .shared
                        .tablet
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take_report();
                    if let Some(report) = report {
                        let rid = self.next_irq_id;
                        self.next_irq_id += 1;
                        self.wire.interrupt(
                            rid,
                            t.ep_in,
                            STATUS_SUCCESS,
                            report.len() as u16,
                            &report,
                        );
                    }
                    t.next_at = now + t.interval;
                    let more = input
                        .shared
                        .tablet
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pending();
                    if more {
                        want(t.next_at);
                    }
                } else {
                    want(t.next_at);
                }
            }
        }

        // Relative mouse report (coalesced, with discrete clicks for composite input).
        let mouse_active = self
            .mouse
            .as_ref()
            .is_some_and(|m| self.irq_is_active(m.ep_in));
        if mouse_active && let Some(m) = &mut self.mouse {
            let pending = if let Some(input) = &self.rt.input {
                input
                    .shared
                    .relative
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pending()
            } else {
                self.rt
                    .mouse
                    .as_ref()
                    .is_some_and(|m| m.with(|a| a.pending()))
            };
            if pending {
                if now >= m.next_at {
                    let boot = self.hid_protocol[usize::from(m.iface & 7)] == 0;
                    let report = if let Some(input) = &self.rt.input {
                        input
                            .shared
                            .relative
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take_report(boot)
                    } else {
                        self.rt
                            .mouse
                            .as_ref()
                            .and_then(|m| m.with(|a| a.take_report(boot)))
                    };
                    if let Some(report) = report {
                        let rid = self.next_irq_id;
                        self.next_irq_id += 1;
                        self.wire.interrupt(
                            rid,
                            m.ep_in,
                            STATUS_SUCCESS,
                            report.len() as u16,
                            &report,
                        );
                    }
                    m.next_at = now + m.interval;
                    let more = if let Some(input) = &self.rt.input {
                        input
                            .shared
                            .relative
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .pending()
                    } else {
                        self.rt
                            .mouse
                            .as_ref()
                            .is_some_and(|m| m.with(|a| a.pending()))
                    };
                    if more {
                        want(m.next_at);
                    }
                } else {
                    want(m.next_at);
                }
            }
        }

        // UVC bulk video payloads.
        if let Some(u) = &mut self.uvc
            && u.streaming
        {
            while !self.pending_bulk.is_empty() {
                if u.chunks.is_empty() {
                    if now < u.next_frame_at {
                        want(u.next_frame_at);
                        break;
                    }
                    u.load_next_frame(now);
                }
                let Some(req) = self.pending_bulk.pop_front() else {
                    break;
                };
                let Some(chunk) = u.chunks.front() else {
                    break;
                };
                let rest = &chunk[u.offset..];
                let n = rest.len().min(req.len as usize);
                self.wire
                    .bulk(req.id, req.ep, STATUS_SUCCESS, n as u32, &rest[..n]);
                u.offset += n;
                if u.offset >= chunk.len() {
                    u.chunks.pop_front();
                    u.offset = 0;
                }
            }
        }
        deadline
    }
}

/// Parses all complete packets in `rbuf`, honouring the header-size switch
/// that happens right after `hello`.
fn drain_packets(sess: &mut Session<'_>, rbuf: &mut Vec<u8>, now: Instant) -> Result<(), String> {
    let mut pos = 0;
    loop {
        let neg = sess.wire.neg;
        let hl = neg.header_len();
        let Some((ptype, len, id)) = decode_header(&rbuf[pos..], neg.ids64()) else {
            break;
        };
        let len = len as usize;
        if len > MAX_PACKET_PAYLOAD {
            return Err(format!(
                "usbredir packet type {ptype} too large ({len} bytes)"
            ));
        }
        if rbuf.len() - pos < hl + len {
            break;
        }
        let start = pos + hl;
        sess.handle_packet(ptype, id, &rbuf[start..start + len], now)?;
        pos = start + len;
    }
    rbuf.drain(..pos);
    Ok(())
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(d) => sleep_until(d).await,
        None => std::future::pending().await,
    }
}

async fn watch_changed<T>(rx: &mut Option<watch::Receiver<T>>) -> bool {
    match rx {
        Some(r) => r.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}

async fn notified_opt(shared: &Option<Arc<MouseShared>>) {
    match shared {
        Some(s) => s.notify.notified().await,
        None => std::future::pending().await,
    }
}

async fn input_notified(input: &Option<UsbRedirInput>) {
    match input {
        Some(input) => input.shared.notify.notified().await,
        None => std::future::pending().await,
    }
}

/// Drives one `usbredir` connection until shutdown (`Ok`) or I/O error.
async fn run_session<S>(
    stream: S,
    rt: &DeviceRuntime,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut sess = Session::new(rt, Instant::now());
    let mut ds4_rx = rt.gamepad.as_ref().map(|g| g.tx.subscribe());
    let mouse = rt.mouse.clone();
    let input = rt.input.clone();
    let mut rbuf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut chunk = vec![0u8; 64 * 1024];
    let mut deadline: Option<Instant> = None;

    loop {
        if !sess.wire.buf.is_empty() {
            wr.write_all(&sess.wire.buf)
                .await
                .map_err(|e| format!("usbredir write: {e}"))?;
            sess.wire.buf.clear();
        }
        tokio::select! {
            r = rd.read(&mut chunk) => {
                let n = r.map_err(|e| format!("usbredir read: {e}"))?;
                if n == 0 {
                    return Ok(());
                }
                rbuf.extend_from_slice(&chunk[..n]);
                drain_packets(&mut sess, &mut rbuf, Instant::now())?;
            }
            changed = watch_changed(&mut ds4_rx) => {
                match ds4_rx.as_mut() {
                    Some(rx) if changed => {
                        let st = *rx.borrow_and_update();
                        sess.set_ds4_state(st);
                    }
                    _ => ds4_rx = None,
                }
            }
            () = notified_opt(&mouse) => {}
            () = input_notified(&input) => {}
            () = sleep_until_opt(deadline) => {}
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
        let now = Instant::now();
        if !sess.hello_done && now >= sess.hello_deadline {
            return Err("timed out waiting for usbredir hello from QEMU".to_string());
        }
        deadline = sess.service(now);
    }

    // Graceful shutdown: detach the device and await QEMU's ack.
    if !sess.hello_done {
        return Ok(());
    }
    sess.wire.packet(PKT_DEVICE_DISCONNECT, 0, &[], &[]);
    wr.write_all(&sess.wire.buf)
        .await
        .map_err(|e| format!("usbredir write: {e}"))?;
    sess.wire.buf.clear();
    if sess.wire.neg.both(CAP_DEVICE_DISCONNECT_ACK) {
        let wait_ack = async {
            while !sess.disconnect_acked {
                let n = rd.read(&mut chunk).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                rbuf.extend_from_slice(&chunk[..n]);
                drain_packets(&mut sess, &mut rbuf, Instant::now())?;
            }
            Ok::<(), String>(())
        };
        match timeout(DISCONNECT_ACK_TIMEOUT, wait_ack).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => debug!(
                target: "usbredir",
                "usbredir disconnect ack read failed: {e}"
            ),
            Err(_) => debug!(target: "usbredir", "usbredir device_disconnect_ack timed out"),
        }
    }
    let _ = wr.shutdown().await;
    Ok(())
}

/// Serves one SPICE `usbredir` session over an already-connected Unix stream.
///
/// The stream is normally the local end of a descriptor pair registered with
/// QEMU's `org.qemu.Display1.Chardev.Register` method. Device readiness is
/// cleared on every exit, including peer closure and shutdown.
pub async fn serve_stream(
    stream: UnixStream,
    role: UsbRole,
    handles: UsbRoleHandles,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let runtime = DeviceRuntime::from_handles(role, handles)?;
    if *shutdown.borrow() {
        runtime.clear_ready();
        return Ok(());
    }
    let result = run_session(stream, &runtime, &mut shutdown).await;
    runtime.clear_ready();
    result
}

/// Connects to a QEMU `chardev-socket` server and retries until shutdown.
///
/// Each successful connection runs one [`serve_stream`] session. Connection
/// failures and disconnected sessions use a fixed 500 ms retry interval so a
/// QEMU chardev can appear after this process starts.
pub async fn serve_socket_path(
    path: PathBuf,
    role: UsbRole,
    handles: UsbRoleHandles,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut waiting_logged = false;
    while !*shutdown.borrow() {
        let connected = tokio::select! {
            result = UnixStream::connect(&path) => Some(result),
            result = shutdown.changed() => {
                if result.is_err() || *shutdown.borrow() {
                    return;
                }
                None
            }
        };
        let Some(connected) = connected else {
            continue;
        };
        match connected {
            Ok(stream) => {
                waiting_logged = false;
                info!(
                    target: "usbredir",
                    "usbredir {} connected to {}",
                    role.as_str(),
                    path.display()
                );
                if let Err(error) =
                    serve_stream(stream, role, handles.clone(), shutdown.clone()).await
                {
                    warn!(
                        target: "usbredir",
                        "usbredir {} session on {} ended: {error}",
                        role.as_str(),
                        path.display()
                    );
                }
            }
            Err(error) => {
                if !waiting_logged {
                    debug!(
                        target: "usbredir",
                        "waiting for usbredir {} socket {}: {error}",
                        role.as_str(),
                        path.display()
                    );
                    waiting_logged = true;
                }
            }
        }
        if *shutdown.borrow() {
            return;
        }
        tokio::select! {
            () = sleep(Duration::from_millis(500)) => {}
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

    async fn read_packet(stream: &mut UnixStream, ids64: bool) -> (u32, u64, Vec<u8>) {
        let header_len = if ids64 {
            HEADER_LEN_64BIT_IDS
        } else {
            HEADER_LEN_32BIT_IDS
        };
        let mut header = vec![0u8; header_len];
        stream.read_exact(&mut header).await.unwrap();
        let (packet_type, length, id) = decode_header(&header, ids64).unwrap();
        let mut payload = vec![0u8; length as usize];
        stream.read_exact(&mut payload).await.unwrap();
        (packet_type, id, payload)
    }

    #[test]
    fn role_names_and_hid_descriptors_cover_every_interface() {
        for (name, role) in [
            ("input", UsbRole::HidComposite),
            ("ds4", UsbRole::Gamepad),
            ("uvc", UsbRole::Webcam),
            ("kbd", UsbRole::Keyboard),
            ("tablet", UsbRole::Tablet),
            ("mouse", UsbRole::Mouse),
        ] {
            assert_eq!(UsbRole::parse(name).unwrap(), role);
            assert!(!role.as_str().is_empty());
        }
        assert!(UsbRole::parse("unknown").is_err());

        let model = DeviceModel::for_device(UsbRole::HidComposite);
        assert_eq!(model.vendor_id(), SELKIES_USB_VENDOR_ID);
        assert_eq!(model.product_id(), HID_COMPOSITE_PRODUCT_ID);
        assert_eq!(model.speed, SPEED_HIGH);
        assert_eq!(model.interfaces.len(), 3);
        assert_eq!(model.endpoints.len(), 3);
        assert!(model.endpoints.iter().all(|endpoint| {
            endpoint.ep_type == EP_TYPE_INTERRUPT
                && model.poll_interval(endpoint.address) == Duration::from_millis(1)
        }));
        assert_eq!(
            model.hid_report_descriptor(0),
            Some(KEYBOARD_REPORT_DESCRIPTOR)
        );
        assert_eq!(
            model.hid_report_descriptor(1),
            Some(TABLET_REPORT_DESCRIPTOR)
        );
        assert_eq!(
            model.hid_report_descriptor(2),
            Some(MOUSE_REPORT_DESCRIPTOR)
        );
        for role in [UsbRole::Keyboard, UsbRole::Tablet, UsbRole::Mouse] {
            assert_eq!(DeviceModel::for_device(role).interfaces.len(), 1);
        }
    }

    #[test]
    fn input_handle_encodes_keyboard_tablet_and_relative_reports() {
        let input = UsbRedirInput::new_for_test(true);
        input.key(42, true);
        input.key(30, true);
        input.key(30, false);
        let keyboard = input.take_keyboard_reports_for_test();
        assert_eq!(keyboard.len(), 3);
        assert_eq!(keyboard[0][0], 0x02);
        assert_eq!(keyboard[1][2], 0x04);
        assert_eq!(keyboard[2][2], 0);

        input.tablet_move(100, 20_000);
        input.tablet_button(0x110, true);
        input.tablet_wheel(-2, 3);
        let tablet = input.take_tablet_reports_for_test();
        assert!(tablet.iter().any(|report| {
            report[0] & 1 != 0
                && u16::from_le_bytes([report[1], report[2]]) == 100
                && u16::from_le_bytes([report[3], report[4]]) == 20_000
        }));
        assert!(
            tablet
                .iter()
                .any(|report| report[5] == (-2i8) as u8 && report[6] == 3)
        );

        input.rel_move(-20, 25);
        input.rel_button(0x111, true);
        input.rel_wheel(1, -1);
        let relative = input.take_relative_reports_for_test();
        assert!(relative.iter().any(|report| {
            report.len() == 7
                && i16::from_le_bytes([report[1], report[2]]) == -20
                && i16::from_le_bytes([report[3], report[4]]) == 25
        }));
        assert!(relative.iter().any(|report| report[0] & 0x02 != 0));

        input.release_all();
        assert_eq!(
            input
                .take_keyboard_reports_for_test()
                .last()
                .copied()
                .unwrap(),
            [0; 8]
        );
        assert_eq!(
            input
                .take_tablet_reports_for_test()
                .last()
                .copied()
                .unwrap()[0],
            0
        );
        assert!(
            input
                .take_relative_reports_for_test()
                .iter()
                .all(|report| report[0] == 0)
        );
        input.release_all();
        assert!(input.take_keyboard_reports_for_test().is_empty());
        assert!(input.take_tablet_reports_for_test().is_empty());
        assert!(input.take_relative_reports_for_test().is_empty());

        input.set_connected_for_test(false);
        input.key(30, true);
        assert!(input.take_keyboard_reports_for_test().is_empty());
    }

    #[test]
    fn dualshock_reports_features_and_rumble_match_the_usb_layout() {
        let state = Ds4State {
            lx: 1,
            ly: 2,
            rx: 3,
            ry: 4,
            l2: 5,
            r2: 6,
            hat: 7,
            buttons: Ds4State::CROSS | Ds4State::OPTIONS | Ds4State::PS,
            counter: 9,
            timestamp: 0x1234,
        };
        let report = encode_ds4_input_report(&state);
        assert_eq!(report.len(), 64);
        assert_eq!(&report[..10], &[1, 1, 2, 3, 4, 0x27, 0x20, 0x25, 5, 6]);
        assert_eq!(&report[10..12], &0x1234u16.to_le_bytes());

        for id in [0x02, 0x05, 0x12, 0xA3] {
            let feature = ds4_feature_report(id).unwrap();
            assert_eq!(feature[0], id);
            assert_eq!(
                feature.len(),
                DS4_FEATURE_REPORTS
                    .iter()
                    .find(|(candidate, _)| *candidate == id)
                    .unwrap()
                    .1
            );
        }
        let mut output = [0u8; 32];
        output[0] = 0x05;
        output[1] = 0x03;
        output[4] = 17;
        output[5] = 231;
        output[6..9].copy_from_slice(&[4, 5, 6]);
        let rumble = decode_ds4_rumble(&output).unwrap();
        assert_eq!((rumble.strong, rumble.weak), (231, 17));
        assert_eq!(rumble.led, [4, 5, 6]);
        output[1] = 0;
        output[4] = 0;
        output[5] = 0;
        let preserved = decode_ds4_rumble_with_previous(&output, rumble).unwrap();
        assert_eq!((preserved.strong, preserved.weak), (231, 17));
    }

    #[test]
    fn uvc_probe_lengths_and_com_padding_support_all_hosts() {
        let probe = UvcProbe::for_frame(1);
        for length in [UVC_PROBE_LEN, UVC_PROBE_LEN_1_1, UVC_PROBE_LEN_1_5] {
            let encoded = probe.encode_for_len(length);
            assert_eq!(encoded.len(), length);
            let decoded = decode_uvc_set_cur(&encoded).unwrap();
            assert_eq!(decoded.resolution(), (640, 480));
            assert_eq!(decoded.max_payload_transfer_size, 16 * 1024);
        }
        assert!(decode_uvc_set_cur(&[0u8; 27]).is_err());
        assert_eq!(
            probe.encode_for_len(34)[26..30],
            48_000_000u32.to_le_bytes()
        );

        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 0xFF, 0xD9];
        let body = UVC_MAX_PAYLOAD_TRANSFER as usize - UVC_PAYLOAD_HEADER_LEN;
        let padded = pad_jpeg_for_uvc_bulk(&jpeg, body);
        assert_eq!(padded.len(), body);
        assert!(padded.ends_with(&[0xFF, 0xD9]));
        assert!(padded.windows(2).any(|window| window == [0xFF, 0xFE]));
        let packets = frame_uvc_mjpeg_packets(&padded, false, UVC_MAX_PAYLOAD_TRANSFER as usize);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len(), 16 * 1024);
        assert_ne!(packets[0][1] & UVC_BFH_EOF, 0);
    }

    #[tokio::test]
    async fn hid_stream_negotiates_configuration_reports_and_disconnect() {
        let (mut peer, server) = UnixStream::pair().unwrap();
        let handles = UsbRoleHandles::for_role(UsbRole::HidComposite);
        let input = handles.input.clone().unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(serve_stream(
            server,
            UsbRole::HidComposite,
            handles,
            shutdown_rx,
        ));

        let (packet_type, _, hello) = read_packet(&mut peer, false).await;
        assert_eq!(packet_type, PKT_HELLO);
        assert!(parse_hello(&hello).unwrap().0.contains("selkies-qemu"));
        peer.write_all(&encode_hello("mock-qemu", HOST_CAPS))
            .await
            .unwrap();
        for expected in [PKT_INTERFACE_INFO, PKT_EP_INFO, PKT_DEVICE_CONNECT] {
            assert_eq!(read_packet(&mut peer, true).await.0, expected);
        }

        peer.write_all(&encode_packet(PKT_SET_CONFIGURATION, 10, &[1], true))
            .await
            .unwrap();
        assert_eq!(
            read_packet(&mut peer, true).await.0,
            PKT_CONFIGURATION_STATUS
        );
        assert!(!input.is_connected());
        for (id, endpoint) in [(11, 0x81), (12, 0x82), (13, 0x83)] {
            peer.write_all(&encode_packet(
                PKT_START_INTERRUPT_RECEIVING,
                id,
                &[endpoint],
                true,
            ))
            .await
            .unwrap();
            assert_eq!(
                read_packet(&mut peer, true).await.0,
                PKT_INTERRUPT_RECEIVING_STATUS
            );
        }
        assert!(input.is_connected());

        input.key(30, true);
        input.tablet_move(123, 456);
        input.rel_move(-7, 9);
        let mut reports = std::collections::HashMap::new();
        for _ in 0..3 {
            let (packet_type, _, payload) =
                tokio::time::timeout(Duration::from_secs(2), read_packet(&mut peer, true))
                    .await
                    .unwrap();
            assert_eq!(packet_type, PKT_INTERRUPT_PACKET);
            reports.insert(payload[0], payload[4..].to_vec());
        }
        assert_eq!(reports.get(&0x81).unwrap()[2], 0x04);
        assert_eq!(&reports.get(&0x82).unwrap()[1..5], &[123, 0, 200, 1]);
        assert_eq!(
            i16::from_le_bytes([
                reports.get(&0x83).unwrap()[1],
                reports.get(&0x83).unwrap()[2]
            ]),
            -7
        );

        drop(peer);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!input.is_connected());
    }
}
