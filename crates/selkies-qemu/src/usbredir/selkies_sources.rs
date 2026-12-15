// SPDX-License-Identifier: MPL-2.0
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#![deny(unsafe_code)]

//! Selkies gamepad-socket and webcam shared-memory sources for virtual USB devices.
//!
//! The gamepad adapter is an evdev client of `selkies_event<1000 + slot>.sock` and
//! returns DS4 rumble as `sji_ff_record_t` records. The webcam adapter receives a
//! read-only shared-memory descriptor from `selkies_webcam0.sock`, acknowledges its
//! `webcam_config_t`, and coalesces doorbells into reads of the newest MJPEG slot.

use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering, fence};
use std::time::Duration;

use log::{debug, info, warn};
use rustix::mm::{MapFlags, ProtFlags};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::sleep;

use super::protocol::{
    EvdevDs4Translator, RumbleState, UsbRedirGamepadHandle, UsbRedirRumbleHandle,
    UsbRedirWebcamHandle,
};

const RETRY_INTERVAL: Duration = Duration::from_millis(500);
const GAMEPAD_CONFIG_LEN: usize = 1360;
const INPUT_EVENT_LEN: usize = 24;
const FF_RECORD_LEN: usize = 16;

/// Shared-memory magic (`SWKC` in little-endian byte order).
pub const SHM_MAGIC: u32 = 0x434B_5753;
/// Shared-memory protocol version.
pub const SHM_VERSION: u32 = 1;
/// MJPEG V4L2 fourcc.
pub const FOURCC_MJPG: u32 = 0x4750_4A4D;
/// First frame-data byte in the mapping.
pub const DATA_OFFSET: usize = 4096;
/// First per-slot control block in the mapping.
pub const CTRL_OFFSET: usize = 128;
/// Size of one per-slot control block.
pub const CTRL_STRIDE: usize = 64;
/// Header offset of the latest-slot atomic.
pub const HDR_LATEST_SLOT: usize = 48;
/// Wire size of `webcam_config_t`.
pub const WEBCAM_CONFIG_LEN: usize = 64;

fn source_directory(runtime_dir: Option<PathBuf>) -> PathBuf {
    runtime_dir
        .or_else(|| std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

fn gamepad_socket_path(runtime_dir: Option<PathBuf>, slot: usize) -> PathBuf {
    source_directory(runtime_dir).join(format!("selkies_event{}.sock", 1000 + slot))
}

fn webcam_socket_path(runtime_dir: Option<PathBuf>) -> PathBuf {
    source_directory(runtime_dir).join("selkies_webcam0.sock")
}

fn shutdown_requested(shutdown: &watch::Receiver<bool>) -> bool {
    *shutdown.borrow()
}

/// Connects a Selkies gamepad slot to a virtual DS4 and returns guest rumble.
///
/// Connection errors and EOF are retried every 500 ms. Shutdown interrupts both
/// connection attempts and an active session.
pub async fn run_gamepad_source(
    slot: usize,
    runtime_dir: Option<PathBuf>,
    gamepad: UsbRedirGamepadHandle,
    mut rumble: UsbRedirRumbleHandle,
    mut shutdown: watch::Receiver<bool>,
) {
    let path = gamepad_socket_path(runtime_dir, slot);
    while !shutdown_requested(&shutdown) {
        let connected = tokio::select! {
            result = UnixStream::connect(&path) => Some(result),
            result = shutdown.changed() => {
                if result.is_err() || shutdown_requested(&shutdown) {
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
                info!(
                    target: "gamepad",
                    "Selkies gamepad slot {slot} connected to usbredir"
                );
                if let Err(error) =
                    serve_gamepad_connection(stream, &gamepad, &mut rumble, &mut shutdown).await
                {
                    debug!(
                        target: "gamepad",
                        "Selkies gamepad slot {slot} disconnected: {error}"
                    );
                }
            }
            Err(error) => {
                debug!(
                    target: "gamepad",
                    "waiting for Selkies gamepad socket {}: {error}",
                    path.display()
                );
            }
        }
        if shutdown_requested(&shutdown) {
            return;
        }
        tokio::select! {
            () = sleep(RETRY_INTERVAL) => {}
            result = shutdown.changed() => {
                if result.is_err() || shutdown_requested(&shutdown) {
                    return;
                }
            }
        }
    }
}

/// Serves one Selkies gamepad evdev connection.
///
/// The helper performs the 1360-byte configuration handshake, translates native
/// 64-bit Linux `input_event` records, and writes 16-byte native-endian rumble
/// records on the same stream.
pub async fn serve_gamepad_connection(
    stream: UnixStream,
    gamepad: &UsbRedirGamepadHandle,
    rumble: &mut UsbRedirRumbleHandle,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    let mut stream = stream;
    let mut config = [0u8; GAMEPAD_CONFIG_LEN];
    tokio::select! {
        result = stream.read_exact(&mut config) => {
            result.map_err(|error| format!("read js_config_t: {error}"))?;
        }
        result = shutdown.changed() => {
            if result.is_err() || shutdown_requested(shutdown) {
                return Ok(());
            }
            return Err("shutdown changed before the gamepad handshake".to_owned());
        }
    }
    tokio::select! {
        result = stream.write_all(&[64u8]) => {
            result.map_err(|error| format!("write gamepad architecture ack: {error}"))?;
        }
        result = shutdown.changed() => {
            if result.is_err() || shutdown_requested(shutdown) {
                return Ok(());
            }
            return Err("shutdown changed during the gamepad handshake".to_owned());
        }
    }

    let (mut reader, mut writer) = stream.into_split();
    let mut translator = EvdevDs4Translator::default();
    let mut rumble_rx = rumble.subscribe();
    let mut raw = [0u8; INPUT_EVENT_LEN];
    loop {
        tokio::select! {
            result = reader.read_exact(&mut raw) => {
                result.map_err(|error| format!("read input_event: {error}"))?;
                let ev_type = u16::from_ne_bytes([raw[16], raw[17]]);
                let code = u16::from_ne_bytes([raw[18], raw[19]]);
                let value = i32::from_ne_bytes([raw[20], raw[21], raw[22], raw[23]]);
                if let Some(state) = translator.apply(ev_type, code, value) {
                    gamepad.set_state(state);
                }
            }
            result = rumble_rx.changed() => {
                if result.is_err() {
                    return Ok(());
                }
                let state = *rumble_rx.borrow_and_update();
                writer
                    .write_all(&encode_ff_record(state))
                    .await
                    .map_err(|error| format!("write sji_ff_record_t: {error}"))?;
            }
            result = shutdown.changed() => {
                if result.is_err() || shutdown_requested(shutdown) {
                    return Ok(());
                }
            }
        }
    }
}

fn encode_ff_record(state: RumbleState) -> [u8; FF_RECORD_LEN] {
    let mut out = [0u8; FF_RECORD_LEN];
    out[0] = if state.strong > 0 || state.weak > 0 {
        1
    } else {
        2
    };
    out[2..4].copy_from_slice(&0i16.to_ne_bytes());
    out[4..6].copy_from_slice(&(u16::from(state.strong) * 257).to_ne_bytes());
    out[6..8].copy_from_slice(&(u16::from(state.weak) * 257).to_ne_bytes());
    out[8..10].copy_from_slice(&0u16.to_ne_bytes());
    out[10..12].copy_from_slice(&0u16.to_ne_bytes());
    out[12..14].copy_from_slice(&1u16.to_ne_bytes());
    out[14..16].copy_from_slice(&0u16.to_ne_bytes());
    out
}

#[derive(Debug, Clone, Copy)]
struct WebcamGeometry {
    n_slots: u32,
    slot_size: u32,
}

fn parse_webcam_config(config: &[u8; WEBCAM_CONFIG_LEN]) -> Result<WebcamGeometry, String> {
    let mut words = [0u32; 14];
    for (index, word) in words.iter_mut().enumerate() {
        let at = index * 4;
        *word = u32::from_le_bytes([config[at], config[at + 1], config[at + 2], config[at + 3]]);
    }
    if words[0] != SHM_MAGIC {
        return Err(format!("webcam shared-memory magic is {:#x}", words[0]));
    }
    if words[1] != SHM_VERSION {
        return Err(format!("webcam shared-memory version is {}", words[1]));
    }
    if words[4] != FOURCC_MJPG {
        return Err(format!("webcam fourcc is {:#x}, not MJPG", words[4]));
    }
    if words[7] == 0 {
        return Err("webcam shared-memory ring has no slots".to_owned());
    }
    if words[8] == 0 {
        return Err("webcam shared-memory slot size is zero".to_owned());
    }
    if words[9] != u32::try_from(DATA_OFFSET).unwrap_or(u32::MAX)
        || words[10] != u32::try_from(CTRL_OFFSET).unwrap_or(u32::MAX)
        || words[11] != u32::try_from(CTRL_STRIDE).unwrap_or(u32::MAX)
    {
        return Err("webcam shared-memory offsets do not match version 1".to_owned());
    }
    Ok(WebcamGeometry {
        n_slots: words[7],
        slot_size: words[8],
    })
}

async fn recv_webcam_config(
    stream: &UnixStream,
) -> Result<([u8; WEBCAM_CONFIG_LEN], OwnedFd), String> {
    let mut config = [0u8; WEBCAM_CONFIG_LEN];
    let fds = stream
        .async_io(Interest::READABLE, || {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(16))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let mut iov = [IoSliceMut::new(&mut config)];
            #[cfg(not(target_vendor = "apple"))]
            let flags = RecvFlags::CMSG_CLOEXEC;
            #[cfg(target_vendor = "apple")]
            let flags = RecvFlags::empty();
            let msg = recvmsg(stream.as_fd(), &mut iov, &mut control, flags)
                .map_err(std::io::Error::from)?;
            let mut fds = Vec::new();
            for message in control.drain() {
                if let RecvAncillaryMessage::ScmRights(iter) = message {
                    for fd in iter {
                        #[cfg(target_vendor = "apple")]
                        let _ = rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC);
                        fds.push(fd);
                    }
                }
            }
            if msg.bytes != WEBCAM_CONFIG_LEN {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("webcam config is {} bytes", msg.bytes),
                ));
            }
            if fds.len() != 1 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("webcam config carried {} descriptors", fds.len()),
                ));
            }
            Ok(fds.remove(0))
        })
        .await
        .map_err(|error| format!("receive webcam_config_t: {error}"))?;
    Ok((config, fds))
}

struct SlotControl {
    sequence: &'static AtomicU32,
    bytes_used: &'static AtomicU32,
}

/// Read-only mapping of the Selkies webcam seqlock ring.
///
/// Atomic and byte-slice views are constructed only after all offsets have been
/// checked against the descriptor length. They never escape this value, and the
/// mapping is released only when the views are no longer accessible.
pub struct WebcamShmRing {
    address: usize,
    map_len: usize,
    latest_slot: &'static AtomicU32,
    controls: Vec<SlotControl>,
    data: &'static [u8],
    slot_size: usize,
}

impl WebcamShmRing {
    #[allow(unsafe_code)]
    fn map(fd: OwnedFd, geometry: WebcamGeometry) -> Result<Self, String> {
        let n_slots = usize::try_from(geometry.n_slots)
            .map_err(|_| "webcam slot count does not fit usize".to_owned())?;
        let slot_size = usize::try_from(geometry.slot_size)
            .map_err(|_| "webcam slot size does not fit usize".to_owned())?;
        let control_len = n_slots
            .checked_mul(CTRL_STRIDE)
            .ok_or_else(|| "webcam control length overflow".to_owned())?;
        let control_end = CTRL_OFFSET
            .checked_add(control_len)
            .ok_or_else(|| "webcam control offset overflow".to_owned())?;
        if control_end > DATA_OFFSET {
            return Err("webcam controls overlap frame data".to_owned());
        }
        let data_len = n_slots
            .checked_mul(slot_size)
            .ok_or_else(|| "webcam data length overflow".to_owned())?;
        let map_len = DATA_OFFSET
            .checked_add(data_len)
            .ok_or_else(|| "webcam mapping length overflow".to_owned())?;
        let fd_len = rustix::fs::fstat(&fd)
            .map_err(|error| format!("fstat webcam shared memory: {error}"))?
            .st_size;
        let fd_len = usize::try_from(fd_len)
            .map_err(|_| "webcam shared-memory length is negative or too large".to_owned())?;
        if map_len > fd_len {
            return Err(format!(
                "webcam mapping needs {map_len} bytes but descriptor has {fd_len}"
            ));
        }
        if map_len > usize::try_from(isize::MAX).unwrap_or(usize::MAX) {
            return Err("webcam mapping exceeds the Rust slice limit".to_owned());
        }

        // SAFETY: `fd` is valid, `map_len` was checked against its length, and every view below is
        // aligned and inside the read-only mapping. The views are private and are not accessed after
        // `Drop` unmaps the region; frame reads return owned vectors rather than borrowed slices.
        let (address, latest_slot, controls, data) = unsafe {
            let pointer = rustix::mm::mmap(
                std::ptr::null_mut(),
                map_len,
                ProtFlags::READ,
                MapFlags::SHARED,
                &fd,
                0,
            )
            .map_err(|error| format!("map webcam shared memory: {error}"))?;
            if pointer.is_null() {
                let _ = rustix::mm::munmap(pointer, map_len);
                return Err("webcam mmap returned a null address".to_owned());
            }
            let base = pointer.cast::<u8>();
            let latest_slot = &*base.add(HDR_LATEST_SLOT).cast::<AtomicU32>();
            let mut controls = Vec::with_capacity(n_slots);
            for slot in 0..n_slots {
                let control = base.add(CTRL_OFFSET + slot * CTRL_STRIDE);
                controls.push(SlotControl {
                    sequence: &*control.cast::<AtomicU32>(),
                    bytes_used: &*control.add(4).cast::<AtomicU32>(),
                });
            }
            let data = std::slice::from_raw_parts(base.add(DATA_OFFSET), data_len);
            (pointer as usize, latest_slot, controls, data)
        };
        Ok(Self {
            address,
            map_len,
            latest_slot,
            controls,
            data,
            slot_size,
        })
    }

    fn read_latest(&self) -> Option<Vec<u8>> {
        let slot = usize::try_from(self.latest_slot.load(Ordering::Acquire)).ok()?;
        let control = self.controls.get(slot)?;
        for _ in 0..8 {
            let sequence = control.sequence.load(Ordering::Acquire);
            if sequence & 1 != 0 {
                continue;
            }
            let bytes_used = usize::try_from(control.bytes_used.load(Ordering::Relaxed)).ok()?;
            if bytes_used == 0 || bytes_used > self.slot_size {
                return None;
            }
            let start = slot.checked_mul(self.slot_size)?;
            let end = start.checked_add(bytes_used)?;
            let frame = self.data.get(start..end)?.to_vec();
            fence(Ordering::Acquire);
            if control.sequence.load(Ordering::Acquire) == sequence {
                return Some(frame);
            }
        }
        None
    }
}

impl Drop for WebcamShmRing {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `address` and `map_len` are exactly the successful mapping returned in `map`, and
        // no method can outlive this value or return a view into the mapping.
        let _ = unsafe { rustix::mm::munmap(self.address as *mut core::ffi::c_void, self.map_len) };
    }
}

/// Connects the Selkies webcam interposer to a virtual UVC webcam.
///
/// The shared-memory descriptor and configuration are revalidated on every
/// connection. Connection errors and EOF retry every 500 ms until shutdown.
pub async fn run_webcam_source(
    runtime_dir: Option<PathBuf>,
    webcam: UsbRedirWebcamHandle,
    mut shutdown: watch::Receiver<bool>,
) {
    let path = webcam_socket_path(runtime_dir);
    while !shutdown_requested(&shutdown) {
        let connected = tokio::select! {
            result = UnixStream::connect(&path) => Some(result),
            result = shutdown.changed() => {
                if result.is_err() || shutdown_requested(&shutdown) {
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
                info!(target: "webcam", "Selkies webcam connected to usbredir");
                if let Err(error) = serve_webcam_connection(stream, &webcam, &mut shutdown).await {
                    debug!(target: "webcam", "Selkies webcam disconnected: {error}");
                }
            }
            Err(error) => {
                debug!(
                    target: "webcam",
                    "waiting for Selkies webcam socket {}: {error}",
                    path.display()
                );
            }
        }
        if shutdown_requested(&shutdown) {
            return;
        }
        tokio::select! {
            () = sleep(RETRY_INTERVAL) => {}
            result = shutdown.changed() => {
                if result.is_err() || shutdown_requested(&shutdown) {
                    return;
                }
            }
        }
    }
}

/// Serves one Selkies webcam shared-memory connection.
///
/// The descriptor is mapped read-only after checked arithmetic validates every
/// control and data range. A burst of doorbells publishes only the newest stable
/// seqlock frame, avoiding a queue behind a live camera.
pub async fn serve_webcam_connection(
    stream: UnixStream,
    webcam: &UsbRedirWebcamHandle,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    let mut stream = stream;
    let (config, fd) = tokio::select! {
        result = recv_webcam_config(&stream) => result?,
        result = shutdown.changed() => {
            if result.is_err() || shutdown_requested(shutdown) {
                return Ok(());
            }
            return Err("shutdown changed before the webcam handshake".to_owned());
        }
    };
    let geometry = parse_webcam_config(&config)?;
    let ring = WebcamShmRing::map(fd, geometry)?;
    stream
        .write_all(&[1u8])
        .await
        .map_err(|error| format!("write webcam config ack: {error}"))?;

    let mut doorbells = [0u8; 256];
    loop {
        let read = tokio::select! {
            result = stream.read(&mut doorbells) => result,
            result = shutdown.changed() => {
                if result.is_err() || shutdown_requested(shutdown) {
                    return Ok(());
                }
                continue;
            }
        };
        match read {
            Ok(0) => return Err("webcam doorbell socket reached EOF".to_owned()),
            Ok(_) => {}
            Err(error) => return Err(format!("read webcam doorbell: {error}")),
        }
        loop {
            match stream.try_read(&mut doorbells) {
                Ok(0) => return Err("webcam doorbell socket reached EOF".to_owned()),
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(format!("drain webcam doorbells: {error}")),
            }
        }
        if let Some(frame) = ring.read_latest() {
            webcam.push_jpeg(frame);
        } else {
            warn!(target: "webcam", "webcam doorbell had no stable MJPEG frame");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usbredir::{Ds4State, UsbRole, UsbRoleHandles};
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    use std::fs::File;
    use std::io::IoSlice;
    use std::os::fd::{AsFd, BorrowedFd};
    use std::os::unix::fs::FileExt;
    use tokio::time::{Duration, timeout};

    const EV_KEY: u16 = 0x01;
    const EV_ABS: u16 = 0x03;
    const EV_SYN: u16 = 0x00;
    const SYN_REPORT: u16 = 0;
    const ABS_X: u16 = 0;
    const BTN_A: u16 = 0x130;

    fn input_event(ev_type: u16, code: u16, value: i32) -> [u8; INPUT_EVENT_LEN] {
        let mut out = [0u8; INPUT_EVENT_LEN];
        out[16..18].copy_from_slice(&ev_type.to_ne_bytes());
        out[18..20].copy_from_slice(&code.to_ne_bytes());
        out[20..24].copy_from_slice(&value.to_ne_bytes());
        out
    }

    #[tokio::test]
    async fn gamepad_connection_translates_evdev_and_returns_play_and_stop() {
        let handles = UsbRoleHandles::for_role(UsbRole::Gamepad);
        let gamepad = handles.gamepad.clone().unwrap();
        let observed_gamepad = gamepad.clone();
        let mut rumble = handles.rumble.clone().unwrap();
        let injected_rumble = rumble.clone();
        let (mut client, server) = UnixStream::pair().unwrap();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            serve_gamepad_connection(server, &gamepad, &mut rumble, &mut shutdown_rx).await
        });

        client.write_all(&[0u8; GAMEPAD_CONFIG_LEN]).await.unwrap();
        let mut ack = [0u8; 1];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack, [64]);
        client
            .write_all(&input_event(EV_KEY, BTN_A, 1))
            .await
            .unwrap();
        client
            .write_all(&input_event(EV_SYN, SYN_REPORT, 0))
            .await
            .unwrap();
        client
            .write_all(&input_event(EV_ABS, ABS_X, 32_767))
            .await
            .unwrap();
        client
            .write_all(&input_event(EV_SYN, SYN_REPORT, 0))
            .await
            .unwrap();

        timeout(Duration::from_secs(2), async {
            loop {
                let state = observed_gamepad.state();
                if state.buttons & Ds4State::CROSS != 0 && state.lx == 255 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        injected_rumble.publish_for_test(RumbleState {
            strong: 200,
            weak: 100,
            ..RumbleState::default()
        });
        let mut record = [0u8; FF_RECORD_LEN];
        timeout(Duration::from_secs(2), client.read_exact(&mut record))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record[0], 1);
        assert_eq!(u16::from_ne_bytes([record[4], record[5]]), 200 * 257);
        assert_eq!(u16::from_ne_bytes([record[6], record[7]]), 100 * 257);
        assert_eq!(u16::from_ne_bytes([record[12], record[13]]), 1);

        injected_rumble.publish_for_test(RumbleState {
            strong: 0,
            weak: 0,
            ..RumbleState::default()
        });
        timeout(Duration::from_secs(2), client.read_exact(&mut record))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record[0], 2);
        assert_eq!(u16::from_ne_bytes([record[4], record[5]]), 0);
        shutdown_tx.send(true).unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    fn webcam_config(n_slots: u32, slot_size: u32) -> [u8; WEBCAM_CONFIG_LEN] {
        let words = [
            SHM_MAGIC,
            SHM_VERSION,
            640,
            480,
            FOURCC_MJPG,
            30,
            1,
            n_slots,
            slot_size,
            DATA_OFFSET as u32,
            CTRL_OFFSET as u32,
            CTRL_STRIDE as u32,
            0,
            640 * 480 * 2,
        ];
        let mut out = [0u8; WEBCAM_CONFIG_LEN];
        for (index, word) in words.into_iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    fn write_at(file: &File, offset: u64, bytes: &[u8]) {
        assert_eq!(file.write_at(bytes, offset).unwrap(), bytes.len());
    }

    async fn send_config(
        stream: &UnixStream,
        config: &[u8; WEBCAM_CONFIG_LEN],
        fd: BorrowedFd<'_>,
    ) {
        stream
            .async_io(Interest::WRITABLE, || {
                let fds = [fd];
                let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
                let mut control = SendAncillaryBuffer::new(&mut space);
                assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
                let iov = [IoSlice::new(config)];
                sendmsg(stream.as_fd(), &iov, &mut control, SendFlags::empty())
                    .map_err(std::io::Error::from)
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn webcam_connection_maps_seqlock_frame_and_acknowledges_config() {
        let file = tempfile::tempfile().unwrap();
        let slot_size = 4096usize;
        file.set_len((DATA_OFFSET + 2 * slot_size) as u64).unwrap();
        let jpeg = [0xFF, 0xD8, 1, 2, 3, 4, 0xFF, 0xD9];
        write_at(&file, HDR_LATEST_SLOT as u64, &1u32.to_le_bytes());
        write_at(
            &file,
            (CTRL_OFFSET + CTRL_STRIDE) as u64,
            &2u32.to_le_bytes(),
        );
        write_at(
            &file,
            (CTRL_OFFSET + CTRL_STRIDE + 4) as u64,
            &(jpeg.len() as u32).to_le_bytes(),
        );
        write_at(&file, (DATA_OFFSET + slot_size) as u64, &jpeg);

        let handles = UsbRoleHandles::for_role(UsbRole::Webcam);
        let webcam = handles.webcam.clone().unwrap();
        let served = webcam.clone();
        let (mut client, server) = UnixStream::pair().unwrap();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            serve_webcam_connection(server, &served, &mut shutdown_rx).await
        });
        send_config(&client, &webcam_config(2, slot_size as u32), file.as_fd()).await;
        let mut ack = [0u8; 1];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack, [1]);
        client.write_all(&[1, 1, 1, 1]).await.unwrap();
        timeout(Duration::from_secs(2), async {
            loop {
                if webcam.latest_jpeg().as_deref() == Some(jpeg.as_slice()) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        shutdown_tx.send(true).unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn webcam_connection_rejects_invalid_headers_and_bounds() {
        let mut bad_magic = webcam_config(2, 4096);
        bad_magic[0] = 0;
        let mut bad_fourcc = webcam_config(2, 4096);
        bad_fourcc[16] = 0;
        let out_of_bounds = webcam_config(2, 8192);
        for config in [bad_magic, bad_fourcc, out_of_bounds] {
            let file = tempfile::tempfile().unwrap();
            file.set_len((DATA_OFFSET + 2 * 4096) as u64).unwrap();
            let (client, server) = UnixStream::pair().unwrap();
            send_config(&client, &config, file.as_fd()).await;
            let handles = UsbRoleHandles::for_role(UsbRole::Webcam);
            let webcam = handles.webcam.unwrap();
            let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
            let error = timeout(
                Duration::from_secs(2),
                serve_webcam_connection(server, &webcam, &mut shutdown_rx),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert!(!error.is_empty());
        }
    }

    #[test]
    fn translator_publishes_complete_ds4_state_on_syn() {
        let mut translator = EvdevDs4Translator::default();
        assert_eq!(translator.apply(EV_KEY, BTN_A, 1), None);
        assert_eq!(translator.apply(EV_ABS, ABS_X, 32_767), None);
        let state = translator.apply(EV_SYN, SYN_REPORT, 0).unwrap();
        assert_eq!(state.buttons & Ds4State::CROSS, Ds4State::CROSS);
        assert_eq!(state.lx, 255);
    }
}
