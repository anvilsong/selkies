// SPDX-License-Identifier: MPL-2.0
/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

//! Virtual USB devices over SPICE `usbredir` and their Selkies data sources.

pub mod protocol;
pub mod selkies_sources;

pub use protocol::{
    Ds4State, EvdevDs4Translator, RumbleState, UsbRedirGamepadHandle, UsbRedirInput,
    UsbRedirRumbleHandle, UsbRedirWebcamHandle, UsbRole, UsbRoleHandles, serve_socket_path,
    serve_stream,
};
