//! Discord Drover as `version.dll` (DLL proxy / sideload for the
//! Electron-based Discord client).
//!
//! The genuine Windows `version.dll` exports are forwarded untouched
//! (see `exports.rs` / `version.def`); on process attach we install
//! MinHook inline hooks that give Discord a proxy it does not natively
//! have. See `hooks.rs` for the behaviour-by-hook mapping to the
//! original Delphi implementation.

mod exports;

use drover_hooks::hooks;
use drover_hooks::winapi as w;

#[no_mangle]
pub extern "system" fn DllMain(
    module: *mut std::ffi::c_void,
    reason: u32,
    _reserved: *mut std::ffi::c_void,
) -> i32 {
    const DLL_PROCESS_ATTACH: u32 = 1;
    if reason == DLL_PROCESS_ATTACH {
        // Never let the module unload while our detours are live.
        w::pin_self_module(module);
        // Parity with the Delphi library init block (which also did its
        // work under the loader lock). A panic must never unwind into
        // the host process.
        if let Err(e) = std::panic::catch_unwind(hooks::install) {
            let msg = if let Some(s) = e.downcast_ref::<&str>() {
                s.to_string()
            } else if let Some(s) = e.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic".to_string()
            };
            hooks::log_line(&format!("[panic] install aborted: {msg}"));
        }
    }
    1 // TRUE: never fail the host process load.
}
