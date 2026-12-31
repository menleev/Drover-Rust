//! Discord Drover as `CoreMessaging.dll` — the second, updater-proof
//! carrier for the Phoenix (Rust/GPUI) Discord client.
//!
//! Why CoreMessaging: reverse engineering of Phoenix's main binary
//! (zword, all 32 dynamic-load call sites classified) showed exactly
//! one early, unpinned attachment point besides the media core:
//! `LoadLibraryW(L"coremessaging.dll")` (default search, app folder
//! first) when a UI thread creates its DispatcherQueue. Additionally
//! `dcomp.dll` (a static import of Phoenix main) statically imports
//! CoreMessaging with `DependentLoadFlags=0x0`, so the app-folder
//! copy may also be picked up during dependency resolution at
//! process init. A live beacon probe confirmed the Phoenix folder
//! copy loads on a plain `Discord.exe` launch (the main binary's
//! `DependentLoadFlags=0x800` constrains only its static imports).
//!
//! Decisive advantage over the media-core proxy: `CoreMessaging.dll`
//! is a *system* DLL name that Discord does not ship. The integrated
//! updater replaces only files from Discord's own package manifest,
//! so this carrier file in the Phoenix folder is never overwritten
//! by an update — unlike `discord_media_core.dll`, which the updater
//! replaces with the genuine core while Discord is closed (leaving
//! the next plain launch unhooked). With this carrier in place,
//! hooks install in the Phoenix main process at startup regardless
//! of the media-core deployment state.
//!
//! Every export is forwarded to the genuine System32 CoreMessaging
//! (loaded by absolute path) via generated uniform-signature stubs
//! (see build.rs); hooks live in `drover-hooks`.

use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};

use drover_hooks::hooks;
use drover_hooks::winapi as w;

include!(concat!(env!("OUT_DIR"), "/forwards.rs"));

type CoreMsgFn = unsafe extern "system" fn(
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
) -> usize;

const E_FAIL: usize = 0x8000_4005u32 as i32 as isize as usize;

#[allow(clippy::too_many_arguments)]
fn call_coremsg_real(
    index: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
    a7: usize,
    a8: usize,
    a9: usize,
    a10: usize,
    a11: usize,
) -> usize {
    let addr = REAL_COREMSG_FNS[index].load(Ordering::Relaxed);
    if addr == 0 {
        return E_FAIL;
    }
    unsafe {
        std::mem::transmute::<usize, CoreMsgFn>(addr)(
            a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11,
        )
    }
}

fn load_real_coremsg() {
    let module = w::load_system_dll("CoreMessaging.dll");
    if module.is_null() {
        return;
    }
    for (i, name) in COREMSG_EXPORT_NAMES.iter().enumerate() {
        let addr = w::proc_address(module, name);
        REAL_COREMSG_FNS[i].store(addr as usize, Ordering::Relaxed);
    }
}

#[no_mangle]
pub extern "system" fn DllMain(module: *mut c_void, reason: u32, _reserved: *mut c_void) -> i32 {
    const DLL_PROCESS_ATTACH: u32 = 1;
    if reason == DLL_PROCESS_ATTACH {
        // Phoenix loads this carrier with LoadLibraryW; pin it so a
        // FreeLibrary cannot unmap the code our detours jump to.
        w::pin_self_module(module);
        load_real_coremsg();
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
