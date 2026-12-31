//! The 17 exports of the genuine `version.dll`, in the system ordinal
//! order (see `version.def`). Each one forwards its arguments untouched
//! to the matching function in the real System32\version.dll.
//!
//! Signature trick: every version API takes <=8 pointer-sized arguments
//! and returns BOOL or DWORD in EAX on x86-64. A uniform 8xusize
//! prototype therefore forwards correctly regardless of the exact C
//! signature. Eight is the real maximum: `VerFindFileW` and
//! `VerInstallFileW` each take 8 parameters (uFlags + 5-6 pointers +
//! two out length pointers). Windows SDK 10.0.26100 `winver.h`.

use drover_hooks::hooks::REAL_VERSION_FNS;
use std::sync::atomic::Ordering;

type VersionFn =
    unsafe extern "system" fn(usize, usize, usize, usize, usize, usize, usize, usize) -> i32;

#[allow(clippy::too_many_arguments)]
fn call_real(
    index: usize,
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    e: usize,
    f: usize,
    g: usize,
    h: usize,
) -> i32 {
    let addr = REAL_VERSION_FNS[index].load(Ordering::Relaxed);
    if addr == 0 {
        return 0;
    }
    unsafe { std::mem::transmute::<usize, VersionFn>(addr)(a, b, c, d, e, f, g, h) }
}

macro_rules! forwarder {
    ($name:ident, $index:expr) => {
        #[no_mangle]
        pub extern "system" fn $name(
            a: usize,
            b: usize,
            c: usize,
            d: usize,
            e: usize,
            f: usize,
            g: usize,
            h: usize,
        ) -> i32 {
            call_real($index, a, b, c, d, e, f, g, h)
        }
    };
}

forwarder!(GetFileVersionInfoA, 0);
forwarder!(GetFileVersionInfoByHandle, 1);
forwarder!(GetFileVersionInfoExA, 2);
forwarder!(GetFileVersionInfoExW, 3);
forwarder!(GetFileVersionInfoSizeA, 4);
forwarder!(GetFileVersionInfoSizeExA, 5);
forwarder!(GetFileVersionInfoSizeExW, 6);
forwarder!(GetFileVersionInfoSizeW, 7);
forwarder!(GetFileVersionInfoW, 8);
forwarder!(VerFindFileA, 9);
forwarder!(VerFindFileW, 10);
forwarder!(VerInstallFileA, 11);
forwarder!(VerInstallFileW, 12);
forwarder!(VerLanguageNameA, 13);
forwarder!(VerLanguageNameW, 14);
forwarder!(VerQueryValueA, 15);
forwarder!(VerQueryValueW, 16);

// (VERSION_FN_NAMES lives in drover-hooks, which resolves the real
// System32 entry points at install time.)
