//! Build vendored MinHook (C) as a static lib linked into whichever
//! carrier DLL consumes this crate.

use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let minhook = manifest_dir.join("../../third_party/minhook");
    let src = minhook.join("src");

    println!("cargo:rerun-if-changed={}", src.display());
    println!(
        "cargo:rerun-if-changed={}",
        minhook.join("include/MinHook.h").display()
    );

    // x86-64 only (current Discord is x64-only): hde64 decoder.
    let mut build = cc::Build::new();
    build
        .include(minhook.join("include"))
        .include(&src)
        .file(src.join("buffer.c"))
        .file(src.join("hook.c"))
        .file(src.join("trampoline.c"))
        .file(src.join("hde/hde64.c"))
        .define("WIN32", None)
        .define("_WINDOWS", None)
        .warnings(false);
    if std::env::var("TARGET")
        .map(|t| t.contains("x86_64"))
        .unwrap_or(false)
    {
        build.define("DISABLE_DELAY_HOOKS", None);
    }
    // Match the workspace-wide dynamic CRT (.cargo/config.toml):
    // MinHook objects must use /MD like the Rust side, otherwise two
    // CRT heaps end up in one DLL.
    if std::env::var("TARGET")
        .map(|t| t.contains("windows-msvc"))
        .unwrap_or(false)
    {
        build.flag("/MD");
    }
    build.compile("minhook");
}
