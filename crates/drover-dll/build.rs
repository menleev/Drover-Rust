//! Link the export definitions so our `version.dll` carries the exact
//! names/ordinals of the genuine Windows version.dll. (MinHook is
//! compiled by drover-hooks' build script.)

use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let def = manifest_dir.join("version.def");
    println!("cargo:rerun-if-changed={}", def.display());
    println!("cargo:rustc-cdylib-link-arg=/DEF:{}", def.display());
}
