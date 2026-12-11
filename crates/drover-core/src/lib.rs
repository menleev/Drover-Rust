//! Shared logic for Discord Drover: proxy URL parsing, `drover.ini`,
//! and Discord installation discovery. Used by both the injected DLL
//! and the installer GUI. Pure std (plus raw Win32 FFI for the registry
//! and Toolhelp snapshots) so this crate stays dependency-free.

pub mod bridge;
pub mod config;
pub mod folders;
pub mod proxy;
pub mod socks;
