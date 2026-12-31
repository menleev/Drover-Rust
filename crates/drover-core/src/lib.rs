//! Shared logic for Discord Drover: proxy URL parsing, `drover.ini`,
//! Discord installation discovery, SOCKS4/4a/5 handshakes, and the
//! loopback HTTP→SOCKS bridge. Pure std so this crate stays dependency-free.

pub mod bridge;
pub mod config;
pub mod folders;
pub mod proxy;
pub mod socks;
