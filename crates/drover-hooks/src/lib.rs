//! Shared interception core used by both Discord Drover carriers:
//! the Electron `version.dll` proxy (`drover-dll`) and the Phoenix
//! `CoreMessaging.dll` proxy (`drover-coremsg`).

pub mod hooks;
pub mod winapi;
