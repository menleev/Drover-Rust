//! Shared interception core used by both Discord Drover carriers:
//! the Electron `version.dll` proxy (`drover-dll`) and the Phoenix
//! `bcrypt.dll` proxy (`drover-bcrypt`, which also loads into the
//! Phoenix media engine process that never imports version.dll).

pub mod hooks;
pub mod winapi;
