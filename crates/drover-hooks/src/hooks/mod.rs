//! Hook implementation, split by area into included part-files
//! (single module namespace, concatenated in original order):
//!   core.rs     — statics, logging, config accessors, shared types
//!   registry.rs — socket registry and pending-tunnel bookkeeping
//!   minhook.rs  — MinHook FFI, trampolines, real-fn slots, hit counters
//!   detours.rs  — socket/send/recv detours, UDP voice trigger, fake-200
//!   env.rs      — GetCommandLineW / GetEnvironmentVariableW detours
//!   process.rs  — CreateProcessW detour (planting, updater env)
//!   tunnels.rs  — connect redirection, lazy SOCKS/HTTP tunnel handshake
//!   install.rs  — loopback bridge, install(), config self-heal
include!("core.rs");
include!("registry.rs");
include!("minhook.rs");
include!("detours.rs");
include!("env.rs");
include!("process.rs");
include!("tunnels.rs");
include!("install.rs");

#[cfg(test)]
mod tests;
