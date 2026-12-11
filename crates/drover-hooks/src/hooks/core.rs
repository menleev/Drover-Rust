// Inline hooks (MinHook) implementing the Drover behaviour, plus the
// socket registry. Parity notes versus the Delphi original are kept
// next to each hook; deliberate deviations are marked "Deviation:".

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use drover_core::config::{DLL_FILENAME, OPTIONS_FILENAME, PACKET_FILENAME};
use drover_core::folders;
use drover_core::proxy::{base64_encode, ProxyValue};
use drover_core::socks::{read_socks_reply_io, socks4_connect_io, socks_auth_handshake_io};

use crate::winapi as w;

// ---------------------------------------------------------------------------
// Globals
// ---------------------------------------------------------------------------

static PROXY: OnceLock<ProxyValue> = OnceLock::new();
static OPTIONS: OnceLock<drover_core::config::DroverOptions> = OnceLock::new();
static IS_PHOENIX_EXE: OnceLock<bool> = OnceLock::new();
static EXE_PATH: OnceLock<PathBuf> = OnceLock::new();
static EXE_DIR: OnceLock<PathBuf> = OnceLock::new();
static CMDLINE_CACHE: OnceLock<Vec<u16>> = OnceLock::new();
static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Real System32\version.dll entry points, resolved at install time.
/// The version.dll carrier's exports forward through these; the
/// bcrypt carrier doesn't export them but install() still populates
/// them harmlessly (shared install path).
pub static REAL_VERSION_FNS: [AtomicUsize; 17] = [const { AtomicUsize::new(0) }; 17];

pub const VERSION_FN_NAMES: [&str; 17] = [
    "GetFileVersionInfoA",
    "GetFileVersionInfoByHandle",
    "GetFileVersionInfoExA",
    "GetFileVersionInfoExW",
    "GetFileVersionInfoSizeA",
    "GetFileVersionInfoSizeExA",
    "GetFileVersionInfoSizeExW",
    "GetFileVersionInfoSizeW",
    "GetFileVersionInfoW",
    "VerFindFileA",
    "VerFindFileW",
    "VerInstallFileA",
    "VerInstallFileW",
    "VerLanguageNameA",
    "VerLanguageNameW",
    "VerQueryValueA",
    "VerQueryValueW",
];

static LOG_FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// Logging is OFF unless `logs=true` (or a log path) is set in drover.ini,
/// or DROVER_LOG is set in the environment. When off: no file is opened,
/// nothing is written, and hit counters are not even incremented.
static LOG_ENABLED: AtomicBool = AtomicBool::new(false);

fn logging_on() -> bool {
    LOG_ENABLED.load(Ordering::Relaxed)
}

pub fn log_line(message: &str) {
    if !LOG_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    if let Ok(mut guard) = LOG_FILE.lock() {
        if let Some(file) = guard.as_mut() {
            let _ = writeln!(file, "{message}");
            let _ = file.flush();
        }
    }
}

fn hit(counter: &AtomicU64, name: &str) {
    if !LOG_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let n = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if n <= 3 || n % 1000 == 0 {
        log_line(&format!("[hit] {name} #{n}"));
    }
}

fn init_logging(options: &drover_core::config::DroverOptions) {
    use std::path::PathBuf;
    let mut path_opt: Option<PathBuf> = None;

    // Explicit developer override via environment wins.
    if let Ok(p) = std::env::var(LOG_ENV_VAR) {
        if !p.trim().is_empty() {
            path_opt = Some(PathBuf::from(p.trim()));
        }
    }

    if path_opt.is_none() {
        let raw = options.logs.trim();
        let lower = raw.to_ascii_lowercase();
        let truthy = matches!(lower.as_str(), "true" | "1" | "yes" | "on");
        let path_like = raw.contains('\\') || raw.contains('/') || lower.ends_with(".log");
        if truthy {
            if let Some(dir) = EXE_DIR.get() {
                // Per-pid file: Discord runs several processes sharing
                // this DLL; one shared truncated file races between them.
                let own_name = format!("drover-{}.log", unsafe { w::GetCurrentProcessId() });
                // Clean stale per-pid logs from previous launches.
                // Only files older than 10 minutes are removed: sibling
                // processes from THIS launch have just-created (open)
                // files and must survive; a previous launch's leftovers
                // age out on the next launch after that window.
                if let Ok(entries) = std::fs::read_dir(dir) {
                    let mut fresh: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let name = name.to_string_lossy();
                        if !(name.starts_with("drover-") && name.ends_with(".log"))
                            || name == own_name
                        {
                            continue;
                        }
                        let modified = entry.metadata().ok().and_then(|m| m.modified().ok());
                        let stale = modified
                            .map(|t| t.elapsed().unwrap_or_default() > STALE_LOG_AGE)
                            .unwrap_or(false);
                        if stale {
                            let _ = std::fs::remove_file(entry.path());
                        } else if let Some(mtime) = modified {
                            fresh.push((entry.path(), mtime));
                        }
                    }
                    // Cap retained files even inside the age window
                    // (crash-loop launches can mint many quickly).
                    fresh.sort_by(|a, b| b.1.cmp(&a.1));
                    for (path, _) in fresh.into_iter().skip(MAX_RETAINED_LOGS) {
                        let _ = std::fs::remove_file(path);
                    }
                }
                path_opt = Some(dir.join(own_name));
            }
        } else if path_like {
            let p = PathBuf::from(raw);
            path_opt = Some(if p.is_absolute() {
                p
            } else {
                EXE_DIR.get().map(|d| d.join(&p)).unwrap_or(p)
            });
        }
        // "false"/absent/anything else: logging stays fully off.
    }

    if let Some(path) = path_opt {
        // Truncated on every launch (per-pid default file; stale
        // per-pid files are cleaned up in the truthy branch above).
        if let Ok(file) = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
        {
            if let Ok(mut guard) = LOG_FILE.lock() {
                *guard = Some(file);
            }
            LOG_ENABLED.store(true, Ordering::Relaxed);
        }
    }
}

fn proxy() -> &'static ProxyValue {
    PROXY.get_or_init(ProxyValue::default)
}

fn options() -> &'static drover_core::config::DroverOptions {
    OPTIONS.get_or_init(Default::default)
}

// ---------------------------------------------------------------------------
// Socket registry (SocketManager.pas equivalent, plus closesocket removal
// so a reused handle is never mistaken for the previous socket)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct PendingTunnel {
    /// Textual destination IP (from the original sockaddr).
    ip: String,
    family: u8,
    port: u16,
    /// Bytes the caller asked ConnectEx to send right after connecting;
    /// must be delivered after the tunnel handshake, in order.
    presend: Vec<u8>,
}

#[derive(Clone)]
struct SocketInfo {
    is_tcp: bool,
    is_udp: bool,
    has_sent: bool,
    /// Last mode set via ioctlsocket(FIONBIO) (tracked by our ioctlsocket
    /// hook; false = blocking, the default at creation).
    nonblocking: bool,
    pending: Option<PendingTunnel>,
    /// A tunnel handshake is currently being performed by another thread.
    tunnelling: bool,
    /// The last claimed tunnel handshake failed (until a new pending is set).
    tunnel_failed: bool,
    /// Bytes of the synthesized HTTP 200 response not yet delivered to the
    /// caller (legacy SOCKS5-conversion path; see my_recv).
    fake_remaining: usize,
    /// Monotonic per-registration id. Tunnel completion writes back only
    /// if the current entry still has this id (handle-reuse ABA guard).
    entry_id: u64,
}

const FAKE_HTTP_200: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

// --- Tunables (single source of truth; see drover.ini for user-facing ones) ---
const HANDSHAKE_TIMEOUT_SEC: i32 = 10;
const TUNNEL_WAIT_TIMEOUT_MS: u64 = 60_000;

const MAX_PACKET_BYTES: usize = 1400;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
/// Discord voice server UDP port range (observed 19325 in Electron;
/// Phoenix allocates from the same pool). First packets to ports in
/// this range get the prefix injection regardless of exact length.
// Voice destination-port range defaults live in drover-core config
// (DEFAULT_VOICE_PORT_MIN/MAX, overridable via drover.ini).
const MAX_HTTP_HEAD_BYTES: usize = 8192;
const STALE_LOG_AGE: std::time::Duration = std::time::Duration::from_secs(600);
const MAX_RETAINED_LOGS: usize = 20;
const BRIDGE_USER: &str = "drover";
const LOG_ENV_VAR: &str = "DROVER_LOG";
const REG_EXE_NAME: &str = "reg.exe";
const PROXY_ENV_NAMES: [&str; 2] = ["http_proxy", "https_proxy"];
const USER_AGENT_HEADER: &str = "User-Agent:";
const PROXY_AUTH_HEADER_LINE: &[u8] = b"\r\nProxy-Authorization: ";

static SOCKETS: Mutex<Option<HashMap<usize, SocketInfo>>> = Mutex::new(None);
static NEXT_ENTRY_ID: AtomicU64 = AtomicU64::new(1);
/// Number of sockets with a pending tunnel. Fast path in ensure_tunnel:
/// zero means no registry lock is needed on the send/recv hot path.
/// (Set under the registry lock at the same points pendings are
/// created/taken, so a legit caller — which only sends after connect
/// returns — always observes its own pending increment.)
static PENDING_TUNNELS: AtomicUsize = AtomicUsize::new(0);

/// Wakeup channel for ensure_tunnel waiters (replaces 2 ms
/// Sleep-polling of the registry for up to TUNNEL_WAIT_TIMEOUT_MS).
static TUNNEL_CHANGED: OnceLock<(std::sync::Mutex<()>, std::sync::Condvar)> = OnceLock::new();

fn tunnel_changed() -> &'static (std::sync::Mutex<()>, std::sync::Condvar) {
    TUNNEL_CHANGED.get_or_init(|| (std::sync::Mutex::new(()), std::sync::Condvar::new()))
}

fn notify_tunnel_waiters() {
    let (lock, cvar) = tunnel_changed();
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    cvar.notify_all();
}

