// Inline hooks (MinHook) implementing the Drover behaviour, plus the
// socket registry. Parity notes versus the Delphi original are kept
// next to each hook; deliberate deviations are marked "Deviation:".

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use drover_core::config::{COREMSG_FILENAME, DLL_FILENAME, OPTIONS_FILENAME, PACKET_FILENAME};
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
/// Full path of the carrier DLL actually loaded in this process and its
/// directory. Injected carriers keep their original folder here even when
/// the host executable lives elsewhere (root updater, media helper).
static CARRIER_PATH: OnceLock<PathBuf> = OnceLock::new();
static CARRIER_DIR: OnceLock<PathBuf> = OnceLock::new();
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
    if n <= 3 || n.is_multiple_of(1000) {
        log_line(&format!("[hit] {name} #{n}"));
    }
}

/// Clean stale per-pid logs from previous launches off the loader lock.
/// Only files older than 10 minutes are removed; sibling processes from
/// this launch keep their fresh files (capped at `MAX_RETAINED_LOGS`).
fn cleanup_stale_logs(dir: &Path, own_name: &str) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut fresh: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !(name.starts_with("drover-") && name.ends_with(".log")) || name == own_name {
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
        fresh.sort_by_key(|b| std::cmp::Reverse(b.1));
        for (path, _) in fresh.into_iter().skip(MAX_RETAINED_LOGS) {
            let _ = std::fs::remove_file(path);
        }
    }
}

static STALE_LOG_CLEANUP_TARGET: OnceLock<(PathBuf, String)> = OnceLock::new();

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
                // Defer directory scan/removal to the post-install helper
                // thread so DllMain does not walk the directory under the
                // loader lock.
                let _ = STALE_LOG_CLEANUP_TARGET.set((dir.clone(), own_name.clone()));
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

/// Path of the carrier DLL that contains this hook code (`version.dll` or
/// `CoreMessaging.dll`), found through the module owning this function.
fn own_carrier_path() -> Option<PathBuf> {
    let mut module: *mut c_void = std::ptr::null_mut();
    let ok = unsafe {
        w::GetModuleHandleExW(
            w::GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            own_carrier_path as *const () as *const u16,
            &mut module,
        )
    };
    if ok == 0 || module.is_null() {
        return None;
    }
    w::module_path(module)
}

fn discord_base_dir() -> Option<PathBuf> {
    EXE_PATH
        .get()
        .and_then(|p| p.parent())
        .map(folders::discord_root_of)
}

fn client_backup_dir(kind: &str) -> PathBuf {
    std::env::temp_dir().join("DroverBackup").join(kind)
}

/// Which client family this carrier belongs to. Prefer explicit markers
/// (host exe folder layout, Phoenix carrier name), then the actual carrier
/// folder layout, then the host exe folder layout (custom installs where
/// the carrier was injected from a backup/temp dir).
fn current_client_kind() -> &'static str {
    if IS_PHOENIX_EXE.get().copied().unwrap_or(false) {
        return "phoenix";
    }
    let carrier_is_coremsg = CARRIER_PATH
        .get()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case(COREMSG_FILENAME))
        .unwrap_or(false);
    if carrier_is_coremsg {
        return "phoenix";
    }
    if let Some(dir) = CARRIER_PATH.get().and_then(|p| p.parent()) {
        if dir_client_kind(dir) == Some("phoenix") {
            return "phoenix";
        }
    }
    if let Some(dir) = EXE_DIR.get() {
        if dir_client_kind(dir) == Some("phoenix") {
            return "phoenix";
        }
    }
    "app"
}

/// Client family that owns a version folder, if it is a client folder.
fn dir_client_kind(dir: &Path) -> Option<&'static str> {
    if folders::is_phoenix_dir(dir) {
        return Some("phoenix");
    }
    if folders::is_electron_dir(dir) {
        return Some("app");
    }
    None
}

/// Version folders of one client family under the Discord base, newest
/// first. Never mixes Electron (`app-*`) and Phoenix (`phoenix-*`) folders.
fn family_version_dirs(kind: &str) -> Vec<PathBuf> {
    let Some(base) = discord_base_dir() else {
        return Vec::new();
    };
    let mut family: Vec<PathBuf> = folders::app_dirs_in_base(&base)
        .into_iter()
        .filter(|c| dir_client_kind(c) == Some(kind))
        .collect();
    let mut ordered: Vec<PathBuf> = Vec::new();
    while let Some(newest) = folders::newest_install_dir(&family) {
        family.retain(|p| p != &newest);
        ordered.push(newest);
    }
    ordered
}

fn push_unique_dir(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if !dir.as_os_str().is_empty() && !dirs.iter().any(|d| d == &dir) {
        dirs.push(dir);
    }
}

/// Current host exe / carrier folders that belong to `kind`. Prefer the
/// process's own exe folder (a helper in a newer version folder injected with
/// a parent's carrier must read its own folder's config); fall back to the
/// carrier folder for root/updater processes whose exe dir is not a client
/// version folder.
fn active_family_dirs(kind: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(d) = EXE_DIR.get() {
        if dir_client_kind(d) == Some(kind) {
            push_unique_dir(&mut dirs, d.clone());
        }
    }
    if let Some(d) = CARRIER_DIR.get() {
        if dir_client_kind(d) == Some(kind) {
            push_unique_dir(&mut dirs, d.clone());
        }
    }
    dirs
}

/// Source directories for one family: version folders newest first, then
/// the active host/carrier folder of that family (custom installs outside
/// the Discord base). Never mixes families.
fn family_source_dirs(kind: &str) -> Vec<PathBuf> {
    let mut dirs = family_version_dirs(kind);
    for dir in active_family_dirs(kind) {
        push_unique_dir(&mut dirs, dir);
    }
    dirs
}

/// Pick the file with the newest modification time among `dirs`; ties keep
/// the earlier (higher-priority) directory. A config edited in the active
/// version folder therefore wins over an older planted copy in a staged
/// update folder.
fn newest_file_in_dirs(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    let mut best: Option<(PathBuf, Option<std::time::SystemTime>)> = None;
    for dir in dirs {
        let path = dir.join(name);
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let modified = meta.modified().ok();
        let replace = match &best {
            None => true,
            Some((_, best_time)) => match (modified, best_time) {
                (Some(m), Some(b)) => m > *b,
                (Some(_), None) => true,
                _ => false,
            },
        };
        if replace {
            best = Some((path, modified));
        }
    }
    best.map(|(path, _)| path)
}

/// Best source file across one family's version folders and active
/// host/carrier folder by newest modification time.
fn find_family_newest(kind: &str, name: &str) -> Option<PathBuf> {
    newest_file_in_dirs(&family_source_dirs(kind), name)
}

/// Candidate directories for a specific client family, best first:
/// newest version folders of the family, then the current host exe /
/// carrier folder if they belong to the family, then that family's temp
/// backup. Never mixes Electron and Phoenix folders.
fn kind_source_dirs(kind: &str) -> Vec<PathBuf> {
    let mut dirs = family_version_dirs(kind);
    for dir in active_family_dirs(kind) {
        push_unique_dir(&mut dirs, dir);
    }
    push_unique_dir(&mut dirs, client_backup_dir(kind));
    dirs
}

/// Source file for planting into a target of `kind`: newest modification
/// time wins across same-family version folders, the temp backup and the
/// current host/carrier folder (only if it belongs to the same family).
/// Ties keep version-folder order (newest version first), then backup, then
/// active folder.
fn find_plant_source(kind: &str, name: &str) -> Option<PathBuf> {
    let mut dirs = family_version_dirs(kind);
    push_unique_dir(&mut dirs, client_backup_dir(kind));
    for dir in active_family_dirs(kind) {
        push_unique_dir(&mut dirs, dir);
    }
    newest_file_in_dirs(&dirs, name)
}

fn find_kind_file(kind: &str, name: &str) -> Option<PathBuf> {
    kind_source_dirs(kind)
        .into_iter()
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// Directories searched for the CURRENT process's config/packet: its own
/// same-family carrier/host folder first (the active version), then the
/// family temp backup, then other same-family version folders newest first.
fn carrier_source_dirs() -> Vec<PathBuf> {
    let kind = current_client_kind();
    let mut dirs = active_family_dirs(kind);
    push_unique_dir(&mut dirs, client_backup_dir(kind));
    for client in family_version_dirs(kind) {
        push_unique_dir(&mut dirs, client);
    }
    dirs
}

fn resolve_config_file(name: &str) -> Option<PathBuf> {
    carrier_source_dirs()
        .into_iter()
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn read_config_bytes(name: &str) -> Vec<u8> {
    resolve_config_file(name)
        .and_then(|p| std::fs::read(p).ok())
        .unwrap_or_default()
}

/// Hosts allowed to install hooks. Keeps the carrier inert when some other
/// application happens to load the DLL (parity with hdrover's
/// IsAnyDiscordProcessExecutable guard).
fn is_supported_host(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    folders::is_discord_executable(&lower)
        || lower == "discord_media.exe"
        || lower == "discord helper (crash handler).exe"
        || lower == "discord_orig.exe"
        || lower == "updater_bootstrap.exe"
        || lower == "updater_launcher.exe"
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
    /// The original connect destination was the configured proxy itself
    /// (Chromium's own CONNECT to the proxy, which is deliberately not
    /// redirected). Only such sockets may get Proxy-Authorization
    /// injected: for tunnelled or bypassed sockets the first payload is
    /// the origin request and would leak the proxy credentials.
    to_proxy: bool,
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
const PROXY_AUTH_HEADER_PREFIX: &[u8] = b"proxy-authorization:";
const USER_AGENT_HEADER_PREFIX: &[u8] = b"user-agent:";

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

