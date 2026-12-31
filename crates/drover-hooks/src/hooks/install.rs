// ---------------------------------------------------------------------------
// Loopback HTTP -> SOCKS5 bridge.
//
// The env hook advertises an http:// proxy. For HTTP-proxy upstreams
// that is the real proxy. For SOCKS5 upstreams env-reading clients
// (Node env-proxy agents, reqwest, curl, ...) would speak HTTP to a
// SOCKS listener and fail — and our connect redirection deliberately
// skips destinations that already are the proxy. So for SOCKS5 mode
// we listen on an ephemeral loopback port and advertise THAT as the
// http proxy; the bridge translates CONNECT/absolute-form requests
// into SOCKS5 (with username/password subnegotiation when configured)
// and relays bytes. Chromium ignores env vars and is unaffected.
// ---------------------------------------------------------------------------

static BRIDGE_PORT: OnceLock<u16> = OnceLock::new();
static BRIDGE_STARTING: AtomicBool = AtomicBool::new(false);

/// Wakeup channel for env-hook threads waiting on BRIDGE_PORT
/// (replaces Sleep-polling inside the GetEnvironmentVariableW detour,
/// which can run under the loader lock during early CRT init).
static BRIDGE_CHANGED: OnceLock<(std::sync::Mutex<()>, std::sync::Condvar)> = OnceLock::new();

fn bridge_changed() -> &'static (std::sync::Mutex<()>, std::sync::Condvar) {
    BRIDGE_CHANGED.get_or_init(|| (std::sync::Mutex::new(()), std::sync::Condvar::new()))
}

fn notify_bridge_waiters() {
    let (lock, cvar) = bridge_changed();
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    cvar.notify_all();
}

/// Wait briefly (<= ~200 ms) for a racing starter thread to publish
/// the bridge port.
fn wait_bridge_port() -> Option<u16> {
    if let Some(p) = BRIDGE_PORT.get() {
        return Some(*p);
    }
    let (lock, cvar) = bridge_changed();
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..40 {
        if let Some(p) = BRIDGE_PORT.get() {
            return Some(*p);
        }
        let (g, _) = cvar
            .wait_timeout(guard, std::time::Duration::from_millis(5))
            .unwrap_or_else(|e| e.into_inner());
        guard = g;
    }
    BRIDGE_PORT.get().copied()
}
static BRIDGE_TOKEN: OnceLock<String> = OnceLock::new();

fn gen_bridge_token() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    // Preferred: OS CSPRNG (token guards the loopback bridge against
    // other local users). Time+pid splitmix below is only a fallback.
    // Resolved dynamically from the SYSTEM bcrypt.dll (absolute path).
    let mut random = [0u8; 32];
    static GEN_RANDOM_ADDR: OnceLock<usize> = OnceLock::new();
    let gen_random_addr = *GEN_RANDOM_ADDR.get_or_init(|| {
        let module = w::load_system_dll("bcrypt.dll");
        w::proc_address(module, "BCryptGenRandom") as usize
    });
    let status = if gen_random_addr != 0 {
        type GenRandomFn = unsafe extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32;
        let f: GenRandomFn = unsafe { std::mem::transmute::<usize, GenRandomFn>(gen_random_addr) };
        unsafe {
            f(
                std::ptr::null_mut(),
                random.as_mut_ptr(),
                random.len() as u32,
                0x0000_0002, // BCRYPT_USE_SYSTEM_PREFERRED_RNG
            )
        }
    } else {
        -1
    };
    if status == 0 {
        let mut out = String::with_capacity(64);
        for b in random {
            out.push_str(&format!("{b:02x}"));
        }
        return out;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = unsafe { w::GetCurrentProcessId() } as u64;
    // splitmix64 mixing constants (named for readability).
    const SEED_MUL: u64 = 0x9E37_79B9_7F4A_7C15;
    const MIX_MUL_1: u64 = 0xBF58_476D_1CE4_E5B9;
    const MIX_MUL_2: u64 = 0x94D0_49BB_1331_11EB;
    let mut x = nanos ^ pid.wrapping_mul(SEED_MUL);
    let mut out = String::with_capacity(32);
    for _ in 0..2 {
        x = x.wrapping_add(SEED_MUL);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(MIX_MUL_1);
        z = (z ^ (z >> 27)).wrapping_mul(MIX_MUL_2);
        x = z ^ (z >> 31);
        out.push_str(&format!("{x:016x}"));
    }
    out
}

fn start_socks_bridge() {
    let p = proxy();
    if !p.specified || !(p.is_socks5 || p.is_socks4) {
        return;
    }
    // One starter at a time; reset on failure so a later env query can retry.
    if BRIDGE_STARTING.swap(true, Ordering::SeqCst) {
        return;
    }
    // A panic anywhere below must not strand BRIDGE_STARTING=true
    // forever (the bridge would never retry). On success the flag
    // intentionally stays set: BRIDGE_PORT gates re-entry by callers.
    let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = BRIDGE_TOKEN.set(gen_bridge_token());
        let token = BRIDGE_TOKEN.get().map(|s| s.as_str()).unwrap_or("");
        let auth = if p.is_auth {
            Some((p.login.as_str(), p.password.as_str()))
        } else {
            None
        };
        let bridge_logger: drover_core::bridge::BridgeLogger =
            std::sync::Arc::new(|msg: &str| log_line(&format!("[bridge] {msg}")));
        match drover_core::bridge::start_bridge(
            &p.host,
            p.port,
            auth,
            token,
            Some(bridge_logger),
            p.is_socks4,
            p.is_socks4a,
        ) {
            Some(port) => {
                if BRIDGE_PORT.set(port).is_err() {
                    return false;
                }
                notify_bridge_waiters();
                if logging_on() {
                    let scheme = if p.is_socks4a {
                        "socks4a"
                    } else if p.is_socks4 {
                        "socks4"
                    } else {
                        "socks5"
                    };
                    log_line(&format!(
                        "[bridge] listening 127.0.0.1:{port} token={}… -> {scheme} {}:{}",
                        &token[..8.min(token.len())],
                        p.host,
                        p.port
                    ));
                }
                true
            }
            None => false,
        }
    }));
    if !matches!(started, Ok(true)) {
        BRIDGE_STARTING.store(false, Ordering::SeqCst);
        notify_bridge_waiters();
    }
}

// ---------------------------------------------------------------------------
// Installation
// ---------------------------------------------------------------------------

fn create_hook<F>(
    target: *const c_void,
    detour: F,
    trampoline_slot: &AtomicUsize,
    label: &str,
) -> bool
where
    F: Copy,
{
    if target.is_null() {
        log_line(&format!("[hook] {label}: target missing, skipped"));
        return false;
    }
    let detour_ptr = fnptr(detour);
    log_line(&format!(
        "[hook] {label}: creating target={target:p} detour={detour_ptr:p}"
    ));
    let mut original: *mut c_void = std::ptr::null_mut();
    let status = unsafe { MH_CreateHook(target as *mut c_void, detour_ptr, &mut original) };
    if status != MH_OK || original.is_null() {
        log_line(&format!("[hook] {label}: MH_CreateHook failed ({status})"));
        return false;
    }
    trampoline_slot.store(original as usize, Ordering::Relaxed);
    log_line(&format!("[hook] {label}: created"));
    true
}

/// If `drover.ini` / `drover-packet.bin` are missing next to the
/// running exe (e.g. the Squirrel/integrated installer removed them,
/// or a fresh install folder after an update), recreate them from
/// the embedded default templates (`dist/` defaults).
///
/// Deliberately no copying from sibling install folders: those files
/// are untrusted input (a tampered ini silently redirects traffic;
/// worse, the same channel historically also carried DLLs). Our own
/// compile-time templates are the only source.
fn ensure_config_files_next_to_exe() {
    let Some(dir) = EXE_DIR.get() else { return };
    // Only main Discord client executables recreate missing config files
    // next to themselves; injected helper/updater processes must not
    // litter their host folder.
    let is_discord_host = EXE_PATH
        .get()
        .and_then(|p| p.file_name())
        .map(|n| folders::is_discord_executable(&n.to_string_lossy()))
        .unwrap_or(false);
    if !is_discord_host {
        return;
    }
    let ini = dir.join(OPTIONS_FILENAME);
    if !ini.is_file()
        && write_bytes_if_missing(&ini, drover_core::config::DEFAULT_INI_TEMPLATE.as_bytes())
        && logging_on()
    {
        log_line("[init] drover.ini recreated from default template");
    }
    let packet = dir.join(PACKET_FILENAME);
    if !packet.is_file() {
        let _ = write_bytes_if_missing(&packet, drover_core::config::DEFAULT_PACKET_TEMPLATE);
    }
}

// ---------------------------------------------------------------------------
// MoveFileExW / ReplaceFileW hooks: the Squirrel updater renames new
// version folders into place. When our carrier is loaded in the updater
// process (injected via CreateProcessW), these hooks plant our carrier
// + config into the fresh app-* / phoenix-* folder so it starts
// protected on the very first launch.
// ---------------------------------------------------------------------------

fn is_client_update_trigger(path: &Path) -> bool {
    if path.is_dir() {
        return true;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    folders::is_discord_executable(name)
        || name.eq_ignore_ascii_case("discord_media.exe")
        || name.eq_ignore_ascii_case("discord-packaging.json")
}

unsafe extern "system" fn my_move_file_ex_w(
    lp_existing: *const u16,
    lp_new: *const u16,
    flags: u32,
) -> i32 {
    let Some(real): Option<MoveFileExFn> = trampoline(&REAL_MOVE_FILE_EX_W) else {
        return 0;
    };
    let rc = real(lp_existing, lp_new, flags);
    if rc != 0 && !lp_new.is_null() {
        let saved_err = unsafe { w::GetLastError() };
        let new_path = w::wide_from_ptr(lp_new);
        let p = Path::new(&new_path);
        // Folder rename (`...\app-<ver>` / `...\phoenix-<ver>`) or a file
        // moved inside a version folder.
        let client_dir = if p.is_dir() {
            p
        } else {
            match p.parent() {
                Some(parent) => parent,
                None => {
                    unsafe { w::SetLastError(saved_err) };
                    return rc;
                }
            }
        };
        if folders::is_client_host_dir(client_dir) && is_client_update_trigger(p) {
            plant_into_client_siblings_of(client_dir);
        }
        unsafe { w::SetLastError(saved_err) };
    }
    rc
}

unsafe extern "system" fn my_replace_file_w(
    lp_existing: *const u16,
    lp_replacement: *const u16,
    lp_backup: *const u16,
    flags: u32,
    reserved1: *mut c_void,
    reserved2: *mut c_void,
) -> i32 {
    let Some(real): Option<ReplaceFileFn> = trampoline(&REAL_REPLACE_FILE_W) else {
        return 0;
    };
    let rc = real(lp_existing, lp_replacement, lp_backup, flags, reserved1, reserved2);
    if rc != 0 && !lp_existing.is_null() {
        let saved_err = unsafe { w::GetLastError() };
        let existing_path = w::wide_from_ptr(lp_existing);
        let p = Path::new(&existing_path);
        // The replaced file lives in the target version folder; the
        // replacement source may be a temp file elsewhere.
        let client_dir = if p.is_dir() {
            p
        } else {
            match p.parent() {
                Some(parent) => parent,
                None => {
                    unsafe { w::SetLastError(saved_err) };
                    return rc;
                }
            }
        };
        if folders::is_client_host_dir(client_dir) && is_client_update_trigger(p) {
            plant_into_client_siblings_of(client_dir);
        }
        unsafe { w::SetLastError(saved_err) };
    }
    rc
}

// ---------------------------------------------------------------------------
// WinHTTP / IE proxy config hooks (parity with hdrover's "fix updater
// proxy handling"): processes that query system proxy configuration get
// the configured proxy without touching the real registry or system
// settings. Only active when `proxy` is specified.
// ---------------------------------------------------------------------------

fn proxy_host_port(p: &ProxyValue) -> String {
    if p.host_is_ipv6 {
        format!("[{}]:{}", p.host, p.port)
    } else {
        format!("{}:{}", p.host, p.port)
    }
}

unsafe extern "system" fn my_winhttp_get_ie_proxy_config(
    config: *mut WinHttpCurrentUserIeProxyConfig,
) -> i32 {
    let p = proxy();
    if p.specified && !IS_PHOENIX_EXE.get().copied().unwrap_or(false) && !config.is_null() {
        let server = proxy_host_port(p);
        let wide = w::wide_z(&server);
        let bytes = wide.len() * std::mem::size_of::<u16>();
        let ptr = unsafe { w::GlobalAlloc(w::GMEM_FIXED, bytes) } as *mut u16;
        if ptr.is_null() {
            unsafe { w::SetLastError(8) }; // ERROR_NOT_ENOUGH_MEMORY
            return 0;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            *config = WinHttpCurrentUserIeProxyConfig {
                f_auto_detect: 0,
                lpsz_auto_config_url: std::ptr::null_mut(),
                lpsz_proxy: ptr,
                lpsz_proxy_bypass: std::ptr::null_mut(),
            };
        }
        return 1;
    }
    let Some(real): Option<WinHttpGetIEProxyConfigFn> = trampoline(&REAL_WINHTTP_IE_PROXY) else {
        return 0;
    };
    real(config)
}

fn registry_key_path(key: *mut c_void) -> String {
    let mut buf = [0u8; 2048];
    let mut len: u32 = 0;
    let status = unsafe {
        w::NtQueryKey(
            key,
            3, // KeyNameInformation
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut len,
        )
    };
    if status != 0 || len < 4 {
        return String::new();
    }
    let name_bytes = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let end = (4usize.saturating_add(name_bytes))
        .min(len as usize)
        .min(buf.len());
    let units: Vec<u16> = buf[4..end]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn is_internet_settings_key(key: *mut c_void) -> bool {
    let path = registry_key_path(key);
    let lower = path
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    lower.ends_with("\\software\\microsoft\\windows\\currentversion\\internet settings")
}

unsafe fn fill_fake_proxy_value(
    value_name: &str,
    value_type: *mut u32,
    data: *mut u8,
    data_len: *mut u32,
) -> i32 {
    if !data.is_null() && data_len.is_null() {
        return w::ERROR_INVALID_PARAMETER;
    }
    let p = proxy();
    let lower = value_name.to_ascii_lowercase();
    let (ty, bytes): (u32, Vec<u8>) = if lower == "proxyenable" {
        (4, 1u32.to_le_bytes().to_vec()) // REG_DWORD
    } else if lower == "proxyoverride" {
        (1, 0u16.to_le_bytes().to_vec()) // REG_SZ empty
    } else {
        let server = proxy_host_port(p);
        let wide = w::wide_z(&server);
        let mut bytes = Vec::with_capacity(wide.len() * 2);
        for u in wide {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        (1, bytes)
    };
    if !value_type.is_null() {
        *value_type = ty;
    }
    if !data_len.is_null() {
        let required = bytes.len() as u32;
        let too_small = !data.is_null() && *data_len < required;
        *data_len = required;
        if too_small {
            return w::ERROR_MORE_DATA;
        }
        if !data.is_null() {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), data, bytes.len());
        }
    }
    0
}

unsafe extern "system" fn my_reg_query_value_ex_w(
    key: *mut c_void,
    value_name: *const u16,
    reserved: *mut u32,
    value_type: *mut u32,
    data: *mut u8,
    data_len: *mut u32,
) -> i32 {
    let p = proxy();
    if p.specified && !IS_PHOENIX_EXE.get().copied().unwrap_or(false) && !value_name.is_null() {
        let name = w::wide_from_ptr(value_name);
        if (name.eq_ignore_ascii_case("ProxyEnable")
            || name.eq_ignore_ascii_case("ProxyServer")
            || name.eq_ignore_ascii_case("ProxyOverride"))
            && is_internet_settings_key(key)
        {
            return unsafe { fill_fake_proxy_value(&name, value_type, data, data_len) };
        }
    }
    let Some(real): Option<RegQueryValueExWFn> = trampoline(&REAL_REG_QUERY_VALUE_EX_W) else {
        return 5; // ERROR_ACCESS_DENIED
    };
    real(key, value_name, reserved, value_type, data, data_len)
}

/// Called once from DllMain (DLL_PROCESS_ATTACH). Never fails the host
/// process: on any error we simply log and continue unhooked.
pub fn install() {
    if INITIALIZED.swap(true, Ordering::SeqCst) {
        return;
    }
    // Cross-carrier guard: each carrier DLL has its OWN copy of the
    // statics above, so INITIALIZED cannot see another carrier that
    // already hooked this process. A named kernel mutex is shared
    // across module copies: if it already exists, another carrier
    // won the race and this copy must not install a second set of
    // hooks on the same targets. Handle is intentionally leaked
    // (process lifetime).
    //
    // The name MUST include the PID: named objects live in the
    // session namespace across processes. Without the PID, the
    // first Discord process (e.g. Electron main) would block hook
    // installation in every sibling process (renderer/network
    // service — where voice UDP lives), breaking RTC. Found live:
    // Electron voice died after this guard shipped.
    {
        static INSTALL_MUTEX: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let pid = unsafe { w::GetCurrentProcessId() };
        let name = w::wide_z(&format!("Local\\DroverHooksInstalled-{pid}"));
        let handle = *INSTALL_MUTEX.get_or_init(|| unsafe {
            w::SetLastError(0);
            w::CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) as usize
        });
        if handle != 0 && unsafe { w::GetLastError() } == 183 {
            // ERROR_ALREADY_EXISTS — another carrier copy beat us.
            return;
        }
    }

    let exe_path = w::module_path(std::ptr::null_mut());
    let exe_dir = exe_path
        .as_ref()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    if let Some(cp) = own_carrier_path() {
        if let Some(cd) = cp.parent() {
            let _ = CARRIER_DIR.set(cd.to_path_buf());
        }
        let _ = CARRIER_PATH.set(cp);
    }
    let host_name = exe_path
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    if !is_supported_host(&host_name) {
        // Some unrelated application loaded the carrier; stay inert.
        return;
    }
    let is_phoenix = exe_dir
        .as_ref()
        .map(|d| folders::is_phoenix_dir(d))
        .unwrap_or(false);
    let _ = IS_PHOENIX_EXE.set(is_phoenix);
    if let Some(p) = exe_path {
        let _ = EXE_PATH.set(p);
    }
    if let Some(d) = exe_dir {
        let _ = EXE_DIR.set(d);
    }
    // Config: current family's host/carrier folder, its temp backup, then
    // same-family sibling version folders.
    let options = match resolve_config_file(OPTIONS_FILENAME) {
        Some(p) => drover_core::config::load_options(&p),
        None => {
            ensure_config_files_next_to_exe();
            resolve_config_file(OPTIONS_FILENAME)
                .map(|p| drover_core::config::load_options(&p))
                .unwrap_or_default()
        }
    };
    let parsed = ProxyValue::parse(&options.proxy);
    let _ = PROXY.set(parsed.clone());
    let _ = OPTIONS.set(options.clone());
    init_logging(&options);
    log_line(&format!(
        "[init] exe={} proxy specified={} scheme={} host={} port={} auth={}",
        EXE_PATH
            .get()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        parsed.specified,
        parsed.scheme,
        parsed.host,
        parsed.port,
        parsed.is_auth,
    ));

    // Real version.dll forward targets (absolute System32 path).
    let version_module = w::load_system_dll("version.dll");
    for (i, name) in VERSION_FN_NAMES.iter().enumerate() {
        let addr = w::proc_address(version_module, name);
        REAL_VERSION_FNS[i].store(addr as usize, Ordering::Relaxed);
        if addr.is_null() && logging_on() {
            log_line(&format!(
                "[init] WARNING real version export missing: {name}"
            ));
        }
    }

    // Hook targets (resolved from System32 by absolute path to avoid app-dir
    // DLL hijacking; prefer GetModuleHandleW for already-loaded modules).
    let kernel32 = {
        let h = unsafe { w::GetModuleHandleW(w::wide_z("kernel32.dll").as_ptr()) };
        if h.is_null() {
            w::load_system_dll("kernel32.dll")
        } else {
            h
        }
    };
    let ws2 = {
        let h = unsafe { w::GetModuleHandleW(w::wide_z("WS2_32.dll").as_ptr()) };
        if h.is_null() {
            w::load_system_dll("WS2_32.dll")
        } else {
            h
        }
    };

    let status = unsafe { MH_Initialize() };
    log_line(&format!("[init] MH_Initialize status={status}"));
    if status != MH_OK {
        log_line("[init] continuing unhooked");
        return;
    }

    let mut enabled = 0usize;
    let mut hook_targets: Vec<*mut c_void> = Vec::new();

    macro_rules! hook {
        ($module:expr, $name:expr, $detour:expr, $slot:expr, $label:expr) => {{
            let target = w::proc_address($module, $name);
            if create_hook(target, $detour, $slot, $label) {
                enabled += 1;
                hook_targets.push(target as *mut c_void);
            }
        }};
    }

    hook!(
        kernel32,
        "GetCommandLineW",
        my_get_command_line_w as GetCmdLineFn,
        &REAL_GET_CMDLINE,
        "GetCommandLineW"
    );
    hook!(
        kernel32,
        "GetEnvironmentVariableW",
        my_get_environment_variable_w as GetEnvFn,
        &REAL_GET_ENV,
        "GetEnvironmentVariableW"
    );
    hook!(
        kernel32,
        "CreateProcessW",
        my_create_process_w as CreateProcessFn,
        &REAL_CREATE_PROCESS,
        "CreateProcessW"
    );
    hook!(ws2, "socket", my_socket as SocketFn, &REAL_SOCKET, "socket");
    hook!(
        ws2,
        "WSASocketW",
        my_wsa_socket_w as WsaSocketFn,
        &REAL_WSA_SOCKET_W,
        "WSASocketW"
    );
    hook!(
        ws2,
        "WSASocketA",
        my_wsa_socket_a as WsaSocketFn,
        &REAL_WSA_SOCKET_A,
        "WSASocketA"
    );
    hook!(
        ws2,
        "closesocket",
        my_close_socket as CloseSocketFn,
        &REAL_CLOSE_SOCKET,
        "closesocket"
    );
    hook!(ws2, "send", my_send as SendFn, &REAL_SEND, "send");
    hook!(ws2, "recv", my_recv as RecvFn, &REAL_RECV, "recv");
    hook!(
        ws2,
        "connect",
        my_connect as ConnectFn,
        &REAL_CONNECT,
        "connect"
    );
    hook!(
        ws2,
        "WSAConnect",
        my_wsa_connect as WsaConnectFn,
        &REAL_WSA_CONNECT,
        "WSAConnect"
    );
    hook!(
        ws2,
        "WSASend",
        my_wsa_send as WsaSendFn,
        &REAL_WSA_SEND,
        "WSASend"
    );
    hook!(
        ws2,
        "WSASendTo",
        my_wsa_send_to as WsaSendToFn,
        &REAL_WSA_SEND_TO,
        "WSASendTo"
    );
    hook!(
        ws2,
        "WSAIoctl",
        my_wsa_ioctl as WsaIoctlFn,
        &REAL_WSA_IOCTL,
        "WSAIoctl"
    );
    hook!(
        ws2,
        "ioctlsocket",
        my_ioctlsocket as IoctlSocketFn,
        &REAL_IOCTLSOCKET,
        "ioctlsocket"
    );
    hook!(
        ws2,
        "WSARecv",
        my_wsa_recv as WsaRecvFn,
        &REAL_WSA_RECV,
        "WSARecv"
    );
    hook!(
        ws2,
        "WSASendMsg",
        my_wsa_send_msg as WsaSendMsgFn,
        &REAL_WSA_SEND_MSG,
        "WSASendMsg"
    );
    hook!(
        ws2,
        "sendto",
        my_sendto as SendToFn,
        &REAL_SENDTO_HOOK,
        "sendto"
    );

    // File-system hooks: catch Squirrel moving new version folders into place.
    hook!(
        kernel32,
        "MoveFileExW",
        my_move_file_ex_w as MoveFileExFn,
        &REAL_MOVE_FILE_EX_W,
        "MoveFileExW"
    );
    hook!(
        kernel32,
        "ReplaceFileW",
        my_replace_file_w as ReplaceFileFn,
        &REAL_REPLACE_FILE_W,
        "ReplaceFileW"
    );

    // Proxy config APIs used by updaters/native clients instead of env vars.
    // Inside DllMain only hook modules already loaded in memory; if winhttp
    // or advapi32 is not loaded yet, defer loading + hooking to the background
    // maintenance thread so we do not call LoadLibraryW on non-KnownDLLs
    // under the loader lock.
    let mut defer_winhttp = false;
    let mut defer_advapi = false;
    if parsed.specified {
        let winhttp = unsafe { w::GetModuleHandleW(w::wide_z("winhttp.dll").as_ptr()) };
        if !winhttp.is_null() {
            hook!(
                winhttp,
                "WinHttpGetIEProxyConfigForCurrentUser",
                my_winhttp_get_ie_proxy_config as WinHttpGetIEProxyConfigFn,
                &REAL_WINHTTP_IE_PROXY,
                "WinHttpGetIEProxyConfigForCurrentUser"
            );
        } else {
            defer_winhttp = true;
        }
        let advapi = unsafe { w::GetModuleHandleW(w::wide_z("advapi32.dll").as_ptr()) };
        if !advapi.is_null() {
            hook!(
                advapi,
                "RegQueryValueExW",
                my_reg_query_value_ex_w as RegQueryValueExWFn,
                &REAL_REG_QUERY_VALUE_EX_W,
                "RegQueryValueExW"
            );
        } else {
            defer_advapi = true;
        }
    }

    build_command_line_cache();

    // Single transaction (one thread-freeze for all core hooks — runs
    // synchronously before DllMain returns so GetCommandLineW/Winsock calls
    // at process startup cannot race unhooked). On failure, roll back.
    let status = unsafe { MH_EnableHook(std::ptr::null_mut()) };
    if status != MH_OK {
        for target in &hook_targets {
            unsafe {
                MH_DisableHook(*target);
                MH_RemoveHook(*target);
            }
        }
        if logging_on() {
            log_line(&format!(
                "[init] hook enable failed, rolled back {enabled} hooks"
            ));
        }
        return;
    }
    log_line(&format!(
        "[init] hooks created={enabled} enable status={status}"
    ));

    // Off-loader-lock maintenance: backup directory scans/copies, stale log
    // cleanup, and loading/hooking optional system DLLs not yet mapped (only
    // in main client/updater processes — never force-load winhttp into
    // Chromium renderer/utility sandboxes).
    let manage_backups = should_manage_backups(&host_name);
    let late_winhttp = defer_winhttp && manage_backups;
    let late_advapi = defer_advapi && manage_backups;
    if manage_backups || STALE_LOG_CLEANUP_TARGET.get().is_some() || late_winhttp || late_advapi {
        let _ = std::thread::Builder::new()
            .name("drover-post-init".into())
            .spawn(move || {
                let _ = std::panic::catch_unwind(|| {
                    if let Some((dir, own_name)) = STALE_LOG_CLEANUP_TARGET.get() {
                        cleanup_stale_logs(dir, own_name);
                    }
                    if manage_backups {
                        seed_client_backups();
                        save_client_backup();
                    }
                    if late_winhttp {
                        let winhttp = w::load_system_dll("winhttp.dll");
                        let target =
                            w::proc_address(winhttp, "WinHttpGetIEProxyConfigForCurrentUser");
                        if create_hook(
                            target,
                            my_winhttp_get_ie_proxy_config as WinHttpGetIEProxyConfigFn,
                            &REAL_WINHTTP_IE_PROXY,
                            "WinHttpGetIEProxyConfigForCurrentUser(late)",
                        ) {
                            unsafe { MH_EnableHook(target) };
                        }
                    }
                    if late_advapi {
                        let advapi = w::load_system_dll("advapi32.dll");
                        let target = w::proc_address(advapi, "RegQueryValueExW");
                        if create_hook(
                            target,
                            my_reg_query_value_ex_w as RegQueryValueExWFn,
                            &REAL_REG_QUERY_VALUE_EX_W,
                            "RegQueryValueExW(late)",
                        ) {
                            unsafe { MH_EnableHook(target) };
                        }
                    }
                });
            });
    }
    // The SOCKS bridge starts lazily on the first env query (see
    // my_get_environment_variable_w) — processes that never read the
    // proxy env pay no bind/thread cost at startup.
}

fn build_command_line_cache() {
    let original: String = match trampoline::<GetCmdLineFn>(&REAL_GET_CMDLINE) {
        Some(real) => unsafe { w::wide_from_ptr(real() as *const u16) },
        None => w::wide_from_ptr(unsafe { w::GetCommandLineW() }),
    };
    let mut cmdline = original;
    let p = proxy();
    // Deviation: do not append a second --proxy-server if one is already
    // present on the real command line (the Delphi original always did).
    let exe_is_discord = EXE_PATH
        .get()
        .map(|p| {
            p.file_name()
                .map(|n| folders::is_discord_executable(&n.to_string_lossy()))
                .unwrap_or(false)
        })
        .unwrap_or(false);
    // Phoenix (Rust/GPUI client) parses no Chromium switches; appending
    // --proxy-server there is pointless and risks unknown-arg handling
    // differences. Its traffic is covered by socket-level tunnels
    // (the env hook deliberately abstains for Phoenix).
    let exe_is_phoenix = EXE_DIR
        .get()
        .map(|d| folders::is_phoenix_dir(d))
        .unwrap_or(false);
    // Only Electron app-* folders take Chromium switches (parity with
    // hdrover's IsAppHostDir guard); root launcher gets nothing.
    let exe_is_app_host = EXE_DIR
        .get()
        .map(|d| folders::is_electron_dir(d))
        .unwrap_or(false);
    if p.specified
        && exe_is_discord
        && exe_is_app_host
        && !exe_is_phoenix
        && !cmdline.contains("--proxy-server")
    {
        let flag = format!("--proxy-server={}", p.format_chrome_proxy());
        insert_before_double_dash(&mut cmdline, &flag);
    }
    let _ = CMDLINE_CACHE.set(w::wide_z(&cmdline));
    log_line(&format!(
        "[init] command line cache built (proxy flag appended={})",
        cmdline.contains("--proxy-server")
    ));
}

/// Insert a Chromium switch before the first unquoted ` -- ` separator
/// (Chromium ignores switches after `--` for rest arguments); append when
/// there is no separator. Parity with hdrover BuildCommandLineCache.
fn insert_before_double_dash(cmdline: &mut String, flag: &str) {
    let mut search_from = 0usize;
    while let Some(rel) = cmdline[search_from..].find(" -- ") {
        let idx = search_from + rel;
        let quotes = cmdline[..idx].bytes().filter(|&b| b == b'"').count();
        if quotes % 2 == 0 {
            cmdline.insert_str(idx, &format!(" {flag}"));
            return;
        }
        search_from = idx + 4;
    }
    if !cmdline.is_empty() {
        cmdline.push(' ');
    }
    cmdline.push_str(flag);
}
