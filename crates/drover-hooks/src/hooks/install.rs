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
    // Resolved dynamically from the SYSTEM bcrypt.dll (absolute path):
    // in the bcrypt-carrier process a direct import would bind to our
    // own forwarder export and collide at link time.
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
        ) {
            Some(port) => {
                if BRIDGE_PORT.set(port).is_err() {
                    return false;
                }
                notify_bridge_waiters();
                if logging_on() {
                    log_line(&format!(
                        "[bridge] listening 127.0.0.1:{port} token={}… -> socks5 {}:{}",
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
    // Only Discord's own processes get config files dropped next to
    // their exe. A carrier loaded into some other host process (test
    // hosts, tools) must not litter that folder with drover.ini.
    let is_discord_host = EXE_PATH
        .get()
        .and_then(|p| p.file_name())
        .map(|n| {
            let base = n.to_string_lossy().to_lowercase();
            base.contains("discord") || base == "updater_bootstrap.exe"
        })
        .unwrap_or(false);
    if !is_discord_host {
        return;
    }
    let ini = dir.join(OPTIONS_FILENAME);
    if !ini.is_file() {
        if std::fs::write(&ini, drover_core::config::DEFAULT_INI_TEMPLATE).is_ok() && logging_on() {
            log_line("[init] drover.ini recreated from default template");
        }
    }
    let packet = dir.join(PACKET_FILENAME);
    if !packet.is_file() {
        let _ = std::fs::write(&packet, drover_core::config::DEFAULT_PACKET_TEMPLATE);
    }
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
    if let Some(p) = exe_path {
        let is_phoenix = p.to_string_lossy().to_lowercase().contains("\\phoenix-");
        let _ = IS_PHOENIX_EXE.set(is_phoenix);
        let _ = EXE_PATH.set(p);
    }
    if let Some(d) = exe_dir {
        let _ = EXE_DIR.set(d);
    }
    ensure_config_files_next_to_exe();

    // Config (parity: drover.ini next to the executable).
    let options = EXE_DIR
        .get()
        .map(|d| drover_core::config::load_options(&d.join(OPTIONS_FILENAME)))
        .unwrap_or_default();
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

    // Hook targets.
    let kernel32 = w::load_library("kernel32.dll");
    let ws2 = w::load_library("WS2_32.dll");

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

    // Direct (unhooked) sendto for the UDP prefix injection.
    let sendto_addr = w::proc_address(ws2, "sendto");
    REAL_SENDTO.store(sendto_addr as usize, Ordering::Relaxed);

    build_command_line_cache();

    // Single transaction (one thread-freeze for all hooks — the fast
    // path); on failure, roll back everything we created.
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
    let exe_is_phoenix = EXE_PATH
        .get()
        .map(|p| {
            let s = p.to_string_lossy().to_lowercase();
            s.contains("\\phoenix-")
        })
        .unwrap_or(false);
    if p.specified && exe_is_discord && !exe_is_phoenix && !cmdline.contains("--proxy-server") {
        cmdline.push_str(&format!(" --proxy-server={}", p.format_chrome_proxy()));
    }
    let _ = CMDLINE_CACHE.set(w::wide_z(&cmdline));
    log_line(&format!(
        "[init] command line cache built (proxy flag appended={})",
        cmdline.contains("--proxy-server")
    ));
}
