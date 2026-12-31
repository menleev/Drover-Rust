// ---------------------------------------------------------------------------
// MinHook FFI + trampolines
// ---------------------------------------------------------------------------

type MHStatus = i32;
const MH_OK: MHStatus = 0;

extern "system" {
    fn MH_Initialize() -> MHStatus;
    fn MH_CreateHook(
        target: *mut c_void,
        detour: *mut c_void,
        original: *mut *mut c_void,
    ) -> MHStatus;
    fn MH_EnableHook(target: *mut c_void) -> MHStatus;
    fn MH_DisableHook(target: *mut c_void) -> MHStatus;
    fn MH_RemoveHook(target: *mut c_void) -> MHStatus;
}

fn fnptr<F>(f: F) -> *mut c_void {
    // SAFETY: F is always a function pointer type at our call sites.
    (unsafe { std::mem::transmute_copy::<F, usize>(&f) }) as *mut c_void
}

fn trampoline<T>(atom: &AtomicUsize) -> Option<T> {
    let addr = atom.load(Ordering::Relaxed);
    if addr == 0 {
        None
    } else {
        // SAFETY: T is always a function pointer type at our call sites.
        Some(unsafe { std::mem::transmute_copy::<usize, T>(&addr) })
    }
}

type SocketFn = unsafe extern "system" fn(i32, i32, i32) -> usize;
type WsaSocketFn = unsafe extern "system" fn(i32, i32, i32, *const c_void, u32, u32) -> usize;
type CloseSocketFn = unsafe extern "system" fn(usize) -> i32;
type SendFn = unsafe extern "system" fn(usize, *const u8, i32, i32) -> i32;
type RecvFn = unsafe extern "system" fn(usize, *mut u8, i32, i32) -> i32;
type SendToFn = unsafe extern "system" fn(usize, *const u8, i32, i32, *const u8, i32) -> i32;
type WsaSendFn = unsafe extern "system" fn(
    usize,
    *mut w::WSABUF,
    u32,
    *mut u32,
    u32,
    *mut c_void,
    *mut c_void,
) -> i32;
type WsaSendToFn = unsafe extern "system" fn(
    usize,
    *mut w::WSABUF,
    u32,
    *mut u32,
    u32,
    *const u8,
    i32,
    *mut c_void,
    *mut c_void,
) -> i32;
type ConnectFn = unsafe extern "system" fn(usize, *const u8, i32) -> i32;
type WsaConnectFn = unsafe extern "system" fn(
    usize,
    *const u8,
    i32,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
) -> i32;
type ConnectExFn =
    unsafe extern "system" fn(usize, *const u8, i32, *const u8, u32, *mut u32, *mut c_void) -> i32;
type WsaIoctlFn = unsafe extern "system" fn(
    usize,
    u32,
    *const c_void,
    u32,
    *mut c_void,
    u32,
    *mut u32,
    *mut c_void,
    *mut c_void,
) -> i32;
type IoctlSocketFn = unsafe extern "system" fn(usize, u32, *mut u32) -> i32;
type WsaRecvFn = unsafe extern "system" fn(
    usize,
    *mut w::WSABUF,
    u32,
    *mut u32,
    *mut u32,
    *mut c_void,
    *mut c_void,
) -> i32;
type WsaSendMsgFn = unsafe extern "system" fn(
    usize,
    *const w::WSAMSG,
    u32,
    *mut u32,
    *mut c_void,
    *mut c_void,
) -> i32;
type GetCmdLineFn = unsafe extern "system" fn() -> *mut u16;
type GetEnvFn = unsafe extern "system" fn(*const u16, *mut u16, u32) -> u32;
type CreateProcessFn = unsafe extern "system" fn(
    *const u16,
    *mut u16,
    *const c_void,
    *const c_void,
    i32,
    u32,
    *const c_void,
    *const u16,
    *const c_void,
    *mut c_void,
) -> i32;
type MoveFileExFn = unsafe extern "system" fn(*const u16, *const u16, u32) -> i32;
type ReplaceFileFn = unsafe extern "system" fn(
    *const u16,
    *const u16,
    *const u16,
    u32,
    *mut c_void,
    *mut c_void,
) -> i32;

#[repr(C)]
struct WinHttpCurrentUserIeProxyConfig {
    f_auto_detect: i32,
    lpsz_auto_config_url: *mut u16,
    lpsz_proxy: *mut u16,
    lpsz_proxy_bypass: *mut u16,
}

type WinHttpGetIEProxyConfigFn =
    unsafe extern "system" fn(*mut WinHttpCurrentUserIeProxyConfig) -> i32;
type RegQueryValueExWFn = unsafe extern "system" fn(
    *mut c_void,
    *const u16,
    *mut u32,
    *mut u32,
    *mut u8,
    *mut u32,
) -> i32;

static REAL_SOCKET: AtomicUsize = AtomicUsize::new(0);
static REAL_WSA_SOCKET_W: AtomicUsize = AtomicUsize::new(0);
static REAL_WSA_SOCKET_A: AtomicUsize = AtomicUsize::new(0);
static REAL_CLOSE_SOCKET: AtomicUsize = AtomicUsize::new(0);
static REAL_SEND: AtomicUsize = AtomicUsize::new(0);
static REAL_RECV: AtomicUsize = AtomicUsize::new(0);
static REAL_WSA_SEND: AtomicUsize = AtomicUsize::new(0);
static REAL_WSA_SEND_TO: AtomicUsize = AtomicUsize::new(0);
static REAL_CONNECT: AtomicUsize = AtomicUsize::new(0);
static REAL_WSA_CONNECT: AtomicUsize = AtomicUsize::new(0);
static REAL_CONNECTEX: AtomicUsize = AtomicUsize::new(0);
static REAL_WSA_IOCTL: AtomicUsize = AtomicUsize::new(0);
static REAL_IOCTLSOCKET: AtomicUsize = AtomicUsize::new(0);
static REAL_WSA_RECV: AtomicUsize = AtomicUsize::new(0);
static REAL_WSA_SEND_MSG: AtomicUsize = AtomicUsize::new(0);
static REAL_SENDTO_HOOK: AtomicUsize = AtomicUsize::new(0);
static CONNECTEX_SUBSTITUTED: AtomicBool = AtomicBool::new(false);
static REAL_GET_CMDLINE: AtomicUsize = AtomicUsize::new(0);
static REAL_GET_ENV: AtomicUsize = AtomicUsize::new(0);
static REAL_CREATE_PROCESS: AtomicUsize = AtomicUsize::new(0);
static REAL_MOVE_FILE_EX_W: AtomicUsize = AtomicUsize::new(0);
static REAL_REPLACE_FILE_W: AtomicUsize = AtomicUsize::new(0);
static REAL_WINHTTP_IE_PROXY: AtomicUsize = AtomicUsize::new(0);
static REAL_REG_QUERY_VALUE_EX_W: AtomicUsize = AtomicUsize::new(0);

static HITS_SOCKET: AtomicU64 = AtomicU64::new(0);
static HITS_WSA_SEND: AtomicU64 = AtomicU64::new(0);
static HITS_WSA_SEND_TO: AtomicU64 = AtomicU64::new(0);
static HITS_WSA_SEND_MSG: AtomicU64 = AtomicU64::new(0);
static HITS_SENDTO: AtomicU64 = AtomicU64::new(0);
static HITS_SEND: AtomicU64 = AtomicU64::new(0);
static HITS_RECV: AtomicU64 = AtomicU64::new(0);
static HITS_CMDLINE: AtomicU64 = AtomicU64::new(0);
static HITS_ENV: AtomicU64 = AtomicU64::new(0);
static HITS_CREATE_PROCESS: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Hook implementations (call the trampoline, never our own export)
// ---------------------------------------------------------------------------

