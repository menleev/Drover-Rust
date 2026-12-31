// ---------------------------------------------------------------------------
// ConnectEx redirection + lazy tunnel handshake.
//
// Chromium (network service), libuv (Electron main / Node) and WinHTTP
// all connect TCP via ConnectEx, which they obtain through WSAIoctl
// SIO_GET_EXTENSION_FUNCTION_POINTER — `connect`/`WSAConnect` hooks
// alone never fire (verified live: zero hits while connections were
// established). So:
//
//  * my_wsa_ioctl substitutes our my_connect_ex for WSAID_CONNECTEX.
//  * my_connect_ex (and the blocking connect/WSAConnect hooks) rewrite
//    the destination to the configured proxy and mark the socket as
//    pending a tunnel handshake (stored in the registry).
//  * The handshake itself (SOCKS5 greeting+CONNECT, or HTTP CONNECT)
//    runs lazily on the first WSASend/WSARecv/send for that socket
//    (ensure_tunnel), before any caller data flows. Bytes the caller
//    asked ConnectEx to piggy-back are stashed and delivered right
//    after the handshake, in order.
//
// Deliberate deviations from the Delphi original: traffic that the
// original let escape directly (e.g. the updater in the main process)
// is now tunnelled too — the original never proxied it either and
// appeared to work when those endpoints were reachable directly.
// ---------------------------------------------------------------------------

/// Proxy address per socket family. A destination socket can only connect
/// to an address of its own family, so IPv4 and IPv6 images are kept and
/// picked by the pending destination family.
static PROXY_SOCKADDR_V4: OnceLock<Vec<u8>> = OnceLock::new();
static PROXY_SOCKADDR_V6: OnceLock<Vec<u8>> = OnceLock::new();

/// Textual IPs the proxy host resolved to — used to recognise
/// "connection to the proxy itself" when the proxy was configured
/// by hostname (destinations arrive as resolved IPs, not names).
static PROXY_IPS: OnceLock<Vec<String>> = OnceLock::new();

/// One-shot log for "the proxy has no address of this socket family".
static FAMILY_FALLBACK_LOGGED: AtomicBool = AtomicBool::new(false);

/// Three-way classification of a connect destination.
enum DestClass {
    /// Not the proxy and not loopback: rewrite to the proxy address.
    Redirect,
    /// Leave the destination alone (loopback, or no proxy configured).
    Direct,
    /// The destination is the configured proxy itself: leave it alone and
    /// remember that this socket may carry Proxy-Authorization.
    ProxyItself,
}

/// Result of `redirect_decision` for a connect-like call.
enum Redirect {
    Tunnel(PendingTunnel),
    Direct,
    Block,
}

fn parse_sockaddr(ptr: *const u8, len: i32) -> Option<(String, u16, u8)> {
    if ptr.is_null() || len < 2 {
        return None;
    }
    unsafe {
        let family = u16::from_le_bytes([*ptr, *ptr.add(1)]);
        match family {
            x if x == w::AF_INET && len >= 8 => {
                let port = u16::from_be_bytes([*ptr.add(2), *ptr.add(3)]);
                let ip =
                    std::net::Ipv4Addr::new(*ptr.add(4), *ptr.add(5), *ptr.add(6), *ptr.add(7));
                Some((ip.to_string(), port, 2))
            }
            x if x == w::AF_INET6 && len >= 24 => {
                let port = u16::from_be_bytes([*ptr.add(2), *ptr.add(3)]);
                let mut octets = [0u8; 16];
                std::ptr::copy_nonoverlapping(ptr.add(8), octets.as_mut_ptr(), 16);
                Some((std::net::Ipv6Addr::from(octets).to_string(), port, 23))
            }
            _ => None,
        }
    }
}

fn normalize_ip_str(ip: &str) -> String {
    if let Ok(parsed) = ip.parse::<std::net::IpAddr>() {
        if let std::net::IpAddr::V6(v6) = parsed {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
        }
        return parsed.to_string();
    }
    ip.to_string()
}

fn classify_dest_with(ip: &str, port: u16, p: &ProxyValue, proxy_ips: &[String]) -> DestClass {
    if !p.specified {
        return DestClass::Direct;
    }
    let norm = normalize_ip_str(ip);
    let proxy_host_norm = normalize_ip_str(&p.host);
    // Check the proxy match BEFORE the loopback check: a local proxy
    // (http://127.0.0.1:1080) is the common case and must still be
    // flagged as ProxyItself so auth proxies work.
    if port == p.port && (norm == proxy_host_norm || proxy_ips.iter().any(|x| x == &norm)) {
        return DestClass::ProxyItself;
    }
    if norm == "127.0.0.1"
        || norm == "::1"
        || norm == "0.0.0.0"
        || norm == "::"
        || norm.starts_with("127.")
    {
        return DestClass::Direct;
    }
    DestClass::Redirect
}

fn classify_dest(ip: &str, port: u16) -> DestClass {
    let empty: &[String] = &[];
    let ips = PROXY_IPS.get().map(Vec::as_slice).unwrap_or(empty);
    classify_dest_with(ip, port, proxy(), ips)
}

/// Build one byte image of sockaddr_in / sockaddr_in6 for the proxy.
fn make_sockaddr(family: u16, port: u16, octets: &[u8]) -> Vec<u8> {
    let mut v = if family == w::AF_INET {
        vec![0u8; 16]
    } else {
        vec![0u8; 28]
    };
    v[0..2].copy_from_slice(&family.to_le_bytes());
    v[2..4].copy_from_slice(&port.to_be_bytes());
    if family == w::AF_INET {
        v[4..8].copy_from_slice(&octets[..4]);
    } else {
        v[8..24].copy_from_slice(&octets[..16]);
    }
    v
}

fn store_proxy_addr(is_v4: bool, port: u16, octets: &[u8]) {
    let family = if is_v4 { w::AF_INET } else { w::AF_INET6 };
    let slot = if is_v4 {
        &PROXY_SOCKADDR_V4
    } else {
        &PROXY_SOCKADDR_V6
    };
    if slot.get().is_none() {
        let _ = slot.set(make_sockaddr(family, port, octets));
    }
}

fn proxy_addr_ready() -> bool {
    PROXY_SOCKADDR_V4.get().is_some() || PROXY_SOCKADDR_V6.get().is_some()
}

/// Sockaddr image for a socket of `family` (AF_INET/AF_INET6). Falls back to
/// the other family when the proxy has no address of the socket's family;
/// such a connect fails, but the fallback is logged instead of silently
/// leaking the connection.
fn proxy_addr_for(family: u8) -> Option<&'static [u8]> {
    let v4 = PROXY_SOCKADDR_V4.get().map(|v| v.as_slice());
    let v6 = PROXY_SOCKADDR_V6.get().map(|v| v.as_slice());
    let want_v4 = family as u16 == w::AF_INET;
    let picked = if want_v4 { v4.or(v6) } else { v6.or(v4) };
    if let Some(addr) = picked {
        let native = (want_v4 && addr.len() == 16) || (!want_v4 && addr.len() == 28);
        if !native && !FAMILY_FALLBACK_LOGGED.swap(true, Ordering::Relaxed) {
            log_line(&format!(
                "[tunnel] proxy has no {} address, using the other family",
                if want_v4 { "IPv4" } else { "IPv6" }
            ));
        }
    }
    picked
}

/// Resolve the proxy host and remember every resolved IP (for the
/// "destination is the proxy" check). Called lazily from redirect_decision
/// on an application thread, not from DllMain: DNS under the loader lock
/// can stall process startup for hostname proxies.
fn build_proxy_sockaddr() {
    if proxy_addr_ready() {
        return;
    }
    let p = proxy();
    if !p.specified {
        return;
    }
    // IP-literal fast path (the common local-proxy case): build the
    // sockaddr directly, no DNS machinery involved at all.
    if let Ok(ip) = p.host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => store_proxy_addr(true, p.port, &v4.octets()),
            std::net::IpAddr::V6(v6) => store_proxy_addr(false, p.port, &v6.octets()),
        }
        let _ = PROXY_IPS.set(vec![normalize_ip_str(&ip.to_string())]);
        if logging_on() {
            log_line("[init] proxy sockaddr resolved=true (ip-literal)");
        }
        return;
    }
    use std::net::ToSocketAddrs;
    if let Ok(addrs) = (p.host.as_str(), p.port).to_socket_addrs() {
        let mut ips: Vec<String> = Vec::new();
        for addr in addrs {
            match addr {
                std::net::SocketAddr::V4(a) => {
                    ips.push(normalize_ip_str(&a.ip().to_string()));
                    store_proxy_addr(true, a.port(), &a.ip().octets());
                }
                std::net::SocketAddr::V6(a) => {
                    ips.push(normalize_ip_str(&a.ip().to_string()));
                    store_proxy_addr(false, a.port(), &a.ip().octets());
                }
            }
        }
        if !ips.is_empty() {
            let _ = PROXY_IPS.set(ips);
            if logging_on() {
                log_line(&format!(
                    "[init] proxy sockaddr resolved=true v4={} v6={}",
                    PROXY_SOCKADDR_V4.get().is_some(),
                    PROXY_SOCKADDR_V6.get().is_some()
                ));
            }
        }
    }
}

fn note_proxy_unresolved() {
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if LOGGED.swap(true, Ordering::Relaxed) {
        return;
    }
    let policy = if options().proxy_error_blocks() {
        "BLOCKED"
    } else {
        "DIRECT"
    };
    let p = proxy();
    log_line(&format!(
        "[proxy] cannot resolve {}:{} - traffic is {policy} (on_proxy_error)",
        p.host, p.port
    ));
}

fn redirect_decision(sock: usize, name: *const u8, name_len: i32) -> Redirect {
    let Some((ip, port, family)) = parse_sockaddr(name, name_len) else {
        return Redirect::Direct;
    };
    // Resolve BEFORE the self-destination check: for hostname proxies
    // the destination arrives as the resolved IP, and PROXY_IPS must
    // already be populated to recognise "already the proxy".
    if !proxy_addr_ready() {
        build_proxy_sockaddr();
    }
    match classify_dest(&ip, port) {
        DestClass::ProxyItself => {
            // Not redirected: this socket talks to the proxy itself, so its
            // first send may carry Proxy-Authorization (and only this one).
            set_socket_to_proxy(sock, true);
            return Redirect::Direct;
        }
        DestClass::Direct => {
            set_socket_to_proxy(sock, false);
            return Redirect::Direct;
        }
        DestClass::Redirect => set_socket_to_proxy(sock, false),
    }
    if !socket_is_tcp(sock) {
        return Redirect::Direct;
    }
    if proxy_addr_for(family).is_none() {
        note_proxy_unresolved();
        return if options().proxy_error_blocks() {
            Redirect::Block
        } else {
            Redirect::Direct
        };
    }
    Redirect::Tunnel(PendingTunnel {
        ip,
        family,
        port,
        presend: Vec::new(),
    })
}

fn log_redirect(sock: usize, pending: &PendingTunnel, kind: &str) {
    if !logging_on() {
        return;
    }
    log_line(&format!(
        "[redirect] {kind} pid={} sock={} dest={} pending tunnel",
        unsafe { w::GetCurrentProcessId() },
        sock,
        pending.ip
    ));
}

fn set_nonblocking(sock: usize, on: bool) {
    let mut arg: u32 = if on { 1 } else { 0 };
    unsafe { w::ioctlsocket(sock, w::FIONBIO, &mut arg) };
}

fn send_all_sync(sock: usize, bytes: &[u8]) -> bool {
    let Some(real): Option<SendFn> = trampoline(&REAL_SEND) else {
        return false;
    };
    let mut off = 0usize;
    while off < bytes.len() {
        let n = unsafe { real(sock, bytes.as_ptr().add(off), (bytes.len() - off) as i32, 0) };
        if n > 0 {
            off += n as usize;
            continue;
        }
        if n == w::SOCKET_ERROR {
            let err = unsafe { w::WSAGetLastError() };
            if err == w::WSAEWOULDBLOCK && w::socket_writable(sock, HANDSHAKE_TIMEOUT_SEC) {
                continue;
            }
        }
        return false;
    }
    true
}

fn read_http_head_ok(sock: usize) -> bool {
    let Some(real): Option<RecvFn> = trampoline(&REAL_RECV) else {
        return false;
    };
    // Byte-wise read until the header terminator: chunked reads would
    // consume (and discard) tunnel bytes that follow the proxy response
    // in the same packet. Heads here are tiny, so syscalls are fine.
    let mut acc: Vec<u8> = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    // Total deadline (not per-byte): a byte-dripping proxy must not
    // hold the claiming thread for minutes.
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(HANDSHAKE_TIMEOUT_SEC as u64);
    loop {
        let now = std::time::Instant::now();
        if acc.len() > MAX_HTTP_HEAD_BYTES || now >= deadline {
            return false;
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, u32::MAX as u128) as u32;
        if !w::socket_readable_ms(sock, rem_ms) {
            return false;
        }
        let n = unsafe { real(sock, byte.as_mut_ptr(), 1, 0) };
        if n == 1 {
            acc.push(byte[0]);
            if acc.ends_with(b"\r\n\r\n") {
                break;
            }
            continue;
        }
        if n == w::SOCKET_ERROR && unsafe { w::WSAGetLastError() } == w::WSAEWOULDBLOCK {
            continue;
        }
        return false;
    }
    // Parse the status line: "HTTP/1.1 200 ..." — token 0 is the version,
    // token 1 is the status code. Interim 1xx heads are not expected
    // from proxies on CONNECT; anything but 200 is a failure.
    let text = String::from_utf8_lossy(&acc);
    let first_line = text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    parts
        .next()
        .map(|v| v.starts_with("HTTP/"))
        .unwrap_or(false)
        && parts.next() == Some("200")
}

/// A Winsock SOCKET exposed as std::io::Read+Write through the
/// send/recv trampolines, with WouldBlock handled via select. This
/// lets one SOCKS handshake implementation serve redirected sockets
/// (perform_tunnel / conversion) and TcpStream sockets (bridge).
struct SyncSocket {
    sock: usize,
    deadline: std::time::Instant,
}

impl SyncSocket {
    fn new(sock: usize) -> Self {
        Self {
            sock,
            deadline: std::time::Instant::now()
                + std::time::Duration::from_secs(HANDSHAKE_TIMEOUT_SEC as u64),
        }
    }
}

impl std::io::Read for SyncSocket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(real): Option<RecvFn> = trampoline(&REAL_RECV) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "no recv trampoline",
            ));
        };
        loop {
            let now = std::time::Instant::now();
            if now >= self.deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "handshake read deadline exceeded",
                ));
            }
            let rem_ms = self
                .deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, u32::MAX as u128) as u32;
            if !w::socket_readable_ms(self.sock, rem_ms) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "select read timeout",
                ));
            }
            let n = unsafe { real(self.sock, buf.as_mut_ptr(), buf.len() as i32, 0) };
            if n > 0 {
                return Ok(n as usize);
            }
            if n == w::SOCKET_ERROR {
                let err = unsafe { w::WSAGetLastError() };
                if err == w::WSAEWOULDBLOCK {
                    continue;
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    format!("recv error {err}"),
                ));
            }
            return Ok(0);
        }
    }
}

impl std::io::Write for SyncSocket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(real): Option<SendFn> = trampoline(&REAL_SEND) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "no send trampoline",
            ));
        };
        loop {
            let n = unsafe { real(self.sock, buf.as_ptr(), buf.len() as i32, 0) };
            if n > 0 {
                return Ok(n as usize);
            }
            if n == w::SOCKET_ERROR {
                let err = unsafe { w::WSAGetLastError() };
                if err == w::WSAEWOULDBLOCK {
                    if w::socket_writable(self.sock, HANDSHAKE_TIMEOUT_SEC) {
                        continue;
                    }
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "select write timeout",
                    ));
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    format!("send error {err}"),
                ));
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "send returned 0",
            ));
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn perform_tunnel(sock: usize, pending: &PendingTunnel) -> bool {
    let p = proxy();
    if p.is_socks4 {
        let mut stream = SyncSocket::new(sock);
        return socks4_connect_io(&mut stream, p, &pending.ip, pending.port);
    }
    if p.is_socks5 {
        use std::net::IpAddr;
        let Ok(addr) = pending.ip.parse::<IpAddr>() else {
            return false;
        };
        let mut stream = SyncSocket::new(sock);
        if !socks_auth_handshake_io(&mut stream, p) {
            return false;
        }
        let mut req = vec![5u8, 1, 0];
        match addr {
            IpAddr::V4(v4) => {
                req.push(1);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(4);
                req.extend_from_slice(&v6.octets());
            }
        }
        req.extend_from_slice(&pending.port.to_be_bytes());
        {
            use std::io::Write as _;
            if stream.write_all(&req).is_err() {
                return false;
            }
        }
        return read_socks_reply_io(&mut stream);
    }
    if p.is_http {
        let authority = if pending.family as u16 == w::AF_INET6 {
            format!("[{}]:{}", pending.ip, pending.port)
        } else {
            format!("{}:{}", pending.ip, pending.port)
        };
        let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if p.is_auth {
            let cred = base64_encode(format!("{}:{}", p.login, p.password).as_bytes());
            req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
        }
        req.push_str("\r\n");
        if !send_all_sync(sock, req.as_bytes()) {
            return false;
        }
        return read_http_head_ok(sock);
    }
    false
}

fn ensure_tunnel(sock: usize) -> bool {
    // Fast path: no socket has a pending, in-progress, or failed tunnel.
    if PENDING_TUNNELS.load(Ordering::Acquire) == 0 {
        return true;
    }

    enum Claim {
        Done(bool),
        Wait(u64),
        Go(PendingTunnel, SocketInfo),
    }

    // Atomically claim the handshake: concurrent send/recv calls on the
    // same socket (legal in Winsock) must not both run it. Losers wait
    // for the outcome instead of interleaving handshake bytes.
    let claim = {
        let mut guard = registry();
        let Some(map) = guard.as_mut() else {
            return true;
        };
        let Some(info) = map.get_mut(&sock) else {
            return true;
        };
        if info.tunnelling {
            Claim::Wait(info.entry_id)
        } else if let Some(p) = info.pending.take() {
            // Keep PENDING_TUNNELS incremented while `tunnelling` is true so
            // concurrent send/recv calls never slip past the fast path during
            // the handshake (or after a failure).
            info.tunnelling = true;
            info.tunnel_failed = false;
            let snapshot = info.clone();
            Claim::Go(p, snapshot)
        } else {
            Claim::Done(!info.tunnel_failed)
        }
    };

    let (pending, info) = match claim {
        Claim::Done(ok) => return ok,
        Claim::Wait(wait_entry_id) => {
            // Condvar wait in 50 ms slices (60 s total cap). The Go
            // thread notifies after publishing its outcome; holding
            // the dummy mutex during the check-then-wait sequence
            // (notifier takes it after writeback) makes wakeups
            // impossible to miss.
            let (lock, cvar) = tunnel_changed();
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            for _ in 0..(TUNNEL_WAIT_TIMEOUT_MS / 50) {
                {
                    let reg = registry();
                    match reg.as_ref().and_then(|m| m.get(&sock)) {
                        None => return true,
                        Some(state) if state.entry_id != wait_entry_id => {
                            // Socket was closed and the handle reused
                            // during the handshake: the tunnel we
                            // waited for belongs to a dead socket.
                            // Fail honestly instead of reporting a
                            // tunnel that isn't ours.
                            return false;
                        }
                        Some(state) if !state.tunnelling => {
                            return !state.tunnel_failed;
                        }
                        _ => {}
                    }
                }
                let (g, _) = cvar
                    .wait_timeout(guard, std::time::Duration::from_millis(50))
                    .unwrap_or_else(|e| e.into_inner());
                guard = g;
            }
            return false;
        }
        Claim::Go(p, info) => (p, info),
    };

    // Restore the socket's actual mode afterwards: the tracked
    // nonblocking state (set via ioctlsocket hook) decides, not the
    // mere WSA_FLAG_OVERLAPPED creation flag.
    if info.nonblocking {
        set_nonblocking(sock, false);
    }
    // A panic inside the handshake must not strand `tunnelling=true`
    // forever (every later send/recv would wait, then fail).
    let mut ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        perform_tunnel(sock, &pending)
    }))
    .unwrap_or(false);
    // Piggy-backed ConnectEx bytes go out BEFORE the socket is released
    // to waiters/caller data, preserving wire order.
    if ok && !pending.presend.is_empty() && !send_all_sync(sock, &pending.presend) {
        if logging_on() {
            log_line("[tunnel] presend delivery failed");
        }
        ok = false;
    }
    if info.nonblocking {
        set_nonblocking(sock, true);
    }
    // Publish the outcome — guarded by entry_id so a socket closed and
    // reused during the handshake is never poisoned by our writeback.
    {
        let mut guard = registry();
        if let Some(map) = guard.as_mut() {
            if let Some(state) = map.get_mut(&sock) {
                if state.entry_id == info.entry_id {
                    let had = has_tunnel_state(state);
                    state.tunnelling = false;
                    state.tunnel_failed = !ok;
                    if had && !has_tunnel_state(state) {
                        PENDING_TUNNELS.fetch_sub(1, Ordering::Release);
                    }
                }
            }
        }
    }
    notify_tunnel_waiters();
    if logging_on() {
        log_line(&format!(
            "[tunnel] pid={} sock={} dest={} ok={ok}",
            unsafe { w::GetCurrentProcessId() },
            sock,
            pending.ip
        ));
    }
    ok
}

unsafe extern "system" fn my_connect_ex(
    s: usize,
    name: *const u8,
    name_len: i32,
    send_buf: *const u8,
    send_bytes: u32,
    bytes_sent: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    let Some(real): Option<ConnectExFn> = trampoline(&REAL_CONNECTEX) else {
        return w::SOCKET_ERROR;
    };
    match redirect_decision(s, name, name_len) {
        Redirect::Tunnel(mut pending) => {
            let Some(proxy_addr) = proxy_addr_for(pending.family) else {
                // Cannot happen: redirect_decision only returns Tunnel when an
                // address exists. Keep the original destination, no pending.
                return real(s, name, name_len, send_buf, send_bytes, bytes_sent, overlapped);
            };
            if !send_buf.is_null() && send_bytes > 0 {
                pending.presend =
                    unsafe { std::slice::from_raw_parts(send_buf, send_bytes as usize) }.to_vec();
            }
            let has_presend = !pending.presend.is_empty();
            log_redirect(s, &pending, "ConnectEx");
            set_pending_tunnel(s, pending);
            let rc = real(
                s,
                proxy_addr.as_ptr(),
                proxy_addr.len() as i32,
                std::ptr::null(),
                0,
                bytes_sent,
                overlapped,
            );
            if rc == 0 {
                let err = unsafe { w::WSAGetLastError() };
                if err != w::WSA_IO_PENDING {
                    clear_pending_tunnel(s);
                    unsafe { w::WSASetLastError(err) };
                }
                rc
            } else if has_presend {
                if ensure_tunnel(s) {
                    if !bytes_sent.is_null() {
                        unsafe { *bytes_sent = send_bytes };
                    }
                    1
                } else {
                    unsafe { w::WSASetLastError(w::WSAECONNREFUSED) };
                    0
                }
            } else {
                rc
            }
        }
        Redirect::Block => {
            unsafe { w::WSASetLastError(w::WSAENETUNREACH) };
            w::SOCKET_ERROR
        }
        Redirect::Direct => real(s, name, name_len, send_buf, send_bytes, bytes_sent, overlapped),
    }
}

unsafe extern "system" fn my_wsa_ioctl(
    s: usize,
    code: u32,
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
    bytes_ret: *mut u32,
    overlapped: *mut c_void,
    completion: *mut c_void,
) -> i32 {
    let Some(real): Option<WsaIoctlFn> = trampoline(&REAL_WSA_IOCTL) else {
        return w::SOCKET_ERROR;
    };
    const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xC800_0006;
    // WSAID_CONNECTEX {25a207b9-ddf3-4015-8e40-882c91ed6d8a} in wire order.
    const WSAID_CONNECTEX: [u8; 16] = [
        0xB9, 0x07, 0xA2, 0x25, 0xF3, 0xDD, 0x15, 0x40, 0x8E, 0x40, 0x88, 0x2C, 0x91, 0xED, 0x6D,
        0x8A,
    ];
    let is_query = code == SIO_GET_EXTENSION_FUNCTION_POINTER
        && !in_buf.is_null()
        && in_len >= 16
        && !out_buf.is_null()
        && out_len >= 8
        && unsafe { std::slice::from_raw_parts(in_buf as *const u8, 16) } == WSAID_CONNECTEX;
    let rc = real(
        s, code, in_buf, in_len, out_buf, out_len, bytes_ret, overlapped, completion,
    );
    if rc == 0 && is_query {
        let real_ptr = unsafe { std::ptr::read_unaligned(out_buf as *const usize) };
        if real_ptr != 0 {
            REAL_CONNECTEX.store(real_ptr, Ordering::Relaxed);
            unsafe {
                std::ptr::write_unaligned(
                    out_buf as *mut usize,
                    fnptr(my_connect_ex as ConnectExFn) as usize,
                );
            }
            if !CONNECTEX_SUBSTITUTED.swap(true, Ordering::SeqCst) {
                log_line("[hook] ConnectEx substituted via WSAIoctl");
            }
        }
    }
    rc
}

unsafe extern "system" fn my_ioctlsocket(s: usize, cmd: u32, arg: *mut u32) -> i32 {
    let desired = if cmd == w::FIONBIO && !arg.is_null() {
        Some(unsafe { *arg != 0 })
    } else {
        None
    };
    let Some(real): Option<IoctlSocketFn> = trampoline(&REAL_IOCTLSOCKET) else {
        return w::SOCKET_ERROR;
    };
    let rc = real(s, cmd, arg);
    if rc == 0 {
        if let Some(on) = desired {
            set_socket_nonblocking_record(s, on);
        }
    }
    rc
}

#[repr(C)]
struct OverlappedRaw {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: *mut c_void,
}

struct FakeHttp200Completion {
    routine: unsafe extern "system" fn(u32, u32, *mut c_void, u32),
    bytes: u32,
    overlapped: *mut c_void,
}

unsafe extern "system" fn fake_http200_apc(param: usize) {
    let completion = unsafe { Box::from_raw(param as *mut FakeHttp200Completion) };
    (completion.routine)(
        0,
        completion.bytes,
        completion.overlapped,
        0,
    );
}

/// Complete an overlapped WSARecv with the synthesized HTTP 200: copy into
/// the first WSABUF, set `bytes_recvd`, then either queue the caller's
/// completion routine as an APC (returns WSA_IO_PENDING) or signal the
/// overlapped event and report immediate completion (return 0).
///
/// Note: callers using an IOCP (`hEvent == NULL` and `completion == NULL`)
/// without `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` rely on Winsock posting a
/// completion packet; we cannot retrieve the associated IOCP handle safely
/// from user-mode Winsock, so IOCP callers only see the immediate return.
unsafe fn complete_fake_http200_overlapped(
    sock: usize,
    buffers: *mut w::WSABUF,
    bytes_recvd: *mut u32,
    flags: *mut u32,
    overlapped: *mut c_void,
    completion: *mut c_void,
) -> Option<i32> {
    if buffers.is_null() || overlapped.is_null() {
        return None;
    }
    let first = unsafe { &*buffers };
    let n = deliver_fake_http200(sock, first.buf, first.len as usize, false)?;
    if !bytes_recvd.is_null() {
        unsafe { *bytes_recvd = n as u32 };
    }
    if !flags.is_null() {
        unsafe { *flags = 0 };
    }
    // Overlapped WSARecv callers may pass bytes_recvd = NULL and read the
    // result through WSAGetOverlappedResult (OVERLAPPED.InternalHigh).
    unsafe {
        let ov = &mut *(overlapped as *mut OverlappedRaw);
        ov.internal = 0;
        ov.internal_high = n;
    }
    let h_event = unsafe { (*(overlapped as *const OverlappedRaw)).h_event };
    if n > 0 && !completion.is_null() {
        let routine: unsafe extern "system" fn(u32, u32, *mut c_void, u32) =
            unsafe { std::mem::transmute(completion) };
        let entry = Box::into_raw(Box::new(FakeHttp200Completion {
            routine,
            bytes: n as u32,
            overlapped,
        }));
        let queued = unsafe {
            w::QueueUserAPC(fake_http200_apc, w::GetCurrentThread(), entry as usize)
        };
        if queued == 0 {
            drop(unsafe { Box::from_raw(entry) });
            if !h_event.is_null() {
                unsafe { w::SetEvent(h_event) };
            }
            return Some(0);
        }
        unsafe { w::WSASetLastError(w::WSA_IO_PENDING) };
        return Some(w::SOCKET_ERROR);
    }
    if !h_event.is_null() {
        unsafe { w::SetEvent(h_event) };
    }
    Some(0)
}

unsafe extern "system" fn my_wsa_recv(
    s: usize,
    buffers: *mut w::WSABUF,
    buffer_count: u32,
    bytes_recvd: *mut u32,
    flags: *mut u32,
    overlapped: *mut c_void,
    completion: *mut c_void,
) -> i32 {
    if !ensure_tunnel(s) {
        unsafe { w::WSASetLastError(w::WSAECONNREFUSED) };
        return w::SOCKET_ERROR;
    }
    // Same synthesized-200 delivery as my_recv, into the first buffer.
    // Overlapped receives must also complete their event/completion
    // notification, not just return 0 like a synchronous recv.
    if !buffers.is_null() && buffer_count > 0 {
        if overlapped.is_null() {
            let first = unsafe { &*buffers };
            let peek = !flags.is_null() && unsafe { (*flags & 0x2) != 0 };
            if let Some(n) = deliver_fake_http200(s, first.buf, first.len as usize, peek) {
                if !bytes_recvd.is_null() {
                    unsafe { *bytes_recvd = n as u32 };
                }
                if !peek && !flags.is_null() {
                    unsafe { *flags = 0 };
                }
                return 0;
            }
        } else if let Some(rc) = unsafe {
            complete_fake_http200_overlapped(s, buffers, bytes_recvd, flags, overlapped, completion)
        } {
            return rc;
        }
    }
    let Some(real): Option<WsaRecvFn> = trampoline(&REAL_WSA_RECV) else {
        return w::SOCKET_ERROR;
    };
    real(
        s,
        buffers,
        buffer_count,
        bytes_recvd,
        flags,
        overlapped,
        completion,
    )
}

fn format_sockaddr(ptr: *const u8, len: i32) -> String {
    if ptr.is_null() || len < 2 {
        return "null".to_string();
    }
    unsafe {
        let family = u16::from_le_bytes([*ptr, *ptr.add(1)]);
        match family {
            x if x == w::AF_INET && len >= 8 => {
                let port = u16::from_be_bytes([*ptr.add(2), *ptr.add(3)]);
                let ip =
                    std::net::Ipv4Addr::new(*ptr.add(4), *ptr.add(5), *ptr.add(6), *ptr.add(7));
                format!("{ip}:{port}")
            }
            x if x == w::AF_INET6 && len >= 24 => {
                let port = u16::from_be_bytes([*ptr.add(2), *ptr.add(3)]);
                let mut octets = [0u8; 16];
                std::ptr::copy_nonoverlapping(ptr.add(8), octets.as_mut_ptr(), 16);
                format!("[{}]:{port}", std::net::Ipv6Addr::from(octets))
            }
            other => format!("family={other} len={len}"),
        }
    }
}

unsafe extern "system" fn my_connect(sock: usize, name: *const u8, name_len: i32) -> i32 {
    if logging_on() {
        log_line(&format!(
            "[connect] pid={} sock={} dest={}",
            w::GetCurrentProcessId(),
            sock,
            format_sockaddr(name, name_len)
        ));
    }
    let Some(real): Option<ConnectFn> = trampoline(&REAL_CONNECT) else {
        return w::SOCKET_ERROR;
    };
    match redirect_decision(sock, name, name_len) {
        Redirect::Tunnel(pending) => {
            let Some(proxy_addr) = proxy_addr_for(pending.family) else {
                return real(sock, name, name_len);
            };
            log_redirect(sock, &pending, "connect");
            // Mark pending BEFORE connecting: on an async (non-blocking)
            // socket connect() returns WSAEWOULDBLOCK at once and the
            // caller only completes the connect later - the tunnel must
            // then happen lazily on first send/recv (ensure_tunnel).
            set_pending_tunnel(sock, pending);
            let rc = real(sock, proxy_addr.as_ptr(), proxy_addr.len() as i32);
            if rc == w::SOCKET_ERROR {
                let err = unsafe { w::WSAGetLastError() };
                if err != w::WSAEWOULDBLOCK {
                    clear_pending_tunnel(sock);
                    unsafe { w::WSASetLastError(err) };
                }
                return rc;
            }
            if ensure_tunnel(sock) {
                0
            } else {
                unsafe { w::WSASetLastError(w::WSAECONNREFUSED) };
                w::SOCKET_ERROR
            }
        }
        Redirect::Block => {
            unsafe { w::WSASetLastError(w::WSAENETUNREACH) };
            w::SOCKET_ERROR
        }
        Redirect::Direct => real(sock, name, name_len),
    }
}

unsafe extern "system" fn my_wsa_connect(
    sock: usize,
    name: *const u8,
    name_len: i32,
    caller_data: *mut c_void,
    callee_data: *mut c_void,
    sqos: *mut c_void,
    gqos: *mut c_void,
) -> i32 {
    if logging_on() {
        log_line(&format!(
            "[wsaconnect] pid={} sock={} dest={}",
            w::GetCurrentProcessId(),
            sock,
            format_sockaddr(name, name_len),
        ));
    }
    let Some(real): Option<WsaConnectFn> = trampoline(&REAL_WSA_CONNECT) else {
        return w::SOCKET_ERROR;
    };
    match redirect_decision(sock, name, name_len) {
        Redirect::Tunnel(pending) => {
            let Some(proxy_addr) = proxy_addr_for(pending.family) else {
                return real(sock, name, name_len, caller_data, callee_data, sqos, gqos);
            };
            log_redirect(sock, &pending, "WSAConnect");
            set_pending_tunnel(sock, pending);
            let rc = real(
                sock,
                proxy_addr.as_ptr(),
                proxy_addr.len() as i32,
                caller_data,
                callee_data,
                sqos,
                gqos,
            );
            if rc == w::SOCKET_ERROR {
                let err = unsafe { w::WSAGetLastError() };
                if err != w::WSAEWOULDBLOCK {
                    clear_pending_tunnel(sock);
                    unsafe { w::WSASetLastError(err) };
                }
                return rc;
            }
            if ensure_tunnel(sock) {
                0
            } else {
                unsafe { w::WSASetLastError(w::WSAECONNREFUSED) };
                w::SOCKET_ERROR
            }
        }
        Redirect::Block => {
            unsafe { w::WSASetLastError(w::WSAENETUNREACH) };
            w::SOCKET_ERROR
        }
        Redirect::Direct => real(sock, name, name_len, caller_data, callee_data, sqos, gqos),
    }
}

