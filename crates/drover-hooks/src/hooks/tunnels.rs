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

#[allow(dead_code)]
static PROXY_SOCKADDR: OnceLock<Vec<u8>> = OnceLock::new();

/// Textual IPs the proxy host resolved to — used to recognise
/// "connection to the proxy itself" when the proxy was configured
/// by hostname (destinations arrive as resolved IPs, not names).
static PROXY_IPS: OnceLock<Vec<String>> = OnceLock::new();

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

fn should_redirect_dest(ip: &str, port: u16) -> bool {
    let p = proxy();
    if !p.specified {
        return false;
    }
    if ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0" || ip.starts_with("127.") {
        return false;
    }
    if port == p.port
        && (ip == p.host
            || PROXY_IPS
                .get()
                .map(|v| v.iter().any(|x| x == ip))
                .unwrap_or(false))
    {
        return false;
    }
    true
}

/// Resolve the proxy host to a connectable sockaddr (first result) and
/// remember all resolved IPs. Called lazily from redirect_decision
/// (application thread), not from DllMain: DNS under the loader lock
/// can stall process startup for hostname proxies.
fn build_proxy_sockaddr() {
    if PROXY_SOCKADDR.get().is_some() {
        return;
    }
    let p = proxy();
    if !p.specified {
        return;
    }
    // IP-literal fast path (the common local-proxy case): build the
    // sockaddr directly, no DNS machinery involved at all.
    if let Ok(ip) = p.host.parse::<std::net::IpAddr>() {
        let bytes = match ip {
            std::net::IpAddr::V4(v4) => {
                let mut v = vec![0u8; 16];
                v[0..2].copy_from_slice(&w::AF_INET.to_le_bytes());
                v[2..4].copy_from_slice(&p.port.to_be_bytes());
                v[4..8].copy_from_slice(&v4.octets());
                v
            }
            std::net::IpAddr::V6(v6) => {
                let mut v = vec![0u8; 28];
                v[0..2].copy_from_slice(&w::AF_INET6.to_le_bytes());
                v[2..4].copy_from_slice(&p.port.to_be_bytes());
                v[8..24].copy_from_slice(&v6.octets());
                v
            }
        };
        let _ = PROXY_IPS.set(vec![ip.to_string()]);
        let _ = PROXY_SOCKADDR.set(bytes);
        if logging_on() {
            log_line("[init] proxy sockaddr resolved=true (ip-literal)");
        }
        return;
    }
    use std::net::ToSocketAddrs;
    if let Ok(addrs) = (p.host.as_str(), p.port).to_socket_addrs() {
        let mut ips: Vec<String> = Vec::new();
        let mut first_bytes: Option<Vec<u8>> = None;
        for addr in addrs {
            let bytes = match addr {
                std::net::SocketAddr::V4(a) => {
                    ips.push(a.ip().to_string());
                    let mut v = vec![0u8; 16];
                    v[0..2].copy_from_slice(&w::AF_INET.to_le_bytes());
                    v[2..4].copy_from_slice(&a.port().to_be_bytes());
                    v[4..8].copy_from_slice(&a.ip().octets());
                    v
                }
                std::net::SocketAddr::V6(a) => {
                    ips.push(a.ip().to_string());
                    let mut v = vec![0u8; 28];
                    v[0..2].copy_from_slice(&w::AF_INET6.to_le_bytes());
                    v[2..4].copy_from_slice(&a.port().to_be_bytes());
                    v[8..24].copy_from_slice(&a.ip().octets());
                    v
                }
            };
            if first_bytes.is_none() {
                first_bytes = Some(bytes);
            }
        }
        if let Some(bytes) = first_bytes {
            let _ = PROXY_IPS.set(ips);
            let _ = PROXY_SOCKADDR.set(bytes);
            if logging_on() {
                log_line("[init] proxy sockaddr resolved=true");
            }
        }
    }
}

fn redirect_decision(sock: usize, name: *const u8, name_len: i32) -> Option<PendingTunnel> {
    let (ip, port, family) = parse_sockaddr(name, name_len)?;
    // Resolve BEFORE the self-destination check: for hostname proxies
    // the destination arrives as the resolved IP, and PROXY_IPS must
    // already be populated to recognise "already the proxy".
    if PROXY_SOCKADDR.get().is_none() {
        build_proxy_sockaddr();
    }
    if !should_redirect_dest(&ip, port) || !socket_is_tcp(sock) {
        return None;
    }
    if PROXY_SOCKADDR.get().is_none() {
        return None;
    }
    Some(PendingTunnel {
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
        if acc.len() > MAX_HTTP_HEAD_BYTES || std::time::Instant::now() > deadline {
            return false;
        }
        if !w::socket_readable(sock, HANDSHAKE_TIMEOUT_SEC) {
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
struct SyncSocket(usize);

impl std::io::Read for SyncSocket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(real): Option<RecvFn> = trampoline(&REAL_RECV) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "no recv trampoline",
            ));
        };
        loop {
            if !w::socket_readable(self.0, HANDSHAKE_TIMEOUT_SEC) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "select read timeout",
                ));
            }
            let n = unsafe { real(self.0, buf.as_mut_ptr(), buf.len() as i32, 0) };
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
            let n = unsafe { real(self.0, buf.as_ptr(), buf.len() as i32, 0) };
            if n > 0 {
                return Ok(n as usize);
            }
            if n == w::SOCKET_ERROR {
                let err = unsafe { w::WSAGetLastError() };
                if err == w::WSAEWOULDBLOCK {
                    if w::socket_writable(self.0, HANDSHAKE_TIMEOUT_SEC) {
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
        let mut stream = SyncSocket(sock);
        return socks4_connect_io(&mut stream, p, &pending.ip, pending.port);
    }
    if p.is_socks5 {
        use std::net::IpAddr;
        let Ok(addr) = pending.ip.parse::<IpAddr>() else {
            return false;
        };
        let mut stream = SyncSocket(sock);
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
    // Fast path: nobody is waiting for a tunnel anywhere — skip the
    // registry lock on the send/recv hot path entirely.
    if PENDING_TUNNELS.load(Ordering::Relaxed) == 0 {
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
            PENDING_TUNNELS.fetch_sub(1, Ordering::Relaxed);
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
                    state.tunnelling = false;
                    state.tunnel_failed = !ok;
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
    if let Some(mut pending) = redirect_decision(s, name, name_len) {
        if !send_buf.is_null() && send_bytes > 0 {
            pending.presend =
                unsafe { std::slice::from_raw_parts(send_buf, send_bytes as usize) }.to_vec();
        }
        log_redirect(s, &pending, "ConnectEx");
        set_pending_tunnel(s, pending);
        if let Some(proxy_addr) = PROXY_SOCKADDR.get() {
            return real(
                s,
                proxy_addr.as_ptr(),
                proxy_addr.len() as i32,
                std::ptr::null(),
                0,
                bytes_sent,
                overlapped,
            );
        }
    }
    real(
        s, name, name_len, send_buf, send_bytes, bytes_sent, overlapped,
    )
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
        let real_ptr = unsafe { *(out_buf as *const usize) };
        if real_ptr != 0 {
            REAL_CONNECTEX.store(real_ptr, Ordering::Relaxed);
            unsafe { *(out_buf as *mut usize) = fnptr(my_connect_ex as ConnectExFn) as usize };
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
    if !buffers.is_null() && buffer_count > 0 {
        let first = unsafe { &*buffers };
        if let Some(n) = deliver_fake_http200(s, first.buf, first.len as usize) {
            if !bytes_recvd.is_null() {
                unsafe { *bytes_recvd = n as u32 };
            }
            return 0;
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
    if let Some(pending) = redirect_decision(sock, name, name_len) {
        if let Some(proxy_addr) = PROXY_SOCKADDR.get() {
            log_redirect(sock, &pending, "connect");
            // Mark pending BEFORE connecting: on an async (non-blocking)
            // socket connect() returns WSAEWOULDBLOCK at once and the
            // caller only completes the connect later — the tunnel must
            // then happen lazily on first send/recv (ensure_tunnel).
            set_pending_tunnel(sock, pending);
            let rc = real(sock, proxy_addr.as_ptr(), proxy_addr.len() as i32);
            if rc == w::SOCKET_ERROR {
                return rc; // async pending (or real failure): tunnel stays pending
            }
            return if ensure_tunnel(sock) {
                0
            } else {
                w::SOCKET_ERROR
            };
        }
    }
    real(sock, name, name_len)
}

unsafe extern "system" fn my_wsa_connect(
    sock: usize,
    name: *const u8,
    name_len: i32,
    caller_data: *mut c_void,
    callee_data: *mut c_void,
    sqos: *mut c_void,
    cqos: *mut c_void,
    overlapped: *mut c_void,
) -> i32 {
    if logging_on() {
        log_line(&format!(
            "[wsaconnect] pid={} sock={} dest={} overlapped={}",
            w::GetCurrentProcessId(),
            sock,
            format_sockaddr(name, name_len),
            !overlapped.is_null()
        ));
    }
    let Some(real): Option<WsaConnectFn> = trampoline(&REAL_WSA_CONNECT) else {
        return w::SOCKET_ERROR;
    };
    if let Some(pending) = redirect_decision(sock, name, name_len) {
        if let Some(proxy_addr) = PROXY_SOCKADDR.get() {
            if overlapped.is_null() {
                log_redirect(sock, &pending, "WSAConnect(sync)");
                set_pending_tunnel(sock, pending);
                let rc = real(
                    sock,
                    proxy_addr.as_ptr(),
                    proxy_addr.len() as i32,
                    caller_data,
                    callee_data,
                    sqos,
                    cqos,
                    overlapped,
                );
                if rc == w::SOCKET_ERROR {
                    return rc;
                }
                return if ensure_tunnel(sock) {
                    0
                } else {
                    w::SOCKET_ERROR
                };
            }
            log_redirect(sock, &pending, "WSAConnect");
            set_pending_tunnel(sock, pending);
            return real(
                sock,
                proxy_addr.as_ptr(),
                proxy_addr.len() as i32,
                caller_data,
                callee_data,
                sqos,
                cqos,
                overlapped,
            );
        }
    }
    real(
        sock,
        name,
        name_len,
        caller_data,
        callee_data,
        sqos,
        cqos,
        overlapped,
    )
}

