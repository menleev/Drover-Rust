unsafe extern "system" fn my_socket(af: i32, ty: i32, protocol: i32) -> usize {
    hit(&HITS_SOCKET, "socket");
    let Some(real): Option<SocketFn> = trampoline(&REAL_SOCKET) else {
        return w::INVALID_SOCKET;
    };
    let sock = real(af, ty, protocol);
    register_socket(sock, ty, protocol);
    sock
}

unsafe extern "system" fn my_wsa_socket_w(
    af: i32,
    ty: i32,
    protocol: i32,
    info: *const c_void,
    group: u32,
    flags: u32,
) -> usize {
    hit(&HITS_SOCKET, "WSASocketW");
    let Some(real): Option<WsaSocketFn> = trampoline(&REAL_WSA_SOCKET_W) else {
        return w::INVALID_SOCKET;
    };
    let sock = real(af, ty, protocol, info, group, flags);
    register_socket(sock, ty, protocol);
    sock
}

unsafe extern "system" fn my_wsa_socket_a(
    af: i32,
    ty: i32,
    protocol: i32,
    info: *const c_void,
    group: u32,
    flags: u32,
) -> usize {
    hit(&HITS_SOCKET, "WSASocketA");
    let Some(real): Option<WsaSocketFn> = trampoline(&REAL_WSA_SOCKET_A) else {
        return w::INVALID_SOCKET;
    };
    let sock = real(af, ty, protocol, info, group, flags);
    register_socket(sock, ty, protocol);
    sock
}

unsafe extern "system" fn my_close_socket(sock: usize) -> i32 {
    unregister_socket(sock);
    let Some(real): Option<CloseSocketFn> = trampoline(&REAL_CLOSE_SOCKET) else {
        return w::SOCKET_ERROR;
    };
    real(sock)
}

/// Parity with Delphi `AddHttpProxyAuthorizationHeader`: overwrite the
/// `User-Agent:` header line in place (same byte length) with a
/// `Proxy-Authorization: Basic ...` line plus an `X:` filler line.
fn inject_proxy_auth(buffers: *mut w::WSABUF, buffer_count: u32) -> bool {
    let p = proxy();
    if !p.specified || !p.is_http || !p.is_auth || buffer_count != 1 || buffers.is_null() {
        return false;
    }
    unsafe {
        let buf = &*buffers;
        if buf.len == 0 || buf.buf.is_null() {
            return false;
        }
        let packet = std::slice::from_raw_parts(buf.buf, buf.len as usize);
        let needle = PROXY_AUTH_HEADER_LINE;
        if packet.windows(needle.len()).any(|win| win == needle) {
            if logging_on() {
                log_line("[auth] injection skipped: Proxy-Authorization already present");
            }
            return false;
        }
        let Some(ua_start) = packet
            .windows(USER_AGENT_HEADER.len())
            .position(|win| win == USER_AGENT_HEADER.as_bytes())
        else {
            if logging_on() {
                log_line("[auth] injection skipped: no User-Agent header to overwrite");
            }
            return false;
        };
        let Some(rel_end) = packet[ua_start..].windows(2).position(|win| win == b"\r\n") else {
            if logging_on() {
                log_line("[auth] injection skipped: unterminated User-Agent header");
            }
            return false;
        };
        let ua_len = rel_end;
        let credentials = format!("{}:{}", p.login, p.password);
        let injected = format!(
            "Proxy-Authorization: Basic {}",
            base64_encode(credentials.as_bytes())
        );
        if injected.len() + 6 > ua_len {
            if logging_on() {
                log_line(
                    "[auth] injection skipped: User-Agent value too short for Basic credentials",
                );
            }
            return false;
        }
        let filler_len = ua_len - injected.len();
        let mut replacement = injected.into_bytes();
        replacement.extend_from_slice(b"\r\nX: ");
        replacement.resize(replacement.len() + (filler_len - 5), b'X');
        if replacement.len() != ua_len {
            return false;
        }
        std::ptr::copy_nonoverlapping(replacement.as_ptr(), buf.buf.add(ua_start), ua_len);
        true
    }
}

unsafe extern "system" fn my_wsa_send(
    sock: usize,
    buffers: *mut w::WSABUF,
    buffer_count: u32,
    sent: *mut u32,
    flags: u32,
    overlapped: *mut c_void,
    completion: *mut c_void,
) -> i32 {
    hit(&HITS_WSA_SEND, "WSASend");
    if !ensure_tunnel(sock) {
        unsafe { w::WSASetLastError(w::WSAECONNREFUSED) };
        return w::SOCKET_ERROR;
    }
    let mut udp_first = false;
    if let Some(info) = mark_first_send(sock) {
        if info.is_tcp {
            inject_proxy_auth(buffers, buffer_count);
        } else if info.is_udp {
            udp_first = true;
            let first_len = if !buffers.is_null() && buffer_count > 0 {
                unsafe { (*buffers).len }
            } else {
                0
            };
            udp_first_send_connected(sock, first_len);
        }
    }
    let Some(real): Option<WsaSendFn> = trampoline(&REAL_WSA_SEND) else {
        return w::SOCKET_ERROR;
    };
    let rc = real(
        sock,
        buffers,
        buffer_count,
        sent,
        flags,
        overlapped,
        completion,
    );
    if udp_first && rc == w::SOCKET_ERROR && unsafe { w::WSAGetLastError() } == w::WSAEWOULDBLOCK {
        unmark_first_send(sock);
    }
    rc
}

/// First-send handling for UDP sockets, shared by WSASendTo and
/// WSASendMsg (Phoenix's voice transport sends via WSASendMsg).
/// Fires the prefix injection when the first packet matches the
/// configured voice first-packet length OR goes to the Discord
/// voice-server port range; always logs (when logging is on) so the
/// actual first-packet shape is diagnosable per client version.
fn udp_first_send(sock: usize, first_len: u32, to: *const u8, to_len: i32) {
    let cfg_len = options().voice_packet_len();
    let (port_lo, port_hi) = options().voice_port_range();
    let voice_dest = parse_sockaddr(to, to_len)
        .map(|(_, port, _)| (port_lo..=port_hi).contains(&port))
        .unwrap_or(false);
    let triggered = first_len as usize == cfg_len || voice_dest;
    if logging_on() {
        log_line(&format!(
            "[udp] first-send pid={} sock={} len={} dest={} trigger={triggered}",
            unsafe { w::GetCurrentProcessId() },
            sock,
            first_len,
            format_sockaddr(to, to_len)
        ));
    }
    if triggered {
        inject_udp_prefix(sock, to, to_len);
    }
}

/// Connected-UDP variant: the destination comes from getpeername
/// (WSASend/send carry no address). Phoenix's Rust voice transport
/// uses connected UDP + WSASend, so this is its trigger path.
fn udp_first_send_connected(sock: usize, first_len: u32) {
    let mut addr = [0u8; 32];
    let mut addr_len: i32 = addr.len() as i32;
    let rc = unsafe { w::getpeername(sock, addr.as_mut_ptr(), &mut addr_len) };
    if rc == 0 && addr_len > 0 {
        udp_first_send(sock, first_len, addr.as_ptr(), addr_len);
    } else if logging_on() {
        log_line(&format!(
            "[udp] first-send connected sock={sock} len={first_len} peer=unavailable rc={rc}"
        ));
    }
}

unsafe extern "system" fn my_wsa_send_msg(
    s: usize,
    msg: *const w::WSAMSG,
    flags: u32,
    sent: *mut u32,
    overlapped: *mut c_void,
    completion: *mut c_void,
) -> i32 {
    hit(&HITS_WSA_SEND_MSG, "WSASendMsg");
    if !ensure_tunnel(s) {
        unsafe { w::WSASetLastError(w::WSAECONNREFUSED) };
        return w::SOCKET_ERROR;
    }
    let mut udp_first = false;
    if let Some(info) = mark_first_send(s) {
        if info.is_udp && !msg.is_null() {
            let m = unsafe { &*msg };
            if !m.buffers.is_null() && m.buffer_count > 0 {
                udp_first = true;
                let first_len = unsafe { (*m.buffers).len };
                udp_first_send(s, first_len, m.name as *const u8, m.name_len as i32);
            }
        }
    }
    let Some(real): Option<WsaSendMsgFn> = trampoline(&REAL_WSA_SEND_MSG) else {
        return w::SOCKET_ERROR;
    };
    let rc = real(s, msg, flags, sent, overlapped, completion);
    if udp_first && rc == w::SOCKET_ERROR && unsafe { w::WSAGetLastError() } == w::WSAEWOULDBLOCK {
        unmark_first_send(s);
    }
    rc
}

/// Plain sendto: the Phoenix media engine's IP-discovery STUN sends
/// go through this (media_core imports sendto, not WSASendTo).
unsafe extern "system" fn my_sendto(
    sock: usize,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const u8,
    to_len: i32,
) -> i32 {
    hit(&HITS_SENDTO, "sendto");
    let mut udp_first = false;
    if let Some(info) = mark_first_send(sock) {
        if info.is_udp {
            udp_first = true;
            udp_first_send(sock, if len > 0 { len as u32 } else { 0 }, to, to_len);
        }
    }
    let Some(real): Option<SendToFn> = trampoline(&REAL_SENDTO_HOOK) else {
        return w::SOCKET_ERROR;
    };
    let rc = real(sock, buf, len, flags, to, to_len);
    if udp_first && rc == w::SOCKET_ERROR && unsafe { w::WSAGetLastError() } == w::WSAEWOULDBLOCK {
        unmark_first_send(sock);
    }
    rc
}

unsafe extern "system" fn my_wsa_send_to(
    sock: usize,
    buffers: *mut w::WSABUF,
    buffer_count: u32,
    sent: *mut u32,
    flags: u32,
    to: *const u8,
    to_len: i32,
    overlapped: *mut c_void,
    completion: *mut c_void,
) -> i32 {
    hit(&HITS_WSA_SEND_TO, "WSASendTo");
    let mut udp_first = false;
    if let Some(info) = mark_first_send(sock) {
        if info.is_udp && !buffers.is_null() && buffer_count > 0 {
            udp_first = true;
            // Total first-datagram length across buffers: the voice
            // trigger compares against the full first packet size
            // (74 by default), which callers may split over buffers.
            let mut first_len: u32 = 0;
            for i in 0..(buffer_count.min(1024) as usize) {
                first_len = first_len.saturating_add(unsafe { (*buffers.add(i)).len });
                if first_len > 1_000_000 {
                    break;
                }
            }
            udp_first_send(sock, first_len, to, to_len);
        }
    }
    let Some(real): Option<WsaSendToFn> = trampoline(&REAL_WSA_SEND_TO) else {
        return w::SOCKET_ERROR;
    };
    let rc = real(
        sock,
        buffers,
        buffer_count,
        sent,
        flags,
        to,
        to_len,
        overlapped,
        completion,
    );
    if udp_first && rc == w::SOCKET_ERROR && unsafe { w::WSAGetLastError() } == w::WSAEWOULDBLOCK {
        unmark_first_send(sock);
    }
    rc
}

/// Parity with Delphi `MyWSASendTo`: before the first 74-byte voice packet,
/// send the optional packet file, then a 0x00 and a 0x01 single-byte UDP
/// datagram, then pause briefly.
fn inject_udp_prefix(sock: usize, to: *const u8, to_len: i32) {
    let Some(real_sendto): Option<SendToFn> = trampoline(&REAL_SENDTO) else {
        return;
    };
    let mut packet_bytes = 0usize;
    // Cached at first trigger: re-reading per voice socket is wasted
    // syscalls. Replacing drover-packet.bin mid-session takes effect
    // on the next Discord restart (the documented capture workflow).
    // One datagram only: oversize packets would fragment and stop
    // behaving like the captured first voice packet — skipped below.
    static PACKET_CACHE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let data = PACKET_CACHE.get_or_init(|| {
        EXE_DIR
            .get()
            .map(|dir| std::fs::read(dir.join(PACKET_FILENAME)).unwrap_or_default())
            .unwrap_or_default()
    });
    if !data.is_empty() && data.len() <= MAX_PACKET_BYTES {
        let sent = unsafe { real_sendto(sock, data.as_ptr(), data.len() as i32, 0, to, to_len) };
        if sent > 0 {
            packet_bytes = sent as usize;
        }
    }
    unsafe {
        real_sendto(sock, &0u8, 1, 0, to, to_len);
        real_sendto(sock, &1u8, 1, 0, to, to_len);
    }
    if logging_on() {
        log_line(&format!(
            "[udp] prefix sent sock={sock} packet_bin_bytes={packet_bytes} zero_one=2"
        ));
    }
    unsafe { w::Sleep(options().voice_prefix_delay_ms() as u32) };
}

fn parse_connect_request(buf: &[u8]) -> Option<(String, u16)> {
    if !buf.starts_with(b"CONNECT ") {
        return None;
    }
    let text = std::str::from_utf8(buf).ok()?;
    let rest = &text["CONNECT ".len()..];
    let authority_end = rest
        .find(|c: char| c == ' ' || c == '\r' || c == '\n')
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let colon = authority.rfind(':')?;
    let host = &authority[..colon];
    if host.is_empty()
        || host.len() > 255
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return None;
    }
    let port: u16 = authority[colon + 1..].parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// Parity with Delphi `ConvertHttpToSocks5`: Chromium emits an HTTP
/// CONNECT to the SOCKS5 endpoint (because `--proxy-server=socks5://`
/// maps to a CONNECT internally in some paths / the env hook advertises
/// http://). Replace that first synchronous send with a real SOCKS5
/// handshake on the same socket and swallow the CONNECT.
fn convert_http_to_socks5(
    sock: usize,
    info: &SocketInfo,
    buf: *const u8,
    len: i32,
    _flags: i32,
) -> bool {
    let p = proxy();
    if !p.specified || !p.is_socks5 || !info.is_tcp || len < 8 {
        return false;
    }
    let data = unsafe { std::slice::from_raw_parts(buf, len as usize) };
    let Some((host, port)) = parse_connect_request(data) else {
        return false;
    };

    // Shared SOCKS5 greeting/auth handshake (see socks_auth_handshake_io).
    let mut stream = SyncSocket(sock);
    if !socks_auth_handshake_io(&mut stream, p) {
        return false;
    }
    // CONNECT request in domain-name form (host length validated <= 255).
    let mut request = vec![5u8, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    {
        use std::io::Write as _;
        if stream.write_all(&request).is_err() {
            return false;
        }
    }
    if !read_socks_reply_io(&mut stream) {
        return false;
    }
    // The caller still expects an HTTP 200 for its CONNECT: my_recv
    // synthesizes it from fake_remaining without touching real data.
    set_fake_remaining(sock, FAKE_HTTP_200.len());
    true
}

unsafe extern "system" fn my_send(sock: usize, buf: *const u8, len: i32, flags: i32) -> i32 {
    hit(&HITS_SEND, "send");
    if !ensure_tunnel(sock) {
        unsafe { w::WSASetLastError(w::WSAECONNREFUSED) };
        return w::SOCKET_ERROR;
    }
    let mut udp_first = false;
    if let Some(info) = mark_first_send(sock) {
        if info.is_udp {
            udp_first = true;
            udp_first_send_connected(sock, if len > 0 { len as u32 } else { 0 });
        } else if convert_http_to_socks5(sock, &info, buf, len, flags) {
            return len; // Swallowed: pretend Chromium's CONNECT was sent.
        }
    }
    let Some(real): Option<SendFn> = trampoline(&REAL_SEND) else {
        return w::SOCKET_ERROR;
    };
    let rc = real(sock, buf, len, flags);
    if udp_first && rc == w::SOCKET_ERROR && unsafe { w::WSAGetLastError() } == w::WSAEWOULDBLOCK {
        unmark_first_send(sock);
    }
    rc
}

/// Deliver up to `cap` bytes of the synthesized HTTP 200 (legacy
/// conversion path). Returns Some(n) when a fake response is pending
/// for this socket (n may be 0 for a zero-capacity caller buffer),
/// None when no fake response is pending.
fn deliver_fake_http200(sock: usize, buf: *mut u8, cap: usize) -> Option<usize> {
    // Single-lock read-modify-write: concurrent recv calls on the
    // same socket must not both observe the same remaining count
    // and double-deliver the synthesized response.
    let mut guard = registry();
    let map = guard.as_mut()?;
    let info = map.get_mut(&sock)?;
    let remaining = info.fake_remaining;
    if remaining == 0 {
        return None;
    }
    if buf.is_null() || cap == 0 {
        return Some(0);
    }
    let offset = FAKE_HTTP_200.len() - remaining;
    let n = remaining.min(cap);
    unsafe { std::ptr::copy_nonoverlapping(FAKE_HTTP_200.as_ptr().add(offset), buf, n) };
    info.fake_remaining = remaining - n;
    Some(n)
}

unsafe extern "system" fn my_recv(sock: usize, buf: *mut u8, len: i32, flags: i32) -> i32 {
    hit(&HITS_RECV, "recv");
    if !ensure_tunnel(sock) {
        unsafe { w::WSASetLastError(w::WSAECONNREFUSED) };
        return w::SOCKET_ERROR;
    }
    // Synthesized HTTP 200 for a converted CONNECT: deliver it first,
    // without consuming any real server bytes (they stay in the kernel
    // buffer for subsequent recv calls). Partial delivery is tracked
    // across calls via fake_remaining.
    if let Some(n) = deliver_fake_http200(sock, buf, if len > 0 { len as usize } else { 0 }) {
        return n as i32;
    }
    let Some(real): Option<RecvFn> = trampoline(&REAL_RECV) else {
        return w::SOCKET_ERROR;
    };
    real(sock, buf, len, flags)
}

