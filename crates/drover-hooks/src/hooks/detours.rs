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

/// Locate the end of the HTTP header section (`\r\n\r\n`), or `packet.len()`
/// if the header terminator is not present in this buffer.
fn http_header_end(packet: &[u8]) -> usize {
    packet
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 2)
        .unwrap_or(packet.len())
}

/// Find a header line (after the request line) whose name prefix matches
/// `prefix_lower` (e.g. `b"user-agent:"`) case-insensitively. Returns
/// `(line_start, line_end)` excluding the trailing `\r\n`.
fn find_header_line(packet: &[u8], header_end: usize, prefix_lower: &[u8]) -> Option<(usize, usize)> {
    let headers = &packet[..header_end.min(packet.len())];
    // Skip request line (line 0).
    let mut pos = headers.windows(2).position(|w| w == b"\r\n")? + 2;
    while pos < headers.len() {
        let rel_end = headers[pos..].windows(2).position(|w| w == b"\r\n")?;
        let line_end = pos + rel_end;
        let line = &headers[pos..line_end];
        if line.is_empty() {
            break;
        }
        if line.len() >= prefix_lower.len()
            && line[..prefix_lower.len()].eq_ignore_ascii_case(prefix_lower)
        {
            return Some((pos, line_end));
        }
        pos = line_end + 2;
    }
    None
}

/// Overwrite the `User-Agent:` header line in place (same byte length) with
/// `Proxy-Authorization: Basic ...` plus an `X:` filler line, strictly
/// within the HTTP header section (never matching bodies or substrings inside
/// other headers). Only sockets connecting directly to the proxy (`to_proxy`)
/// may be rewritten.
fn inject_proxy_auth_slice(packet: &mut [u8], p: &ProxyValue, to_proxy: bool) -> bool {
    if !to_proxy || !p.specified || !p.is_http || !p.is_auth || packet.is_empty() {
        return false;
    }
    let header_end = http_header_end(packet);
    if find_header_line(packet, header_end, PROXY_AUTH_HEADER_PREFIX).is_some() {
        if logging_on() {
            log_line("[auth] injection skipped: Proxy-Authorization already present");
        }
        return false;
    }
    let Some((ua_start, ua_end)) = find_header_line(packet, header_end, USER_AGENT_HEADER_PREFIX)
    else {
        if logging_on() {
            log_line("[auth] injection skipped: no User-Agent header to overwrite");
        }
        return false;
    };
    let ua_len = ua_end - ua_start;
    let credentials = format!("{}:{}", p.login, p.password);
    let injected = format!(
        "Proxy-Authorization: Basic {}",
        base64_encode(credentials.as_bytes())
    );
    if injected.len() + 6 > ua_len {
        if logging_on() {
            log_line("[auth] injection skipped: User-Agent value too short for Basic credentials");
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
    packet[ua_start..ua_end].copy_from_slice(&replacement);
    true
}

fn inject_proxy_auth(buffers: *mut w::WSABUF, buffer_count: u32) -> bool {
    if buffer_count != 1 || buffers.is_null() {
        return false;
    }
    unsafe {
        let buf = &*buffers;
        if buf.len == 0 || buf.buf.is_null() {
            return false;
        }
        let packet = std::slice::from_raw_parts_mut(buf.buf, buf.len as usize);
        inject_proxy_auth_slice(packet, proxy(), true)
    }
}

fn inject_proxy_auth_raw(buf: *const u8, len: i32) -> bool {
    if buf.is_null() || len <= 0 {
        return false;
    }
    unsafe {
        let packet = std::slice::from_raw_parts_mut(buf as *mut u8, len as usize);
        inject_proxy_auth_slice(packet, proxy(), true)
    }
}

/// Sum total datagram length across a `WSABUF` array (capped at 1024 buffers
/// and 1_000_000 bytes to guard against corrupt descriptors).
fn total_wsabuf_len(buffers: *const w::WSABUF, buffer_count: u32) -> u32 {
    if buffers.is_null() || buffer_count == 0 {
        return 0;
    }
    let mut total: u32 = 0;
    for i in 0..(buffer_count.min(1024) as usize) {
        total = total.saturating_add(unsafe { (*buffers.add(i)).len });
        if total > 1_000_000 {
            break;
        }
    }
    total
}

/// Gather up to `MAX_GATHER_BYTES` from a WSABUF array for first-send
/// inspection/conversion (HTTP CONNECT). Returns None on invalid/null input
/// or oversized total.
const MAX_GATHER_BYTES: usize = 16 * 1024;

fn gather_wsabufs(buffers: *mut w::WSABUF, buffer_count: u32) -> Option<Vec<u8>> {
    if buffers.is_null() || buffer_count == 0 || buffer_count > 1024 {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..buffer_count as usize {
        let buf = unsafe { &*buffers.add(i) };
        if buf.len == 0 || buf.buf.is_null() {
            continue;
        }
        let len = buf.len as usize;
        if out.len().checked_add(len)? > MAX_GATHER_BYTES {
            return None;
        }
        out.extend_from_slice(unsafe { std::slice::from_raw_parts(buf.buf, len) });
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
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
    let mut udp_unmark_on_wouldblock = false;
    if let Some(info) = mark_first_send(sock) {
        if info.is_tcp {
            // Auth header only for a direct connection whose destination is
            // the proxy itself; see inject_proxy_auth_slice's contract.
            if info.to_proxy {
                inject_proxy_auth(buffers, buffer_count);
            }
            // Synchronous WSASend first payload carrying an HTTP CONNECT to
            // a SOCKS5 proxy socket: convert on the same socket and swallow
            // the CONNECT (gated on `to_proxy` so non-proxy loopback sockets
            // are never fed a SOCKS5 handshake).
            if info.to_proxy
                && overlapped.is_null()
                && proxy().is_socks5
                && !buffers.is_null()
                && buffer_count > 0
            {
                if let Some(bytes) = gather_wsabufs(buffers, buffer_count) {
                    match convert_http_to_socks5(
                        sock,
                        &info,
                        bytes.as_ptr(),
                        bytes.len() as i32,
                        flags as i32,
                    ) {
                        ConvertResult::Converted => {
                            if !sent.is_null() {
                                unsafe { *sent = bytes.len() as u32 };
                            }
                            return 0;
                        }
                        ConvertResult::Failed => {
                            unsafe { w::WSASetLastError(w::WSAECONNABORTED) };
                            return w::SOCKET_ERROR;
                        }
                        ConvertResult::NotApplicable => {}
                    }
                }
            }
        } else if info.is_udp {
            let first_len = total_wsabuf_len(buffers, buffer_count);
            let prefix_sent = udp_first_send_connected(sock, first_len);
            udp_unmark_on_wouldblock = !prefix_sent;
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
    if udp_unmark_on_wouldblock
        && rc == w::SOCKET_ERROR
        && unsafe { w::WSAGetLastError() } == w::WSAEWOULDBLOCK
    {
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
fn udp_first_send(sock: usize, first_len: u32, to: *const u8, to_len: i32) -> bool {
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
    triggered
}

/// Connected-UDP variant: the destination comes from getpeername
/// (WSASend/send carry no address). Phoenix's Rust voice transport
/// uses connected UDP + WSASend, so this is its trigger path.
fn udp_first_send_connected(sock: usize, first_len: u32) -> bool {
    let mut addr = [0u8; 32];
    let mut addr_len: i32 = addr.len() as i32;
    let rc = unsafe { w::getpeername(sock, addr.as_mut_ptr(), &mut addr_len) };
    if rc == 0 && addr_len > 0 {
        return udp_first_send(sock, first_len, addr.as_ptr(), addr_len);
    } else if logging_on() {
        log_line(&format!(
            "[udp] first-send connected sock={sock} len={first_len} peer=unavailable rc={rc}"
        ));
    }
    false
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
    let mut udp_unmark_on_wouldblock = false;
    if let Some(info) = mark_first_send(s) {
        if info.is_udp && !msg.is_null() {
            let m = unsafe { &*msg };
            if !m.buffers.is_null() && m.buffer_count > 0 {
                let first_len = total_wsabuf_len(m.buffers, m.buffer_count);
                let prefix_sent = if m.name.is_null() || m.name_len == 0 {
                    udp_first_send_connected(s, first_len)
                } else {
                    udp_first_send(s, first_len, m.name as *const u8, m.name_len as i32)
                };
                udp_unmark_on_wouldblock = !prefix_sent;
            }
        }
    }
    let Some(real): Option<WsaSendMsgFn> = trampoline(&REAL_WSA_SEND_MSG) else {
        return w::SOCKET_ERROR;
    };
    let rc = real(s, msg, flags, sent, overlapped, completion);
    if udp_unmark_on_wouldblock
        && rc == w::SOCKET_ERROR
        && unsafe { w::WSAGetLastError() } == w::WSAEWOULDBLOCK
    {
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
    let mut udp_unmark_on_wouldblock = false;
    if let Some(info) = mark_first_send(sock) {
        if info.is_udp {
            let first_len = if len > 0 { len as u32 } else { 0 };
            let prefix_sent = if to.is_null() || to_len <= 0 {
                udp_first_send_connected(sock, first_len)
            } else {
                udp_first_send(sock, first_len, to, to_len)
            };
            udp_unmark_on_wouldblock = !prefix_sent;
        }
    }
    let Some(real): Option<SendToFn> = trampoline(&REAL_SENDTO_HOOK) else {
        return w::SOCKET_ERROR;
    };
    let rc = real(sock, buf, len, flags, to, to_len);
    if udp_unmark_on_wouldblock
        && rc == w::SOCKET_ERROR
        && unsafe { w::WSAGetLastError() } == w::WSAEWOULDBLOCK
    {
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
    let mut udp_unmark_on_wouldblock = false;
    if let Some(info) = mark_first_send(sock) {
        if info.is_udp && !buffers.is_null() && buffer_count > 0 {
            let first_len = total_wsabuf_len(buffers, buffer_count);
            let prefix_sent = if to.is_null() || to_len <= 0 {
                udp_first_send_connected(sock, first_len)
            } else {
                udp_first_send(sock, first_len, to, to_len)
            };
            udp_unmark_on_wouldblock = !prefix_sent;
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
    if udp_unmark_on_wouldblock
        && rc == w::SOCKET_ERROR
        && unsafe { w::WSAGetLastError() } == w::WSAEWOULDBLOCK
    {
        unmark_first_send(sock);
    }
    rc
}

/// Parity with Delphi `MyWSASendTo`: before the first 74-byte voice packet,
/// send the optional packet file, then a 0x00 and a 0x01 single-byte UDP
/// datagram, then pause briefly.
///
/// The packet file is re-read on every trigger so that replacing
/// `drover-packet.bin` mid-session takes effect on the next voice
/// connection without restarting Delphi `DoUdpDiscovery` parity.
fn inject_udp_prefix(sock: usize, to: *const u8, to_len: i32) {
    let Some(real_sendto): Option<SendToFn> = trampoline(&REAL_SENDTO_HOOK) else {
        return;
    };
    let mut packet_bytes = 0usize;
    let data = read_config_bytes(PACKET_FILENAME);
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
    let authority_end = rest.find([' ', '\r', '\n']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let (host, port_str) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']')?;
        let host = &stripped[..end];
        let port_str = stripped[end + 1..].strip_prefix(':')?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        (host, port_str)
    } else {
        let colon = authority.rfind(':')?;
        let host = &authority[..colon];
        if host.is_empty()
            || host.len() > 255
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            return None;
        }
        (host, &authority[colon + 1..])
    };
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// Outcome of the CONNECT->SOCKS5 first-send conversion.
enum ConvertResult {
    /// First payload is not an HTTP CONNECT; pass it through unchanged.
    NotApplicable,
    /// SOCKS5 handshake completed and the CONNECT was swallowed; my_recv /
    /// my_wsa_recv will synthesize the HTTP 200 response.
    Converted,
    /// The SOCKS5 handshake failed after bytes were already written to the
    /// proxy socket. The caller must fail the send instead of sending the
    /// raw CONNECT on a half-handshaken socket.
    Failed,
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
) -> ConvertResult {
    let p = proxy();
    if !p.specified || !p.is_socks5 || !info.is_tcp || len < 8 {
        return ConvertResult::NotApplicable;
    }
    let data = unsafe { std::slice::from_raw_parts(buf, len as usize) };
    let Some((host, port)) = parse_connect_request(data) else {
        return ConvertResult::NotApplicable;
    };

    // Shared SOCKS5 greeting/auth handshake (see socks_auth_handshake_io).
    let mut stream = SyncSocket::new(sock);
    if !socks_auth_handshake_io(&mut stream, p) {
        return ConvertResult::Failed;
    }
    // CONNECT request: IPv4/IPv6 literal or domain-name form.
    let mut request = vec![5u8, 1, 0];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            request.push(1);
            request.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            request.push(4);
            request.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return ConvertResult::Failed;
            }
            request.push(3);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    {
        use std::io::Write as _;
        if stream.write_all(&request).is_err() {
            return ConvertResult::Failed;
        }
    }
    if !read_socks_reply_io(&mut stream) {
        return ConvertResult::Failed;
    }
    // The caller still expects an HTTP 200 for its CONNECT: my_recv
    // synthesizes it from fake_remaining without touching real data.
    set_fake_remaining(sock, FAKE_HTTP_200.len());
    ConvertResult::Converted
}

unsafe extern "system" fn my_send(sock: usize, buf: *const u8, len: i32, flags: i32) -> i32 {
    hit(&HITS_SEND, "send");
    if !ensure_tunnel(sock) {
        unsafe { w::WSASetLastError(w::WSAECONNREFUSED) };
        return w::SOCKET_ERROR;
    }
    let mut udp_unmark_on_wouldblock = false;
    if let Some(info) = mark_first_send(sock) {
        if info.is_udp {
            let prefix_sent = udp_first_send_connected(sock, if len > 0 { len as u32 } else { 0 });
            udp_unmark_on_wouldblock = !prefix_sent;
        } else if info.to_proxy {
            // Direct socket to the proxy itself: inject Proxy-Authorization
            // for HTTP proxies with credentials, else convert CONNECT->SOCKS5.
            if !inject_proxy_auth_raw(buf, len) {
                match convert_http_to_socks5(sock, &info, buf, len, flags) {
                    ConvertResult::Converted => return len,
                    ConvertResult::Failed => {
                        unsafe { w::WSASetLastError(w::WSAECONNABORTED) };
                        return w::SOCKET_ERROR;
                    }
                    ConvertResult::NotApplicable => {}
                }
            }
        }
    }
    let Some(real): Option<SendFn> = trampoline(&REAL_SEND) else {
        return w::SOCKET_ERROR;
    };
    let rc = real(sock, buf, len, flags);
    if udp_unmark_on_wouldblock
        && rc == w::SOCKET_ERROR
        && unsafe { w::WSAGetLastError() } == w::WSAEWOULDBLOCK
    {
        unmark_first_send(sock);
    }
    rc
}

/// Deliver up to `cap` bytes of the synthesized HTTP 200 (legacy
/// conversion path). Returns Some(n) when a fake response is pending
/// for this socket (n may be 0 for a zero-capacity caller buffer),
/// None when no fake response is pending.
fn deliver_fake_http200(sock: usize, buf: *mut u8, cap: usize, peek: bool) -> Option<usize> {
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
    if !peek {
        info.fake_remaining = remaining - n;
    }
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
    let peek = (flags & 0x2) != 0; // MSG_PEEK
    if let Some(n) = deliver_fake_http200(sock, buf, if len > 0 { len as usize } else { 0 }, peek) {
        return n as i32;
    }
    let Some(real): Option<RecvFn> = trampoline(&REAL_RECV) else {
        return w::SOCKET_ERROR;
    };
    real(sock, buf, len, flags)
}

