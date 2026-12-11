//! Loopback HTTP→SOCKS5 bridge.
//!
//! Env-reading clients are handed `http://drover:<token>@127.0.0.1:<port>`
//! as their HTTP proxy; the bridge translates CONNECT and absolute-form
//! requests into SOCKS5 connections to the configured upstream and
//! relays bytes. The per-process random token keeps other local users
//! from riding the bridge. Used by the DLL (for env clients inside
//! Discord) and by the standalone Phoenix launcher.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::proxy::ProxyValue;
use crate::socks::{read_socks_reply_io, socks4_connect_io, socks_auth_handshake_io};

const IO_TIMEOUT_SECS: u64 = 30;
const UPSTREAM_TIMEOUT_SECS: u64 = 10;
const MAX_HEADERS: usize = 100;
const MAX_HEADER_LINE_BYTES: usize = 8192;
/// Hard cap on concurrent bridged connections (thread per conn):
/// token-gated loopback only, but a misbehaving local client must
/// not be able to exhaust threads/memory in the host process.
const MAX_BRIDGE_CONNS: usize = 256;
const BRIDGE_USER: &str = "drover";
const BRIDGE_BIND_ADDR: &str = "127.0.0.1:0";

pub type BridgeLogger = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

/// Start the bridge on an ephemeral loopback port. Returns the port,
/// or None if bind/spawn failed (callers fall back gracefully).
/// `logger`, when provided, receives one short line per proxied request
/// (method, target, outcome) — used by the DLL (gated drover-<pid>.log)
/// and by the launcher's --bridge-serve mode (stderr).
pub fn start_bridge(
    upstream_host: &str,
    upstream_port: u16,
    auth: Option<(&str, &str)>,
    token: &str,
    logger: Option<BridgeLogger>,
    is_socks4: bool,
) -> Option<u16> {
    let listener = std::net::TcpListener::bind(BRIDGE_BIND_ADDR).ok()?;
    let port = listener.local_addr().ok()?.port();
    if port == 0 {
        return None;
    }
    let upstream_host = upstream_host.to_string();
    let auth_owned: Option<(String, String)> = auth.map(|(u, p)| (u.to_string(), p.to_string()));
    let token = token.to_string();
    let conn_counter = Arc::new(AtomicUsize::new(0));
    let spawned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                match conn {
                    Ok(client) => {
                        if conn_counter.fetch_add(1, Ordering::SeqCst) >= MAX_BRIDGE_CONNS {
                            conn_counter.fetch_sub(1, Ordering::SeqCst);
                            continue;
                        }
                        let host = upstream_host.clone();
                        let auth = auth_owned.clone();
                        let token = token.clone();
                        let logger = logger.clone();
                        let s4 = is_socks4;
                        let counter = Arc::clone(&conn_counter);
                        let conn_spawn =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                                std::thread::spawn(move || {
                                    handle_bridge_conn(
                                        client,
                                        host,
                                        upstream_port,
                                        auth,
                                        token,
                                        logger,
                                        s4,
                                    );
                                    counter.fetch_sub(1, Ordering::SeqCst);
                                });
                            }));
                        if conn_spawn.is_err() {
                            conn_counter.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(100)),
                }
            }
        });
    }))
    .is_ok();
    if spawned {
        Some(port)
    } else {
        None
    }
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn reply_502(client: &mut TcpStream) {
    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
    let _ = client.flush();
}

fn socks_connect(
    dest_host: &str,
    dest_port: u16,
    upstream_host: &str,
    upstream_port: u16,
    auth: &Option<(String, String)>,
    is_socks4: bool,
) -> Option<TcpStream> {
    let mut up = TcpStream::connect((upstream_host, upstream_port)).ok()?;
    let _ = up.set_read_timeout(Some(Duration::from_secs(UPSTREAM_TIMEOUT_SECS)));
    let _ = up.set_write_timeout(Some(Duration::from_secs(UPSTREAM_TIMEOUT_SECS)));
    let pv = ProxyValue {
        specified: true,
        is_socks5: !is_socks4,
        is_socks4,
        is_auth: auth.is_some(),
        login: auth.as_ref().map(|(u, _)| u.clone()).unwrap_or_default(),
        password: auth.as_ref().map(|(_, p)| p.clone()).unwrap_or_default(),
        host: upstream_host.to_string(),
        port: upstream_port,
        ..Default::default()
    };
    if is_socks4 {
        // SOCKS4 needs an IPv4 literal: resolve hostnames first.
        use std::net::ToSocketAddrs;
        let ip = match dest_host.parse::<std::net::Ipv4Addr>() {
            Ok(v4) => v4.to_string(),
            Err(_) => (dest_host, dest_port)
                .to_socket_addrs()
                .ok()?
                .filter_map(|a| match a.ip() {
                    std::net::IpAddr::V4(v4) => Some(v4.to_string()),
                    _ => None,
                })
                .next()?,
        };
        if !socks4_connect_io(&mut up, &pv, &ip, dest_port) {
            return None;
        }
        let _ = up.set_read_timeout(None);
        let _ = up.set_write_timeout(None);
        return Some(up);
    }
    if !socks_auth_handshake_io(&mut up, &pv) {
        return None;
    }
    let mut req = vec![5u8, 1, 0];
    match dest_host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            req.push(1);
            req.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            req.push(4);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            if dest_host.len() > 255 {
                return None;
            }
            req.push(3);
            req.push(dest_host.len() as u8);
            req.extend_from_slice(dest_host.as_bytes());
        }
    }
    req.extend_from_slice(&dest_port.to_be_bytes());
    up.write_all(&req).ok()?;
    if !read_socks_reply_io(&mut up) {
        return None;
    }
    let _ = up.set_read_timeout(None);
    let _ = up.set_write_timeout(None);
    Some(up)
}

fn split_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']')?;
        let host = &stripped[..end];
        let after = &stripped[end + 1..];
        if after.is_empty() {
            return Some((host.to_string(), default_port));
        }
        let port_str = after.strip_prefix(':')?;
        return Some((host.to_string(), port_str.parse().ok()?));
    }
    match authority.rfind(':') {
        Some(i) => Some((authority[..i].to_string(), authority[i + 1..].parse().ok()?)),
        None => Some((authority.to_string(), default_port)),
    }
}

fn handle_bridge_conn(
    mut client: TcpStream,
    upstream_host: String,
    upstream_port: u16,
    auth: Option<(String, String)>,
    token: String,
    logger: Option<BridgeLogger>,
    is_socks4: bool,
) {
    let log = |msg: String| {
        if let Some(l) = &logger {
            l(&msg);
        }
    };
    let _ = client.set_read_timeout(Some(Duration::from_secs(IO_TIMEOUT_SECS)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(IO_TIMEOUT_SECS)));
    let Ok(mut reader) = client.try_clone().map(BufReader::new) else {
        return;
    };
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.trim().is_empty() {
        return;
    }
    let mut headers: Vec<String> = Vec::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                let done = line == "\r\n" || line == "\n";
                if !done && (line.len() > MAX_HEADER_LINE_BYTES || headers.len() >= MAX_HEADERS) {
                    reply_502(&mut client);
                    return;
                }
                headers.push(line);
                if done {
                    break;
                }
            }
        }
    }
    // Bearer-token check (scheme/header-name case-insensitive,
    // base64 payload compared verbatim, constant-time).
    let authed = headers.iter().any(|h| {
        let Some(colon) = h.find(':') else {
            return false;
        };
        if !h[..colon].eq_ignore_ascii_case("proxy-authorization") {
            return false;
        }
        let rest = h[colon + 1..].trim();
        let mut parts = rest.split_whitespace();
        let (Some(scheme), Some(cred)) = (parts.next(), parts.next()) else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return false;
        }
        let e1 = crate::proxy::base64_encode(format!("{BRIDGE_USER}:{token}").as_bytes());
        let e2 = crate::proxy::base64_encode(format!("{token}:").as_bytes());
        let e3 = crate::proxy::base64_encode(token.as_bytes());
        ct_eq(cred, &e1) || ct_eq(cred, &e2) || ct_eq(cred, &e3)
    });
    if !authed {
        log(format!("REQ {:.120} auth=FAIL -> 407", request_line.trim()));
        let response = format!(
            "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"{BRIDGE_USER}\"\r\nContent-Length: 0\r\n\r\n"
        );
        let _ = client.write_all(response.as_bytes());
        return;
    }

    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        reply_502(&mut client);
        return;
    };
    let method = method.to_string();
    let target = target.to_string();

    let lower = target.to_ascii_lowercase();
    let abs_rest: Option<(bool, String)> = if lower.starts_with("http://") {
        Some((false, target[7..].to_string()))
    } else if lower.starts_with("https://") {
        Some((true, target[8..].to_string()))
    } else {
        None
    };

    let (dest_host, dest_port, rewritten): (String, u16, Option<String>) = if method
        .eq_ignore_ascii_case("CONNECT")
    {
        match split_authority(&target, 443) {
            Some((h, p)) => (h, p, None),
            None => {
                reply_502(&mut client);
                return;
            }
        }
    } else if let Some((is_https, rest)) = abs_rest {
        if is_https {
            // Absolute-form https:// is not how clients talk to proxies
            // (CONNECT is); refuse cleanly instead of speaking plain
            // HTTP to a TLS port.
            log(format!("REQ {method} {target} -> ABS_HTTPS_501"));
            let _ = client.write_all(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
            None => (rest.clone(), "/".to_string()),
        };
        match split_authority(&authority, 80) {
            Some((h, p)) => (h, p, Some(format!("{method} {path} HTTP/1.1"))),
            None => {
                reply_502(&mut client);
                return;
            }
        }
    } else {
        let Some(host_hdr) = headers
            .iter()
            .find(|l| l.to_ascii_lowercase().starts_with("host:"))
        else {
            reply_502(&mut client);
            return;
        };
        match split_authority(host_hdr[5..].trim(), 80) {
            Some((h, p)) => (h, p, None),
            None => {
                reply_502(&mut client);
                return;
            }
        }
    };

    let Some(mut up) = socks_connect(
        &dest_host,
        dest_port,
        &upstream_host,
        upstream_port,
        &auth,
        is_socks4,
    ) else {
        log(format!("REQ {method} {target} -> SOCKS_FAIL(502)"));
        reply_502(&mut client);
        return;
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        log(format!("REQ CONNECT {target} -> OK"));
    } else {
        let first =
            rewritten.unwrap_or_else(|| request_line.trim_end_matches(['\r', '\n']).to_string());
        let mut out = format!("{first}\r\n");
        for h in &headers {
            let lower_h = h.to_ascii_lowercase();
            if lower_h.starts_with("proxy-authorization:")
                || lower_h.starts_with("proxy-connection:")
            {
                continue;
            }
            out.push_str(h);
        }
        if up.write_all(out.as_bytes()).is_err() {
            return;
        }
        log(format!("REQ {method} {target} -> ORIGIN_OK"));
    }

    // Forward anything already buffered past the headers (pipelined
    // bytes). buffer() only peeks — fill_buf() would block here and
    // deadlock the relay (client waits for our response upstream).
    let leftover: Vec<u8> = reader.buffer().to_vec();
    let leftover_len = leftover.len();
    if leftover_len > 0 {
        reader.consume(leftover_len);
        if up.write_all(&leftover).is_err() {
            return;
        }
    }
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let Ok(mut up_thread) = up.try_clone() else {
        return;
    };
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut reader, &mut up_thread);
        let _ = up_thread.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut up, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
}
