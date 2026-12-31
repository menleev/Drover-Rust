//! Loopback HTTP→SOCKS5/4/4a bridge.
//!
//! Env-reading clients are handed `http://drover:<token>@127.0.0.1:<port>`
//! as their HTTP proxy; the bridge translates CONNECT and absolute-form
//! requests into SOCKS connections to the configured upstream and
//! relays bytes. The per-process random token keeps other local users
//! from riding the bridge.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::proxy::ProxyValue;
use crate::socks::{
    read_socks_reply_io, socks4_connect_io, socks4a_connect_io, socks_auth_handshake_io,
};

const IO_TIMEOUT_SECS: u64 = 30;
const UPSTREAM_TIMEOUT_SECS: u64 = 10;
const NON_CONNECT_IDLE_TIMEOUT_SECS: u64 = 60;
const RELAY_CLOSE_GRACE_SECS: u64 = 5;
const MAX_HEADERS: usize = 100;
const MAX_HEADER_LINE_BYTES: usize = 8192;
/// Hard cap on concurrent bridged connections (thread per conn):
/// token-gated loopback only, but a misbehaving local client must
/// not be able to exhaust threads/memory in the host process.
const MAX_BRIDGE_CONNS: usize = 256;
const BRIDGE_USER: &str = "drover";
const BRIDGE_BIND_ADDR: &str = "127.0.0.1:0";

pub type BridgeLogger = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct BridgeConfig {
    upstream_host: String,
    upstream_port: u16,
    auth: Option<(String, String)>,
    token: String,
    logger: Option<BridgeLogger>,
    is_socks4: bool,
    is_socks4a: bool,
}

/// Start the bridge on an ephemeral loopback port. Returns the port,
/// or None if bind/spawn failed (callers fall back gracefully).
/// `logger`, when provided, receives one short line per proxied request
/// (method, target, outcome) — used by the DLL (gated drover-<pid>.log).
pub fn start_bridge(
    upstream_host: &str,
    upstream_port: u16,
    auth: Option<(&str, &str)>,
    token: &str,
    logger: Option<BridgeLogger>,
    is_socks4: bool,
    is_socks4a: bool,
) -> Option<u16> {
    let listener = std::net::TcpListener::bind(BRIDGE_BIND_ADDR).ok()?;
    let port = listener.local_addr().ok()?.port();
    if port == 0 {
        return None;
    }
    let cfg = Arc::new(BridgeConfig {
        upstream_host: upstream_host.to_string(),
        upstream_port,
        auth: auth.map(|(u, p)| (u.to_string(), p.to_string())),
        token: token.to_string(),
        logger,
        is_socks4,
        is_socks4a,
    });
    let conn_counter = Arc::new(AtomicUsize::new(0));
    let spawned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        std::thread::Builder::new()
            .name("drover-bridge".into())
            .spawn(move || {
                for conn in listener.incoming() {
                    match conn {
                        Ok(client) => {
                            if conn_counter.fetch_add(1, Ordering::SeqCst) >= MAX_BRIDGE_CONNS {
                                conn_counter.fetch_sub(1, Ordering::SeqCst);
                                continue;
                            }
                            let cfg = Arc::clone(&cfg);
                            let guard = ConnGuard(Arc::clone(&conn_counter));
                            let spawned_conn = std::thread::Builder::new()
                                .name("drover-bridge-conn".into())
                                .spawn(move || {
                                    let _guard = guard;
                                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                        || {
                                            handle_bridge_conn(client, &cfg);
                                        },
                                    ));
                                });
                            if spawned_conn.is_err() {
                                // `guard` was moved into the closure only on Ok;
                                // on Err it is dropped right here.
                            }
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(100)),
                    }
                }
            })
    }));
    matches!(spawned, Ok(Ok(_))).then_some(port)
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn reply_502(client: &mut TcpStream) {
    let _ = client
        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    let _ = client.flush();
}

fn connect_upstream_timeout(host: &str, port: u16, timeout: Duration) -> Option<TcpStream> {
    use std::net::ToSocketAddrs;
    let deadline = std::time::Instant::now() + timeout;
    let addrs: Vec<_> = (host, port).to_socket_addrs().ok()?.collect();
    if addrs.is_empty() {
        return None;
    }
    for (idx, addr) in addrs.iter().enumerate() {
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline - now;
        let left = (addrs.len() - idx) as u32;
        let share = (rem / left).max(Duration::from_secs(2)).min(rem);
        if let Ok(stream) = TcpStream::connect_timeout(addr, share) {
            return Some(stream);
        }
    }
    None
}

fn socks_connect(
    dest_host: &str,
    dest_port: u16,
    upstream_host: &str,
    upstream_port: u16,
    auth: &Option<(String, String)>,
    is_socks4: bool,
    is_socks4a: bool,
) -> Option<TcpStream> {
    let mut up = connect_upstream_timeout(
        upstream_host,
        upstream_port,
        Duration::from_secs(UPSTREAM_TIMEOUT_SECS),
    )?;
    let _ = up.set_read_timeout(Some(Duration::from_secs(UPSTREAM_TIMEOUT_SECS)));
    let _ = up.set_write_timeout(Some(Duration::from_secs(UPSTREAM_TIMEOUT_SECS)));
    let pv = ProxyValue {
        specified: true,
        is_socks5: !is_socks4,
        is_socks4,
        is_socks4a,
        is_auth: auth.is_some(),
        login: auth.as_ref().map(|(u, _)| u.clone()).unwrap_or_default(),
        password: auth.as_ref().map(|(_, p)| p.clone()).unwrap_or_default(),
        host: upstream_host.to_string(),
        port: upstream_port,
        ..Default::default()
    };
    if is_socks4 {
        let ok = if let Ok(v4) = dest_host.parse::<std::net::Ipv4Addr>() {
            socks4_connect_io(&mut up, &pv, &v4.to_string(), dest_port)
        } else if is_socks4a {
            socks4a_connect_io(&mut up, &pv, dest_host, dest_port)
        } else {
            // Plain SOCKS4 has no hostname field: resolve to IPv4 locally.
            use std::net::ToSocketAddrs;
            let ip = (dest_host, dest_port)
                .to_socket_addrs()
                .ok()?
                .filter_map(|a| match a.ip() {
                    std::net::IpAddr::V4(v4) => Some(v4.to_string()),
                    _ => None,
                })
                .next()?;
            socks4_connect_io(&mut up, &pv, &ip, dest_port)
        };
        if !ok {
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

/// Read one CRLF/LF-terminated line with a hard byte cap.
fn read_line_limited<R: BufRead>(reader: &mut R, limit: usize) -> Option<String> {
    let mut out: Vec<u8> = Vec::with_capacity(128);
    loop {
        let available = reader.fill_buf().ok()?;
        if available.is_empty() {
            return None;
        }
        match available.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                let take = pos + 1;
                if out.len() + take > limit {
                    return None;
                }
                out.extend_from_slice(&available[..take]);
                reader.consume(take);
                return String::from_utf8(out).ok();
            }
            None => {
                let len = available.len();
                if out.len() + len > limit {
                    return None;
                }
                out.extend_from_slice(available);
                reader.consume(len);
            }
        }
    }
}

fn split_abs_http_rest(rest: &str) -> (String, String) {
    let (raw_auth, path) = match rest.find(['/', '?', '#']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
        Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
        None => (rest, "/".to_string()),
    };
    let authority = raw_auth
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(raw_auth);
    (authority.to_string(), path)
}

fn handle_bridge_conn(mut client: TcpStream, cfg: &BridgeConfig) {
    let upstream_host = cfg.upstream_host.as_str();
    let upstream_port = cfg.upstream_port;
    let auth = &cfg.auth;
    let token = cfg.token.as_str();
    let logger = &cfg.logger;
    let is_socks4 = cfg.is_socks4;
    let is_socks4a = cfg.is_socks4a;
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
    let Some(request_line) = read_line_limited(&mut reader, MAX_HEADER_LINE_BYTES) else {
        return;
    };
    if request_line.trim().is_empty() {
        return;
    }
    let mut headers: Vec<String> = Vec::new();
    loop {
        let Some(line) = read_line_limited(&mut reader, MAX_HEADER_LINE_BYTES) else {
            reply_502(&mut client);
            return;
        };
        let done = line == "\r\n" || line == "\n";
        if !done && headers.len() >= MAX_HEADERS {
            reply_502(&mut client);
            return;
        }
        headers.push(line);
        if done {
            break;
        }
    }
    let e1 = crate::proxy::base64_encode(format!("{BRIDGE_USER}:{token}").as_bytes());
    let e2 = crate::proxy::base64_encode(format!("{token}:").as_bytes());
    let e3 = crate::proxy::base64_encode(token.as_bytes());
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
        ct_eq(cred, &e1) || ct_eq(cred, &e2) || ct_eq(cred, &e3)
    });
    if !authed {
        log(format!("REQ {:.120} auth=FAIL -> 407", request_line.trim()));
        let response = format!(
            "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"{BRIDGE_USER}\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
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

    let (dest_host, dest_port, rewritten): (String, u16, Option<String>) =
        if method.eq_ignore_ascii_case("CONNECT") {
            match split_authority(&target, 443) {
                Some((h, p)) => (h, p, None),
                None => {
                    reply_502(&mut client);
                    return;
                }
            }
        } else if let Some((is_https, rest)) = abs_rest {
            if is_https {
                log(format!("REQ {method} {target} -> ABS_HTTPS_501"));
                let _ = client.write_all(
                b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
                return;
            }
            let (authority, path) = split_abs_http_rest(&rest);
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

    if dest_host.is_empty() || dest_port == 0 {
        reply_502(&mut client);
        return;
    }

    let Some(mut up) = socks_connect(
        &dest_host,
        dest_port,
        upstream_host,
        upstream_port,
        auth,
        is_socks4,
        is_socks4a,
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
            if h == "\r\n" || h == "\n" {
                continue;
            }
            let lower_h = h.to_ascii_lowercase();
            // Force single-request forwarding per socket so a keep-alive
            // client cannot send a second request for another host through
            // this origin's raw byte relay.
            if lower_h.starts_with("proxy-authorization:")
                || lower_h.starts_with("proxy-connection:")
                || lower_h.starts_with("connection:")
                || lower_h.starts_with("keep-alive:")
            {
                continue;
            }
            out.push_str(h.trim_end_matches(['\r', '\n']));
            out.push_str("\r\n");
        }
        out.push_str("Connection: close\r\n\r\n");
        if up.write_all(out.as_bytes()).is_err() {
            return;
        }
        let _ = up.set_read_timeout(Some(Duration::from_secs(NON_CONNECT_IDLE_TIMEOUT_SECS)));
        let _ = up.set_write_timeout(Some(Duration::from_secs(NON_CONNECT_IDLE_TIMEOUT_SECS)));
        log(format!("REQ {method} {target} -> ORIGIN_OK"));
    }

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
    let relay_state = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let relay_done = Arc::clone(&relay_state);
    let relay = std::thread::Builder::new()
        .name("drover-bridge-relay".into())
        .spawn(move || {
            let _ = std::io::copy(&mut reader, &mut up_thread);
            let _ = up_thread.shutdown(std::net::Shutdown::Write);
            let (lock, cvar) = &*relay_done;
            let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
            *finished = true;
            cvar.notify_all();
        });
    let Ok(relay) = relay else {
        return;
    };
    let _ = std::io::copy(&mut up, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let (lock, cvar) = &*relay_state;
    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    if !*guard {
        let _ = cvar.wait_timeout_while(
            guard,
            Duration::from_secs(RELAY_CLOSE_GRACE_SECS),
            |finished| !*finished,
        );
    }
    let _ = client.shutdown(std::net::Shutdown::Both);
    let _ = up.shutdown(std::net::Shutdown::Both);
    let _ = relay.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_splitting() {
        assert_eq!(
            split_authority("discord.com:443", 80),
            Some(("discord.com".to_string(), 443))
        );
        assert_eq!(
            split_authority("discord.com", 80),
            Some(("discord.com".to_string(), 80))
        );
        assert_eq!(
            split_authority("[2001:db8::1]:443", 80),
            Some(("2001:db8::1".to_string(), 443))
        );
        assert_eq!(
            split_authority("[2001:db8::1]", 80),
            Some(("2001:db8::1".to_string(), 80))
        );
        assert_eq!(split_authority("discord.com:notaport", 80), None);
    }

    #[test]
    fn limited_line_reader_caps_oversized_line() {
        let data = [b'a'; 32];
        let mut reader = BufReader::new(&data[..]);
        assert_eq!(read_line_limited(&mut reader, 16), None);
        let line = b"GET / HTTP/1.1\r\n";
        let mut reader = BufReader::new(&line[..]);
        assert_eq!(
            read_line_limited(&mut reader, 64),
            Some("GET / HTTP/1.1\r\n".to_string())
        );
    }

    #[test]
    fn abs_http_rest_splits_query_and_fragment() {
        assert_eq!(
            split_abs_http_rest("example.com/a?b=1"),
            ("example.com".to_string(), "/a?b=1".to_string())
        );
        assert_eq!(
            split_abs_http_rest("example.com?b=1"),
            ("example.com".to_string(), "/?b=1".to_string())
        );
        assert_eq!(
            split_abs_http_rest("example.com#top"),
            ("example.com".to_string(), "/#top".to_string())
        );
        assert_eq!(
            split_abs_http_rest("example.com"),
            ("example.com".to_string(), "/".to_string())
        );
        assert_eq!(
            split_abs_http_rest("user:pass@example.com:8080/path?x=1"),
            ("example.com:8080".to_string(), "/path?x=1".to_string())
        );
    }

    #[test]
    fn conn_guard_decrements_on_unwind() {
        let counter = Arc::new(AtomicUsize::new(1));
        let c = Arc::clone(&counter);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = ConnGuard(c);
            panic!("boom");
        }));
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn token_compare_is_exact() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
    }
}
