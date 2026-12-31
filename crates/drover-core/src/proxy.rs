//! Proxy value parsed from `drover.ini`: `scheme://[login:password@]host:port`.
//!
//! Parity with the original Delphi `TProxyValue` (Options.pas), with one
//! deliberate improvement: bracketed IPv6 hosts (`[::1]:1080`) parse instead
//! of failing the old regex.

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyValue {
    pub specified: bool,
    pub scheme: String,
    pub login: String,
    pub password: String,
    /// Host as written in the URL (IPv6 stored without brackets).
    pub host: String,
    /// True when `host` is an IPv6 literal and needs brackets in URLs.
    pub host_is_ipv6: bool,
    pub port: u16,
    pub is_http: bool,
    pub is_socks5: bool,
    /// SOCKS4/SOCKS4a upstream (userid auth; SOCKS4a forwards hostnames).
    pub is_socks4: bool,
    /// True specifically for `socks4a://` (remote DNS via `0.0.0.1`).
    pub is_socks4a: bool,
    pub is_auth: bool,
}

impl ProxyValue {
    pub fn parse(input: &str) -> Self {
        let mut out = ProxyValue::default();
        let s = input.trim();
        if s.is_empty() {
            return out;
        }

        // Optional scheme:// prefix.
        let (scheme_raw, rest) = match s.find("://") {
            Some(idx) => (&s[..idx], &s[idx + 3..]),
            None => ("", s),
        };
        let mut scheme = scheme_raw.trim().to_ascii_lowercase();
        if scheme.is_empty() {
            scheme = "http".to_string();
        }

        // Optional userinfo: everything before the LAST '@' (old regex was greedy).
        let (userinfo, hostport) = match rest.rfind('@') {
            Some(idx) => (Some(&rest[..idx]), &rest[idx + 1..]),
            None => (None, rest),
        };
        let (login, password) = match userinfo {
            Some(ui) => match ui.find(':') {
                Some(cidx) => (
                    ui[..cidx].trim().to_string(),
                    ui[cidx + 1..].trim().to_string(),
                ),
                None => (ui.trim().to_string(), String::new()),
            },
            None => (String::new(), String::new()),
        };

        // Host and port (ignore any trailing /path, ?query, or #fragment).
        let hostport = hostport.split(['/', '?', '#']).next().unwrap_or(hostport);
        let (host, host_is_ipv6, port_str) = if let Some(stripped) = hostport.strip_prefix('[') {
            match stripped.find(']') {
                Some(end) => {
                    let host = &stripped[..end];
                    let after = &stripped[end + 1..];
                    match after.strip_prefix(':') {
                        Some(p) => (host.to_string(), true, p.to_string()),
                        None => return ProxyValue::default(),
                    }
                }
                None => return ProxyValue::default(),
            }
        } else {
            match hostport.rfind(':') {
                Some(cidx) => {
                    let raw_host = &hostport[..cidx];
                    // Bare IPv6 with a trailing :port (no brackets):
                    // the part before the last colon must parse as IPv6.
                    if raw_host.contains(':') {
                        match raw_host.parse::<std::net::Ipv6Addr>() {
                            Ok(ip) => (ip.to_string(), true, hostport[cidx + 1..].to_string()),
                            Err(_) => return ProxyValue::default(),
                        }
                    } else {
                        (
                            raw_host.to_string(),
                            false,
                            hostport[cidx + 1..].to_string(),
                        )
                    }
                }
                None => return ProxyValue::default(),
            }
        };

        let port: u16 = match port_str.trim().parse() {
            Ok(p)
                if p > 0
                    && !port_str.trim().is_empty()
                    && port_str.trim().chars().all(|c| c.is_ascii_digit()) =>
            {
                p
            }
            _ => return ProxyValue::default(),
        };
        let host = host.trim().to_string();
        if host.is_empty() {
            return ProxyValue::default();
        }

        // Reject schemes we cannot actually tunnel (previously they
        // parsed as "specified" and silently fell back to direct).
        match scheme.as_str() {
            "http" | "socks5" | "socks4" | "socks4a" => {}
            _ => return ProxyValue::default(),
        }
        out.specified = true;
        out.is_http = scheme == "http";
        out.is_socks5 = scheme == "socks5";
        out.is_socks4 = scheme == "socks4" || scheme == "socks4a";
        out.is_socks4a = scheme == "socks4a";
        // Login-only credentials are valid (empty password); the
        // percent-decoded forms below are what auth mechanisms use.
        out.is_auth = !login.is_empty();
        out.scheme = scheme;
        out.login = Self::percent_decode(&login);
        out.password = Self::percent_decode(&password);
        out.host = host;
        out.host_is_ipv6 = host_is_ipv6;
        out.port = port;
        out
    }

    /// Percent-decode URL userinfo (`%XX`) — but only sequences that
    /// decode to characters which cannot appear raw in URL userinfo
    /// (controls, space, `@ : / % # ? [ ]`). Other `%XX` sequences are
    /// left literal, so a raw password containing e.g. `%41` is not
    /// silently rewritten to `A`.
    fn percent_decode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && (bytes[i + 1] as char).is_ascii_hexdigit()
                && (bytes[i + 2] as char).is_ascii_hexdigit()
            {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("00");
                let byte = u8::from_str_radix(hex, 16).unwrap_or(b'%');
                let reserved = byte <= 0x20
                    || byte == 0x7F
                    || matches!(byte, b'@' | b':' | b'/' | b'%' | b'#' | b'?' | b'[' | b']');
                if reserved {
                    out.push(byte);
                } else {
                    out.extend_from_slice(&bytes[i..i + 3]);
                }
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Percent-encode URL userinfo (RFC 3986 unreserved set kept).
    /// Passwords containing '@', ':', '/' etc. would otherwise break
    /// the env URL for every standards-compliant client parser.
    fn userinfo_encode(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    out.push(b as char)
                }
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    }

    fn host_display(&self) -> String {
        if self.host_is_ipv6 {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// Value for `http_proxy`/`https_proxy` env vars. Parity with the
    /// original: the scheme is always `http://`, even for SOCKS5 proxies
    /// (the SOCKS5 conversion hook then rescues HTTP CONNECT).
    pub fn format_http_env(&self) -> String {
        if !self.specified {
            return String::new();
        }
        let mut s = String::from("http://");
        if self.is_auth {
            s.push_str(&format!(
                "{}:{}@",
                Self::userinfo_encode(&self.login),
                Self::userinfo_encode(&self.password)
            ));
        }
        s.push_str(&format!("{}:{}", self.host_display(), self.port));
        s
    }

    /// `socks5://[login:password@]host:port` — for env-based clients
    /// that speak SOCKS5 directly (no HTTP bridge involved).
    pub fn format_socks_env(&self) -> String {
        if !self.specified {
            return String::new();
        }
        let mut s = String::from(if self.is_socks4a {
            "socks4a://"
        } else if self.is_socks4 {
            "socks4://"
        } else {
            "socks5://"
        });
        if self.is_auth {
            s.push_str(&format!(
                "{}:{}@",
                Self::userinfo_encode(&self.login),
                Self::userinfo_encode(&self.password)
            ));
        }
        s.push_str(&format!("{}:{}", self.host_display(), self.port));
        s
    }

    /// Value for Chromium/Electron `--proxy-server=...` (no auth possible).
    pub fn format_chrome_proxy(&self) -> String {
        if self.specified {
            format!("{}://{}:{}", self.scheme, self.host_display(), self.port)
        } else {
            String::new()
        }
    }
}

/// Standard base64 (RFC 4648, with padding) — enough for Proxy-Authorization.
pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_unspecified() {
        assert!(!ProxyValue::parse("").specified);
        assert!(!ProxyValue::parse("   ").specified);
    }

    #[test]
    fn plain_http() {
        let p = ProxyValue::parse("http://127.0.0.1:1080");
        assert!(p.specified && p.is_http && !p.is_socks5 && !p.is_auth);
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 1080);
        assert_eq!(p.format_chrome_proxy(), "http://127.0.0.1:1080");
        assert_eq!(p.format_http_env(), "http://127.0.0.1:1080");
    }

    #[test]
    fn http_with_auth() {
        let p = ProxyValue::parse("http://user:pass@proxy.local:8080");
        assert!(p.is_auth);
        assert_eq!(p.login, "user");
        assert_eq!(p.password, "pass");
        assert_eq!(p.format_http_env(), "http://user:pass@proxy.local:8080");
        assert_eq!(p.format_chrome_proxy(), "http://proxy.local:8080");
    }

    #[test]
    fn socks5_no_scheme_and_https_scheme() {
        let p = ProxyValue::parse("socks5://10.0.0.1:1080");
        assert!(p.is_socks5);
        assert_eq!(p.format_chrome_proxy(), "socks5://10.0.0.1:1080");
        // Parity: env format is always http://.
        assert_eq!(p.format_http_env(), "http://10.0.0.1:1080");

        let p = ProxyValue::parse("127.0.0.1:1080");
        assert!(p.is_http);
        // TLS-to-proxy (https://) is not implemented; reject instead of
        // silently downgrading to plaintext HTTP and leaking credentials.
        assert!(!ProxyValue::parse("https://127.0.0.1:1080").specified);
    }

    #[test]
    fn ipv6_host() {
        let p = ProxyValue::parse("http://[::1]:1080");
        assert!(p.specified && p.host_is_ipv6);
        assert_eq!(p.host, "::1");
        assert_eq!(p.format_http_env(), "http://[::1]:1080");
    }

    #[test]
    fn port_zero_and_trailing_path() {
        assert!(!ProxyValue::parse("http://127.0.0.1:0").specified);
        let p = ProxyValue::parse("http://127.0.0.1:1080/some/path");
        assert!(p.specified);
        assert_eq!(p.port, 1080);
        assert_eq!(p.host, "127.0.0.1");
        let p = ProxyValue::parse("http://127.0.0.1:1080?x=1#frag");
        assert!(p.specified);
        assert_eq!(p.port, 1080);
        assert_eq!(p.host, "127.0.0.1");
    }

    #[test]
    fn bare_ipv6_with_port() {
        let p = ProxyValue::parse("http://::1:1080");
        assert!(p.specified && p.host_is_ipv6);
        assert_eq!(p.host, "::1");
        assert_eq!(p.port, 1080);
        assert_eq!(p.format_http_env(), "http://[::1]:1080");
    }

    #[test]
    fn socks_env_format() {
        let p = ProxyValue::parse("socks5://127.0.0.1:2080");
        assert_eq!(p.format_socks_env(), "socks5://127.0.0.1:2080");
        let p = ProxyValue::parse("socks5://user:pass@proxy.local:1080");
        assert_eq!(p.format_socks_env(), "socks5://user:pass@proxy.local:1080");
        assert_eq!(ProxyValue::default().format_socks_env(), "");
    }

    #[test]
    fn userinfo_percent_encoded() {
        assert_eq!(
            ProxyValue::userinfo_encode("p@ss:w/rd %"),
            "p%40ss%3Aw%2Frd%20%25"
        );
        assert_eq!(ProxyValue::userinfo_encode("plain-1_2.3~"), "plain-1_2.3~");
        let p = ProxyValue::parse("socks5://user:pass@proxy.local:1080");
        assert_eq!(p.format_socks_env(), "socks5://user:pass@proxy.local:1080");
    }

    #[test]
    fn userinfo_percent_decoded_in_parse() {
        assert_eq!(ProxyValue::percent_decode("p%40ss%3Aw%2Frd"), "p@ss:w/rd");
        assert_eq!(ProxyValue::percent_decode("plain%zz%4"), "plain%zz%4");
        let p = ProxyValue::parse("http://user:p%40ss@127.0.0.1:8080");
        assert_eq!(p.password, "p@ss");
        assert!(p.is_auth);
        // Login-only credentials count as auth (empty password).
        let p2 = ProxyValue::parse("socks5://user@127.0.0.1:1080");
        assert!(p2.is_auth);
        assert_eq!(p2.password, "");
    }

    #[test]
    fn socks4_and_unknown_schemes() {
        let p = ProxyValue::parse("socks4://127.0.0.1:1080");
        assert!(p.specified && p.is_socks4 && !p.is_socks5);
        assert_eq!(p.format_socks_env(), "socks4://127.0.0.1:1080");
        let p = ProxyValue::parse("socks4a://user@127.0.0.1:1080");
        assert!(p.is_socks4 && p.is_socks4a && p.is_auth);
        assert_eq!(p.format_socks_env(), "socks4a://user:@127.0.0.1:1080");
        // Unknown schemes are rejected (direct mode) instead of
        // parsing as specified-but-untunnelable.
        assert!(!ProxyValue::parse("ftp://127.0.0.1:2121").specified);
        // Restricted percent-decode: %41 ('A', literal-safe) stays,
        // %40 ('@', reserved) decodes.
        assert_eq!(ProxyValue::percent_decode("a%41b%40c"), "a%41b@c");
    }

    #[test]
    fn garbage_is_unspecified() {
        assert!(!ProxyValue::parse("nonsense").specified);
        assert!(!ProxyValue::parse("http://host:notaport").specified);
        assert!(!ProxyValue::parse("http://host:99999").specified);
        assert!(!ProxyValue::parse("http://:1080").specified);
    }

    #[test]
    fn password_may_contain_colon_and_at() {
        let p = ProxyValue::parse("http://user:p:a@s@host:80");
        assert!(p.specified);
        assert_eq!(p.login, "user");
        assert_eq!(p.password, "p:a@s");
        assert_eq!(p.host, "host");
    }

    #[test]
    fn base64_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
    }
}
