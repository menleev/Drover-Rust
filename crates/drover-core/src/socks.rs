//! Shared SOCKS5 handshake primitives over any `Read + Write` stream.
//! Used by the DLL's tunnel/conversion paths (via a socket adapter in
//! drover-hooks) and by the loopback bridge below.

use crate::proxy::ProxyValue;

/// SOCKS5 greeting (+ optional username/password subnegotiation when
/// the proxy has credentials and the server selects method 2).
pub fn socks_auth_handshake_io<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    p: &ProxyValue,
) -> bool {
    // With credentials but an empty password, offer no-auth first:
    // many servers accept it, while username/password subnegotiation
    // with an empty password is often rejected outright.
    let methods: &[u8] = if p.is_auth && !p.password.is_empty() {
        &[5, 2, 0]
    } else if p.is_auth {
        &[5, 0, 2]
    } else {
        &[5, 1, 0]
    };
    if stream.write_all(methods).is_err() {
        return false;
    }
    let mut greet = [0u8; 2];
    if stream.read_exact(&mut greet).is_err() || greet[0] != 5 {
        return false;
    }
    if greet[1] == 2 {
        if !p.is_auth || p.login.len() > 255 || p.password.len() > 255 {
            return false;
        }
        let mut auth = vec![1u8, p.login.len() as u8];
        auth.extend_from_slice(p.login.as_bytes());
        auth.push(p.password.len() as u8);
        auth.extend_from_slice(p.password.as_bytes());
        if stream.write_all(&auth).is_err() {
            return false;
        }
        let mut r = [0u8; 2];
        return stream.read_exact(&mut r).is_ok() && r == [1, 0];
    }
    greet[1] == 0
}

/// SOCKS4 CONNECT to an IPv4 destination (userid = login, may be
/// empty). Returns true only on a granted (0x5A) reply.
pub fn socks4_connect_io<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    p: &ProxyValue,
    dest_ip: &str,
    dest_port: u16,
) -> bool {
    use std::net::Ipv4Addr;
    let Ok(ip) = dest_ip.parse::<Ipv4Addr>() else {
        return false;
    };
    if p.login.len() > 255 {
        return false;
    }
    let mut req = vec![4u8, 1];
    req.extend_from_slice(&dest_port.to_be_bytes());
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(p.login.as_bytes());
    req.push(0);
    if stream.write_all(&req).is_err() {
        return false;
    }
    let mut reply = [0u8; 8];
    stream.read_exact(&mut reply).is_ok() && reply[0] == 0 && reply[1] == 0x5A
}

/// SOCKS4a CONNECT for domain destinations (uses sentinel IP `0.0.0.1`
/// and appends the NUL-terminated hostname so DNS resolves at the proxy).
pub fn socks4a_connect_io<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    p: &ProxyValue,
    dest_host: &str,
    dest_port: u16,
) -> bool {
    if dest_host.is_empty() || dest_host.len() > 255 || dest_host.bytes().any(|b| b == 0) {
        return false;
    }
    if p.login.len() > 255 || p.login.bytes().any(|b| b == 0) {
        return false;
    }
    let mut req = vec![4u8, 1];
    req.extend_from_slice(&dest_port.to_be_bytes());
    req.extend_from_slice(&[0, 0, 0, 1]);
    req.extend_from_slice(p.login.as_bytes());
    req.push(0);
    req.extend_from_slice(dest_host.as_bytes());
    req.push(0);
    if stream.write_all(&req).is_err() {
        return false;
    }
    let mut reply = [0u8; 8];
    stream.read_exact(&mut reply).is_ok() && reply[0] == 0 && reply[1] == 0x5A
}

/// Read a full SOCKS5 reply (VER REP RSV ATYP BND.ADDR BND.PORT),
/// sizing the address field from ATYP so no reply bytes are left in
/// the stream to corrupt the tunnel.
pub fn read_socks_reply_io<S: std::io::Read>(stream: &mut S) -> bool {
    let mut head = [0u8; 4];
    if stream.read_exact(&mut head).is_err() {
        return false;
    }
    if head[0] != 5 || head[2] != 0 {
        return false;
    }
    let addr_len = match head[3] {
        1 => 4usize,
        4 => 16usize,
        3 => {
            let mut b = [0u8; 1];
            if stream.read_exact(&mut b).is_err() {
                return false;
            }
            b[0] as usize
        }
        _ => return false,
    };
    let mut rest = vec![0u8; addr_len + 2];
    if stream.read_exact(&mut rest).is_err() {
        return false;
    }
    head[1] == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read, Write};

    struct MockStream {
        rx: Cursor<Vec<u8>>,
        tx: Vec<u8>,
    }

    impl Read for MockStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.rx.read(buf)
        }
    }

    impl Write for MockStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.tx.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn socks4a_sends_sentinel_and_hostname() {
        let p = ProxyValue::parse("socks4a://alice@127.0.0.1:1080");
        let mut s = MockStream {
            rx: Cursor::new(vec![0, 0x5A, 0, 0, 0, 0, 0, 0]),
            tx: Vec::new(),
        };
        assert!(socks4a_connect_io(&mut s, &p, "discord.com", 443));
        assert_eq!(
            s.tx,
            b"\x04\x01\x01\xBB\x00\x00\x00\x01alice\0discord.com\0"
        );
    }

    #[test]
    fn socks5_reply_validates_ver_and_rsv() {
        let mut good = Cursor::new(vec![5, 0, 0, 1, 127, 0, 0, 1, 0x04, 0x38]);
        assert!(read_socks_reply_io(&mut good));
        let mut bad_ver = Cursor::new(vec![4, 0, 0, 1, 127, 0, 0, 1, 0x04, 0x38]);
        assert!(!read_socks_reply_io(&mut bad_ver));
        let mut bad_rsv = Cursor::new(vec![5, 0, 1, 1, 127, 0, 0, 1, 0x04, 0x38]);
        assert!(!read_socks_reply_io(&mut bad_rsv));
    }
}
