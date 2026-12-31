use super::*;
use std::time::{Duration, SystemTime};

fn set_mtime(path: &std::path::Path, time: SystemTime) {
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_times(std::fs::FileTimes::new().set_modified(time))
        .unwrap();
}

#[test]
fn parse_connect_request_cases() {
    assert_eq!(
        parse_connect_request(b"CONNECT discord.com:443 HTTP/1.1\r\nHost: discord.com\r\n\r\n"),
        Some(("discord.com".to_string(), 443))
    );
    assert_eq!(
        parse_connect_request(b"CONNECT gateway.discord.gg:443 HTTP/1.1\r\n\r\n"),
        Some(("gateway.discord.gg".to_string(), 443))
    );
    assert_eq!(parse_connect_request(b"GET / HTTP/1.1\r\n\r\n"), None);
    assert_eq!(
        parse_connect_request(b"CONNECT :443 HTTP/1.1\r\n\r\n"),
        None
    );
    assert_eq!(
        parse_connect_request(b"CONNECT discord.com:0 HTTP/1.1\r\n\r\n"),
        None
    );
    assert_eq!(
        parse_connect_request(b"CONNECT bad host:443 HTTP/1.1\r\n\r\n"),
        None
    );
    assert_eq!(parse_connect_request(b"CONNECT "), None);
}

#[test]
fn insert_flag_before_unquoted_double_dash() {
    let mut plain = String::from("\"C:\\Discord\\Discord.exe\" --foo");
    insert_before_double_dash(&mut plain, "--proxy-server=http://127.0.0.1:1080");
    assert_eq!(
        plain,
        "\"C:\\Discord\\Discord.exe\" --foo --proxy-server=http://127.0.0.1:1080"
    );

    let mut with_sep = String::from("\"C:\\Discord\\Discord.exe\" --foo -- rest");
    insert_before_double_dash(&mut with_sep, "--disable-http2");
    assert_eq!(
        with_sep,
        "\"C:\\Discord\\Discord.exe\" --foo --disable-http2 -- rest"
    );

    // A quoted " -- " inside an argument value must not be used as the split.
    let mut quoted = String::from("\"C:\\Discord\\Discord.exe\" \"--title=a -- b\" -- rest");
    insert_before_double_dash(&mut quoted, "--x");
    assert_eq!(
        quoted,
        "\"C:\\Discord\\Discord.exe\" \"--title=a -- b\" --x -- rest"
    );

    let mut empty = String::new();
    insert_before_double_dash(&mut empty, "--x");
    assert_eq!(empty, "--x");
}

#[test]
fn family_sources_never_mix_and_prefer_newest() {
    let base = std::env::temp_dir().join(format!(
        "drover-hooks-test-{}-{}",
        std::process::id(),
        NEXT_ENTRY_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&base);
    let app_old = base.join("app-1.0.9");
    let app_new = base.join("app-1.0.10");
    let phx_old = base.join("phoenix-2.0.4");
    let phx_new = base.join("phoenix-2.0.5");
    for dir in [&app_old, &app_new, &phx_old, &phx_new] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("Discord.exe"), b"x").unwrap();
    }
    std::fs::write(app_old.join("drover.ini"), b"app-old").unwrap();
    std::fs::write(app_new.join("drover.ini"), b"app-new").unwrap();
    std::fs::write(app_new.join("version.dll"), b"app-carrier").unwrap();
    std::fs::write(phx_old.join("drover.ini"), b"phx-old").unwrap();
    std::fs::write(phx_new.join("drover.ini"), b"phx-new").unwrap();
    std::fs::write(phx_new.join("CoreMessaging.dll"), b"phx-carrier").unwrap();

    // Staged newer folders have older planted copies; the active folder has
    // a freshly edited config. Plant/seed/current-process config must take
    // the newer modification, while version-order lists stay newest-first.
    let now = SystemTime::now();
    set_mtime(&app_old.join("drover.ini"), now - Duration::from_secs(30));
    set_mtime(&app_new.join("drover.ini"), now - Duration::from_secs(10));
    set_mtime(&phx_old.join("drover.ini"), now);
    set_mtime(&phx_new.join("drover.ini"), now - Duration::from_secs(10));

    // Host exe in the base dir, carrier loaded from an old Phoenix-version
    // name `version.dll` directory: family must still be Phoenix.
    let _ = EXE_PATH.set(base.join("Discord.exe"));
    let _ = EXE_DIR.set(base.clone());
    let _ = CARRIER_PATH.set(phx_old.join("version.dll"));
    let _ = CARRIER_DIR.set(phx_old.clone());
    let _ = IS_PHOENIX_EXE.set(false);

    assert_eq!(current_client_kind(), "phoenix");
    assert_eq!(
        kind_source_dirs("app").first().cloned(),
        Some(app_new.clone())
    );
    assert_eq!(
        kind_source_dirs("phoenix").first().cloned(),
        Some(phx_new.clone())
    );
    assert_eq!(
        find_plant_source("app", OPTIONS_FILENAME),
        Some(app_new.join("drover.ini"))
    );
    assert_eq!(
        find_plant_source("phoenix", OPTIONS_FILENAME),
        Some(phx_old.join("drover.ini"))
    );
    assert_eq!(
        find_family_newest("app", OPTIONS_FILENAME),
        Some(app_new.join("drover.ini"))
    );
    assert_eq!(
        find_family_newest("phoenix", OPTIONS_FILENAME),
        Some(phx_old.join("drover.ini"))
    );
    assert_eq!(
        resolve_config_file(OPTIONS_FILENAME),
        Some(phx_old.join("drover.ini"))
    );
    assert_eq!(
        find_plant_source("app", DLL_FILENAME),
        Some(app_new.join("version.dll"))
    );
    assert_eq!(
        find_plant_source("phoenix", COREMSG_FILENAME),
        Some(phx_new.join("CoreMessaging.dll"))
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn overlapped_fake_http200_fills_overlapped_result() {
    let sock = 0xDEAD_BEEFusize;
    register_socket_ex(sock, w::SOCK_STREAM, w::IPPROTO_TCP);
    set_fake_remaining(sock, FAKE_HTTP_200.len());
    let mut buf = [0u8; 64];
    let mut wsabuf = w::WSABUF {
        len: buf.len() as u32,
        buf: buf.as_mut_ptr(),
    };
    let mut bytes_recvd: u32 = 0;
    let mut flags: u32 = 0xFFFF_FFFF;
    let mut ov = OverlappedRaw {
        internal: 0x1234,
        internal_high: 0x5678,
        offset: 0,
        offset_high: 0,
        h_event: std::ptr::null_mut(),
    };
    let rc = unsafe {
        complete_fake_http200_overlapped(
            sock,
            &mut wsabuf,
            &mut bytes_recvd,
            &mut flags,
            &mut ov as *mut OverlappedRaw as *mut c_void,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, Some(0));
    assert_eq!(bytes_recvd as usize, FAKE_HTTP_200.len());
    assert_eq!(&buf[..bytes_recvd as usize], FAKE_HTTP_200);
    assert_eq!(flags, 0);
    assert_eq!(ov.internal, 0);
    assert_eq!(ov.internal_high as usize, FAKE_HTTP_200.len());
    unregister_socket(sock);
}

#[repr(C)]
struct TestOverlapped {
    raw: OverlappedRaw,
    called: bool,
    error: u32,
    bytes: u32,
    flags: u32,
    callback_overlapped: usize,
}

unsafe extern "system" fn test_completion(
    error: u32,
    bytes: u32,
    overlapped: *mut c_void,
    flags: u32,
) {
    if overlapped.is_null() {
        return;
    }
    let ov = unsafe { &mut *(overlapped as *mut TestOverlapped) };
    ov.called = true;
    ov.error = error;
    ov.bytes = bytes;
    ov.flags = flags;
    ov.callback_overlapped = overlapped as usize;
}

#[test]
fn overlapped_fake_http200_completion_routine_runs() {
    let sock = 0xDEAD_BEF0usize;
    register_socket_ex(sock, w::SOCK_STREAM, w::IPPROTO_TCP);
    set_fake_remaining(sock, FAKE_HTTP_200.len());
    let mut buf = [0u8; 64];
    let mut wsabuf = w::WSABUF {
        len: buf.len() as u32,
        buf: buf.as_mut_ptr(),
    };
    let mut bytes_recvd: u32 = 0;
    let mut flags: u32 = 0;
    let mut ov = TestOverlapped {
        raw: OverlappedRaw {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: std::ptr::null_mut(),
        },
        called: false,
        error: 1,
        bytes: 0,
        flags: 1,
        callback_overlapped: 0,
    };
    let ov_ptr = &mut ov as *mut TestOverlapped as *mut c_void;
    let callback: unsafe extern "system" fn(u32, u32, *mut c_void, u32) = test_completion;
    let rc = unsafe {
        complete_fake_http200_overlapped(
            sock,
            &mut wsabuf,
            &mut bytes_recvd,
            &mut flags,
            ov_ptr,
            callback as *mut c_void,
        )
    };
    assert_eq!(rc, Some(w::SOCKET_ERROR));
    assert_eq!(unsafe { w::WSAGetLastError() }, w::WSA_IO_PENDING);
    for _ in 0..20 {
        if ov.called {
            break;
        }
        unsafe { w::SleepEx(10, 1) };
    }
    assert!(ov.called, "completion routine was not invoked via APC");
    assert_eq!(ov.error, 0);
    assert_eq!(ov.bytes as usize, FAKE_HTTP_200.len());
    assert_eq!(ov.flags, 0);
    assert_eq!(ov.callback_overlapped, ov_ptr as usize);
    assert_eq!(bytes_recvd as usize, FAKE_HTTP_200.len());
    assert_eq!(&buf[..bytes_recvd as usize], FAKE_HTTP_200);
    unregister_socket(sock);
}

#[test]
fn failed_connect_conversion_returns_econnaborted() {
    let _ = PROXY.set(ProxyValue::parse("socks5://127.0.0.1:1080"));
    let req = b"CONNECT discord.com:443 HTTP/1.1\r\nHost: discord.com\r\n\r\n";

    // Only sockets connecting directly to the proxy (`to_proxy = true`) may
    // trigger CONNECT->SOCKS5 conversion.
    let sock = 0x5151usize;
    register_socket_ex(sock, w::SOCK_STREAM, w::IPPROTO_TCP);
    set_socket_to_proxy(sock, true);
    let rc = unsafe { my_send(sock, req.as_ptr(), req.len() as i32, 0) };
    assert_eq!(rc, w::SOCKET_ERROR);
    assert_eq!(unsafe { w::WSAGetLastError() }, w::WSAECONNABORTED);
    unregister_socket(sock);

    let sock2 = 0x5152usize;
    register_socket_ex(sock2, w::SOCK_STREAM, w::IPPROTO_TCP);
    set_socket_to_proxy(sock2, true);
    let mut wsabuf = w::WSABUF {
        len: req.len() as u32,
        buf: req.as_ptr() as *mut u8,
    };
    let mut sent: u32 = 0;
    let rc = unsafe {
        my_wsa_send(
            sock2,
            &mut wsabuf,
            1,
            &mut sent,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, w::SOCKET_ERROR);
    assert_eq!(unsafe { w::WSAGetLastError() }, w::WSAECONNABORTED);
    unregister_socket(sock2);

    // Non-proxy sockets must NOT run SOCKS5 handshake conversion.
    let sock3 = 0x5153usize;
    register_socket_ex(sock3, w::SOCK_STREAM, w::IPPROTO_TCP);
    unsafe { w::WSASetLastError(0) };
    let rc = unsafe { my_send(sock3, req.as_ptr(), req.len() as i32, 0) };
    assert_eq!(rc, w::SOCKET_ERROR);
    assert_ne!(unsafe { w::WSAGetLastError() }, w::WSAECONNABORTED);
    unregister_socket(sock3);
}

#[test]
fn backup_copy_refreshes_changed_file() {
    let dir = std::env::temp_dir().join(format!(
        "drover-backup-test-{}-{}",
        std::process::id(),
        NEXT_ENTRY_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("drover.ini");
    let dst = dir.join("backup.ini");
    std::fs::write(&src, b"one").unwrap();
    assert!(backup_copy_if_needed(&src, &dst));
    assert_eq!(std::fs::read(&dst).unwrap(), b"one");
    // Same size/mtime newer-or-equal: no refresh needed.
    assert!(backup_copy_if_needed(&src, &dst));
    assert_eq!(std::fs::read(&dst).unwrap(), b"one");
    // Changed content (different length) must refresh the backup.
    std::fs::write(&src, b"two-two").unwrap();
    assert!(backup_copy_if_needed(&src, &dst));
    assert_eq!(std::fs::read(&dst).unwrap(), b"two-two");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parse_connect_request_supports_ipv6() {
    assert_eq!(
        parse_connect_request(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n"),
        Some(("::1".to_string(), 443))
    );
    assert_eq!(
        parse_connect_request(b"CONNECT [not-ipv6]:443 HTTP/1.1\r\n\r\n"),
        None
    );
    assert_eq!(
        parse_connect_request(b"CONNECT sub_1.discord.com:443 HTTP/1.1\r\n\r\n"),
        Some(("sub_1.discord.com".to_string(), 443))
    );
}

#[test]
fn inject_proxy_auth_is_header_scoped_and_case_insensitive() {
    let p = ProxyValue::parse("http://user:pass@127.0.0.1:8080");
    let mut req = b"CONNECT discord.com:443 HTTP/1.1\r\n\
Host: discord.com:443\r\n\
user-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) TestAgent/1.0\r\n\
\r\n"
        .to_vec();
    let orig_len = req.len();
    assert!(!inject_proxy_auth_slice(&mut req, &p, false));
    assert!(inject_proxy_auth_slice(&mut req, &p, true));
    assert_eq!(req.len(), orig_len);
    let text = std::str::from_utf8(&req).unwrap();
    assert!(text.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\nX: "));
    // Already present (lowercase) must be skipped.
    let mut with_auth = b"CONNECT discord.com:443 HTTP/1.1\r\n\
proxy-authorization: Basic abc\r\n\
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) TestAgent/1.0\r\n\
\r\n"
        .to_vec();
    assert!(!inject_proxy_auth_slice(&mut with_auth, &p, true));
    // Substring "User-Agent:" inside body or another header must not be overwritten.
    let mut body_only = b"POST / HTTP/1.1\r\n\
X-Note: User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) TestAgent/1.0\r\n\
\r\n\
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) TestAgent/1.0\r\n"
        .to_vec();
    let before = body_only.clone();
    assert!(!inject_proxy_auth_slice(&mut body_only, &p, true));
    assert_eq!(body_only, before);
    // Negative length guard must safely return false.
    assert!(!inject_proxy_auth_raw(body_only.as_ptr(), -1));
}

#[test]
fn classify_dest_handles_unspecified_and_ipv4_mapped() {
    let p = ProxyValue::parse("http://127.0.0.1:1080");
    let ips = vec!["127.0.0.1".to_string()];
    assert!(matches!(
        classify_dest_with("::ffff:127.0.0.1", 1080, &p, &ips),
        DestClass::ProxyItself
    ));
    assert!(matches!(
        classify_dest_with("::ffff:127.0.0.2", 443, &p, &ips),
        DestClass::Direct
    ));
    assert!(matches!(
        classify_dest_with("::", 443, &p, &ips),
        DestClass::Direct
    ));
    assert!(matches!(
        classify_dest_with("162.159.130.234", 443, &p, &ips),
        DestClass::Redirect
    ));
}

#[test]
fn clear_pending_tunnel_updates_counter() {
    let sock = 0x5252usize;
    let before = PENDING_TUNNELS.load(Ordering::Relaxed);
    register_socket_ex(sock, w::SOCK_STREAM, w::IPPROTO_TCP);
    set_pending_tunnel(
        sock,
        PendingTunnel {
            ip: "1.1.1.1".to_string(),
            family: 2,
            port: 443,
            presend: Vec::new(),
        },
    );
    assert_eq!(PENDING_TUNNELS.load(Ordering::Relaxed), before + 1);
    clear_pending_tunnel(sock);
    assert_eq!(PENDING_TUNNELS.load(Ordering::Relaxed), before);
    unregister_socket(sock);
}

#[test]
fn updater_env_block_is_sorted_and_deduplicated() {
    let _ = PROXY.set(ProxyValue::parse("socks5://127.0.0.1:1080"));
    let raw: Vec<u16> = "Z_KEY=1\0http_proxy=old\0A_KEY=2\0\0"
        .encode_utf16()
        .collect();
    let block = updater_proxy_env_block(raw.as_ptr() as *const c_void).unwrap();
    let mut items = Vec::new();
    let mut start = 0usize;
    for i in 0..block.len() {
        if block[i] == 0 {
            if i == start {
                break;
            }
            items.push(String::from_utf16_lossy(&block[start..i]));
            start = i + 1;
        }
    }
    let keys: Vec<String> = items
        .iter()
        .map(|kv| kv.split('=').next().unwrap().to_string())
        .collect();
    assert_eq!(
        keys,
        vec![
            "A_KEY",
            "ALL_PROXY",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "Z_KEY"
        ]
    );
}

#[test]
fn total_wsabuf_len_sums_all_buffers() {
    let mut b1 = [0u8; 20];
    let mut b2 = [0u8; 54];
    let bufs = [
        w::WSABUF {
            len: b1.len() as u32,
            buf: b1.as_mut_ptr(),
        },
        w::WSABUF {
            len: b2.len() as u32,
            buf: b2.as_mut_ptr(),
        },
    ];
    assert_eq!(total_wsabuf_len(bufs.as_ptr(), bufs.len() as u32), 74);
    assert_eq!(total_wsabuf_len(std::ptr::null(), 2), 0);
}

#[test]
fn cmdline_exe_and_updater_matching() {
    assert_eq!(
        extract_cmdline_exe(r"C:\Program Files\Discord\Discord.exe --foo bar"),
        Some(PathBuf::from(r"C:\Program Files\Discord\Discord.exe"))
    );
    assert_eq!(
        extract_cmdline_exe(r#""C:\My Dir\Discord.exe" --foo"#),
        Some(PathBuf::from(r"C:\My Dir\Discord.exe"))
    );
    assert_eq!(extract_cmdline_exe("   "), None);

    assert!(is_discord_updater_exe(None, "updater_bootstrap.exe"));
    assert!(is_discord_updater_exe(
        Some(Path::new(
            r"C:\Users\u\AppData\Local\Discord\foo_updater.exe"
        )),
        "foo_updater.exe"
    ));
    assert!(!is_discord_updater_exe(
        Some(Path::new(r"C:\OtherApp\third_party_updater.exe")),
        "third_party_updater.exe"
    ));
}

#[test]
fn file_copy_create_only_and_validation() {
    let dir = std::env::temp_dir().join(format!(
        "drover-file-safety-{}-{}",
        std::process::id(),
        NEXT_ENTRY_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // write_bytes_if_missing must not overwrite an existing file.
    let target = dir.join("drover.ini");
    assert!(write_bytes_if_missing(&target, b"first"));
    assert!(!write_bytes_if_missing(&target, b"second"));
    assert_eq!(std::fs::read(&target).unwrap(), b"first");

    // copy_if_missing must not overwrite an existing file.
    let src = dir.join("src.ini");
    std::fs::write(&src, b"newer").unwrap();
    assert!(!copy_if_missing(&src, &target));
    assert_eq!(std::fs::read(&target).unwrap(), b"first");

    // backup_needs_refresh catches same-size different-content edits even with
    // an older source mtime.
    let dst = dir.join("dst.ini");
    std::fs::write(&src, b"aaaa").unwrap();
    std::fs::write(&dst, b"bbbb").unwrap();
    let now = SystemTime::now();
    set_mtime(&src, now - Duration::from_secs(60));
    set_mtime(&dst, now);
    assert!(backup_needs_refresh(&src, &dst));
    assert!(backup_copy_if_needed(&src, &dst));
    assert_eq!(std::fs::read(&dst).unwrap(), b"aaaa");

    // Truncated / non-MZ DLLs must be rejected as copy sources.
    let bad_dll = dir.join("bad.dll");
    std::fs::write(&bad_dll, b"not-a-pe").unwrap();
    assert!(!is_valid_copy_source(&bad_dll));
    let mut good_bytes = vec![0u8; 4096];
    good_bytes[0] = b'M';
    good_bytes[1] = b'Z';
    let good_dll = dir.join("good.dll");
    std::fs::write(&good_dll, &good_bytes).unwrap();
    assert!(is_valid_copy_source(&good_dll));
    let backup_dll = dir.join("backup.dll");
    assert!(copy_atomic(&good_dll, &backup_dll));
    assert!(!backup_needs_refresh(&bad_dll, &backup_dll));
    assert!(!copy_atomic(&bad_dll, &backup_dll));
    assert_eq!(std::fs::read(&backup_dll).unwrap().len(), 4096);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pending_tunnels_tracks_in_progress_and_failed_states() {
    let sock = 0x5353usize;
    let before = PENDING_TUNNELS.load(Ordering::Acquire);
    register_socket_ex(sock, w::SOCK_STREAM, w::IPPROTO_TCP);
    set_pending_tunnel(
        sock,
        PendingTunnel {
            ip: "1.1.1.1".to_string(),
            family: 2,
            port: 443,
            presend: Vec::new(),
        },
    );
    assert_eq!(PENDING_TUNNELS.load(Ordering::Acquire), before + 1);
    {
        let mut guard = registry();
        let info = guard.as_mut().unwrap().get_mut(&sock).unwrap();
        // Simulate Claim::Go (pending taken, tunnelling=true)
        info.pending = None;
        info.tunnelling = true;
        assert!(has_tunnel_state(info));
    }
    assert_eq!(PENDING_TUNNELS.load(Ordering::Acquire), before + 1);
    {
        let mut guard = registry();
        let info = guard.as_mut().unwrap().get_mut(&sock).unwrap();
        // Simulate failed handshake: counter must remain elevated.
        info.tunnelling = false;
        info.tunnel_failed = true;
        assert!(has_tunnel_state(info));
    }
    assert_eq!(PENDING_TUNNELS.load(Ordering::Acquire), before + 1);
    unregister_socket(sock);
    assert_eq!(PENDING_TUNNELS.load(Ordering::Acquire), before);
}

#[test]
fn fake_http200_peek_does_not_consume() {
    let sock = 0x5454usize;
    register_socket_ex(sock, w::SOCK_STREAM, w::IPPROTO_TCP);
    set_fake_remaining(sock, FAKE_HTTP_200.len());
    let mut buf = [0u8; 64];
    assert_eq!(
        deliver_fake_http200(sock, buf.as_mut_ptr(), buf.len(), true),
        Some(FAKE_HTTP_200.len())
    );
    assert_eq!(&buf[..FAKE_HTTP_200.len()], FAKE_HTTP_200);
    assert_eq!(
        deliver_fake_http200(sock, buf.as_mut_ptr(), buf.len(), false),
        Some(FAKE_HTTP_200.len())
    );
    assert_eq!(
        deliver_fake_http200(sock, buf.as_mut_ptr(), buf.len(), false),
        None
    );
    unregister_socket(sock);
}

#[test]
fn classify_dest_normalizes_ipv6_proxy_host() {
    let p = ProxyValue::parse("http://[0:0:0:0:0:0:0:1]:1080");
    assert!(matches!(
        classify_dest_with("::1", 1080, &p, &[]),
        DestClass::ProxyItself
    ));
}
