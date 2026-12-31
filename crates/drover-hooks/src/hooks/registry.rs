fn registry() -> std::sync::MutexGuard<'static, Option<HashMap<usize, SocketInfo>>> {
    let mut guard = SOCKETS.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(HashMap::new());
    }
    guard
}

fn register_socket(sock: usize, sock_type: i32, protocol: i32) {
    register_socket_ex(sock, sock_type, protocol);
}

fn has_tunnel_state(info: &SocketInfo) -> bool {
    info.pending.is_some() || info.tunnelling || info.tunnel_failed
}

fn register_socket_ex(sock: usize, sock_type: i32, protocol: i32) {
    if sock == w::INVALID_SOCKET || sock == 0 {
        return;
    }
    let info = SocketInfo {
        is_tcp: sock_type == w::SOCK_STREAM && (protocol == w::IPPROTO_TCP || protocol == 0),
        is_udp: sock_type == w::SOCK_DGRAM && (protocol == w::IPPROTO_UDP || protocol == 0),
        has_sent: false,
        to_proxy: false,
        nonblocking: false,
        pending: None,
        tunnelling: false,
        tunnel_failed: false,
        fake_remaining: 0,
        entry_id: NEXT_ENTRY_ID.fetch_add(1, Ordering::Relaxed),
    };
    // No age-based eviction: entries live until closesocket. Evicting
    // by age (the original SocketManager behaviour) silently drops
    // tunnel/nonblocking state of long-lived sockets.
    let mut guard = registry();
    // No unwrap in a detour-reachable path: a panic here would unwind
    // into host code.
    if let Some(map) = guard.as_mut() {
        if let Some(old) = map.insert(sock, info) {
            if has_tunnel_state(&old) {
                PENDING_TUNNELS.fetch_sub(1, Ordering::Release);
            }
        }
    }
}

fn unregister_socket(sock: usize) {
    let mut guard = registry();
    if let Some(map) = guard.as_mut() {
        if let Some(old) = map.remove(&sock) {
            if has_tunnel_state(&old) {
                PENDING_TUNNELS.fetch_sub(1, Ordering::Release);
            }
        }
    }
}

/// Marks the socket as sent; returns a snapshot on the first send only.
fn mark_first_send(sock: usize) -> Option<SocketInfo> {
    let mut guard = registry();
    let map = guard.as_mut()?;
    let info = map.get_mut(&sock)?;
    if info.has_sent {
        return None;
    }
    info.has_sent = true;
    Some(info.clone())
}

/// Undo a first-send mark after a WouldBlock failure: the packet
/// (and any UDP prefix) did not go out, so the next attempt is
/// still logically the first send and must re-trigger. Only used
/// on UDP paths — re-running TCP auth injection would duplicate
/// Proxy-Authorization headers.
fn unmark_first_send(sock: usize) {
    let mut guard = registry();
    if let Some(map) = guard.as_mut() {
        if let Some(info) = map.get_mut(&sock) {
            info.has_sent = false;
        }
    }
}

fn socket_is_tcp(sock: usize) -> bool {
    let mut guard = registry();
    match guard.as_mut() {
        Some(map) => map.get(&sock).map(|i| i.is_tcp).unwrap_or(false),
        None => false,
    }
}

fn set_socket_nonblocking_record(sock: usize, on: bool) {
    let mut guard = registry();
    if let Some(map) = guard.as_mut() {
        if let Some(info) = map.get_mut(&sock) {
            info.nonblocking = on;
        }
    }
}

/// Records whether the socket's current connect target is the proxy itself
/// (only such sockets are allowed to carry Proxy-Authorization).
fn set_socket_to_proxy(sock: usize, on: bool) {
    let mut guard = registry();
    if let Some(map) = guard.as_mut() {
        if let Some(info) = map.get_mut(&sock) {
            info.to_proxy = on;
        }
    }
}

fn set_fake_remaining(sock: usize, value: usize) {
    let mut guard = registry();
    if let Some(map) = guard.as_mut() {
        if let Some(info) = map.get_mut(&sock) {
            info.fake_remaining = value;
        }
    }
}

fn clear_pending_tunnel(sock: usize) {
    let mut guard = registry();
    if let Some(map) = guard.as_mut() {
        if let Some(info) = map.get_mut(&sock) {
            let had = has_tunnel_state(info);
            info.pending = None;
            if had && !has_tunnel_state(info) {
                PENDING_TUNNELS.fetch_sub(1, Ordering::Release);
            }
        }
    }
}

fn set_pending_tunnel(sock: usize, pending: PendingTunnel) {
    let mut guard = registry();
    if let Some(map) = guard.as_mut() {
        if let Some(info) = map.get_mut(&sock) {
            let had = has_tunnel_state(info);
            info.pending = Some(pending);
            info.tunnel_failed = false;
            if !had {
                PENDING_TUNNELS.fetch_add(1, Ordering::Release);
            }
            return;
        }
    }
    // Unregistered socket: track it minimally so the tunnel can complete.
    if let Some(map) = guard.as_mut() {
        map.insert(
            sock,
            SocketInfo {
                is_tcp: true,
                is_udp: false,
                has_sent: false,
                to_proxy: false,
                nonblocking: false,
                pending: Some(pending),
                tunnelling: false,
                tunnel_failed: false,
                fake_remaining: 0,
                entry_id: NEXT_ENTRY_ID.fetch_add(1, Ordering::Relaxed),
            },
        );
        PENDING_TUNNELS.fetch_add(1, Ordering::Release);
    }
}

