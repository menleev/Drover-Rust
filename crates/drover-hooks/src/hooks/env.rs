unsafe extern "system" fn my_get_command_line_w() -> *mut u16 {
    hit(&HITS_CMDLINE, "GetCommandLineW");
    match CMDLINE_CACHE.get() {
        Some(cache) if !cache.is_empty() => cache.as_ptr() as *mut u16,
        _ => {
            let Some(real): Option<GetCmdLineFn> = trampoline(&REAL_GET_CMDLINE) else {
                return std::ptr::null_mut();
            };
            real()
        }
    }
}

unsafe extern "system" fn my_get_environment_variable_w(
    name: *const u16,
    buffer: *mut u16,
    size: u32,
) -> u32 {
    hit(&HITS_ENV, "GetEnvironmentVariableW");
    let p = proxy();
    // Phoenix: do not advertise proxy env at all. Its custom gateway
    // transport mishandles HTTP-proxy CONNECT responses (400 loop);
    // with no env vars it connects directly and our socket hooks
    // tunnel those connections via SOCKS instead.
    if p.specified && !name.is_null() && !IS_PHOENIX_EXE.get().copied().unwrap_or(false) {
        let var_name = w::wide_from_ptr(name);
        if PROXY_ENV_NAMES
            .iter()
            .any(|n| var_name.eq_ignore_ascii_case(n))
        {
            // For SOCKS upstreams, env-reading clients get our local
            // HTTP->SOCKS bridge instead of the raw SOCKS endpoint
            // (advertising a SOCKS port as http:// would break them).
            let value = if p.is_socks5 || p.is_socks4 {
                if BRIDGE_PORT.get().is_none() {
                    start_socks_bridge();
                    // Another thread may be starting it: wait briefly
                    // (condvar, woken by the starter) instead of
                    // falling back to the raw endpoint for this query.
                    let _ = wait_bridge_port();
                }
                match BRIDGE_PORT.get() {
                    Some(port) => format!(
                        "http://{BRIDGE_USER}:{}@127.0.0.1:{port}",
                        BRIDGE_TOKEN.get().map(|s| s.as_str()).unwrap_or("")
                    ),
                    None => {
                        if logging_on() {
                            log_line("[bridge] unavailable; falling back to raw proxy env URL");
                        }
                        p.format_http_env()
                    }
                }
            } else {
                p.format_http_env()
            };
            let units: Vec<u16> = value.encode_utf16().collect();
            let required = units.len() as u32 + 1;
            if buffer.is_null() || size < required {
                return required;
            }
            std::ptr::copy_nonoverlapping(units.as_ptr(), buffer, units.len());
            *buffer.add(units.len()) = 0;
            return units.len() as u32;
        }
    }
    let Some(real): Option<GetEnvFn> = trampoline(&REAL_GET_ENV) else {
        return 0;
    };
    real(name, buffer, size)
}

