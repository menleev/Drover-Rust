unsafe extern "system" fn my_create_process_w(
    application_name: *const u16,
    command_line: *mut u16,
    process_attributes: *const c_void,
    thread_attributes: *const c_void,
    inherit_handles: i32,
    creation_flags: u32,
    environment: *const c_void,
    current_directory: *const u16,
    startup_info: *const c_void,
    process_information: *mut c_void,
) -> i32 {
    hit(&HITS_CREATE_PROCESS, "CreateProcessW");
    // Base name of the child: from application_name, else first token
    // of the command line (quoted or bare).
    let child_base: String = if !application_name.is_null() {
        let app = w::wide_from_ptr(application_name);
        app.rsplit(['\\', '/']).next().unwrap_or(&app).to_string()
    } else if !command_line.is_null() {
        let cmd = w::wide_from_ptr(command_line);
        let first = cmd.trim_start();
        let token = if let Some(rest) = first.strip_prefix('"') {
            rest.split('"').next().unwrap_or(rest)
        } else {
            first.split_whitespace().next().unwrap_or(first)
        };
        token
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(token)
            .to_string()
    } else {
        String::new()
    };
    if folders::is_discord_executable(&child_base) || child_base.eq_ignore_ascii_case(REG_EXE_NAME)
    {
        copy_files_to_sibling_app_dirs();
    }
    // Updater env inheritance: updater_bootstrap.exe is spawned by the
    // (hooked) client process; pass it our proxy via environment block
    // (it honors *_proxy env natively — verified live with a listener:
    // SOCKS5 CONNECT to updates.discord.com:443). This replaces the
    // old root bcrypt.dll carrier for the updater process.
    let mut env_storage: Vec<u16> = Vec::new();
    let mut env_ptr = environment;
    let mut flags = creation_flags;
    let child_lower = child_base.to_lowercase();
    if child_lower.contains("updater") && child_lower.ends_with(".exe") {
        if let Some(block) = updater_proxy_env_block(environment) {
            env_storage = block;
            env_ptr = env_storage.as_ptr() as *const c_void;
            flags |= CREATE_UNICODE_ENVIRONMENT;
            if logging_on() {
                log_line("[env] updater_bootstrap child gets proxy env");
            }
        }
    }
    let Some(real): Option<CreateProcessFn> = trampoline(&REAL_CREATE_PROCESS) else {
        return 0;
    };
    real(
        application_name,
        command_line,
        process_attributes,
        thread_attributes,
        inherit_handles,
        flags,
        env_ptr,
        current_directory,
        startup_info,
        process_information,
    )
}

/// Build an environment block for the updater child: the caller's
/// block (or our inherited env when null) with proxy keys overridden
/// to the configured proxy (SOCKS endpoint advertised directly —
/// updater_bootstrap speaks SOCKS5 to it, verified live; HTTP
/// upstreams advertised as http:// with auth). Wide-preserving for
/// inherited values (no lossy conversion), case-insensitive key
/// replacement. None when no proxy is configured.
fn updater_proxy_env_block(environment: *const c_void) -> Option<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let p = proxy();
    if !p.specified {
        return None;
    }
    let value = if p.is_socks5 || p.is_socks4 {
        p.format_socks_env()
    } else {
        p.format_http_env()
    };
    if value.is_empty() {
        return None;
    }
    // (key_cmp_lowercase_lossy, key_wide, value_wide)
    let mut entries: Vec<(String, Vec<u16>, Vec<u16>)> = Vec::new();
    if environment.is_null() {
        for (k, v) in std::env::vars_os() {
            let kw: Vec<u16> = k.as_os_str().encode_wide().collect();
            let cmp = String::from_utf16_lossy(&kw).to_lowercase();
            entries.push((cmp, kw, v.as_os_str().encode_wide().collect()));
        }
    } else {
        let base = environment as *const u16;
        let mut i = 0usize;
        loop {
            // Read one "K=V" unit; empty unit (double null) ends block.
            let start = i;
            while unsafe { *base.add(i) } != 0 {
                i += 1;
                if i > 32768 {
                    return None;
                }
            }
            if i == start {
                break;
            }
            let unit: Vec<u16> = (0..i - start)
                .map(|j| unsafe { *base.add(start + j) })
                .collect();
            i += 1; // skip null terminator
            if let Some(eq) = unit.iter().position(|&c| c == '=' as u16) {
                let kw = unit[..eq].to_vec();
                let cmp = String::from_utf16_lossy(&kw).to_lowercase();
                entries.push((cmp, kw, unit[eq + 1..].to_vec()));
            }
        }
    }
    entries.retain(|(cmp, _, _)| {
        !matches!(
            cmp.as_str(),
            "http_proxy" | "https_proxy" | "all_proxy" | "no_proxy"
        )
    });
    for key in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        entries.push((
            key.to_lowercase(),
            key.encode_utf16().collect(),
            value.encode_utf16().collect(),
        ));
    }
    for key in ["NO_PROXY", "no_proxy"] {
        entries.push((
            key.to_lowercase(),
            key.encode_utf16().collect(),
            "localhost,127.0.0.1,::1".encode_utf16().collect(),
        ));
    }
    let mut units: Vec<u16> = Vec::new();
    for (_, k, v) in &entries {
        units.extend_from_slice(k);
        units.push('=' as u16);
        units.extend_from_slice(v);
        units.push(0);
    }
    units.push(0);
    Some(units)
}

/// Parity with Delphi `CopyFilesToAllDiscordDirs`: plant ini+dll(+packet)
/// into sibling `app-*` folders that have neither yet. This is what makes
/// the payload survive Squirrel updates to a fresh folder.
/// Copy via a temp sibling + rename, so a concurrent process never
/// observes a half-written destination (notably the DLL itself).
fn copy_atomic(src: &Path, dst: &Path) -> bool {
    let tmp = PathBuf::from(format!("{}.tmp", dst.display()));
    if std::fs::copy(src, &tmp).is_err() {
        return false;
    }
    match std::fs::rename(&tmp, dst) {
        Ok(()) => true,
        Err(_) => {
            let _ = std::fs::remove_file(&tmp);
            false
        }
    }
}

/// Phoenix update survival: if a phoenix-* folder's load name holds
/// the genuine core (update overwrote our proxy, or a fresh install
/// folder has no deployment yet), rotate it into the *_real.dll slot
/// Plant the CoreMessaging carrier into a Phoenix folder that lacks
/// it (fresh install folder after an update). Source is only our own
/// folder; the carrier name is a system DLL Discord does not ship,
/// so once planted the updater never overwrites it.
fn plant_coremsg_carrier(target: &Path) {
    use drover_core::config::COREMSG_FILENAME;
    let dst = target.join(COREMSG_FILENAME);
    if dst.is_file() {
        return;
    }
    let Some(dir) = EXE_DIR.get() else { return };
    let src = dir.join(COREMSG_FILENAME);
    let src_is_carrier = std::fs::metadata(&src)
        .map(|m| m.len() > 0 && m.len() <= 16 * 1024 * 1024)
        .unwrap_or(false);
    if src_is_carrier && copy_atomic(&src, &dst) && logging_on() {
        log_line(&format!(
            "[copy] CoreMessaging carrier planted into {}",
            target.display()
        ));
    }
}

fn copy_files_to_sibling_app_dirs() {
    let Some(dir) = EXE_DIR.get() else { return };
    let Some(exe) = EXE_PATH.get() else { return };
    let src_ini = dir.join(OPTIONS_FILENAME);
    let src_dll = dir.join(DLL_FILENAME);
    // Client isolation (user requirement): a carrier only plants into
    // folders of its OWN client — Electron never writes into Phoenix
    // folders and vice versa. A user may run only one of the clients;
    // the other must be left completely untouched. Within-client
    // planting (app-* → app-*, phoenix-* → phoenix-*) is the update
    // survival mechanism and stays.
    let exe_lower = exe.to_string_lossy().to_lowercase();
    let source_phoenix = exe_lower.contains("\\phoenix-");
    let source_electron = exe_lower.contains("\\app-");
    for target in folders::sibling_app_dirs(exe) {
        let Some(name) = target.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        // Phoenix installs: keep the CoreMessaging carrier planted
        // across updates. Never drop version.dll there — it would be
        // stale clutter (and is ignored by the pinned binary anyway).
        if name.starts_with("phoenix-") {
            if source_phoenix && folders::dir_has_discord_executable(&target) {
                plant_coremsg_carrier(&target);
            }
            continue;
        }
        if !name.starts_with("app-") || !source_electron {
            continue;
        }
        if !folders::dir_has_discord_executable(&target) {
            continue;
        }
        // Plant whatever is missing (either file), not only when both
        // are absent — a lone deleted drover.ini must also be restored.
        let mut planted = false;
        let dst_ini = target.join(OPTIONS_FILENAME);
        if src_ini.is_file() && !dst_ini.exists() && copy_atomic(&src_ini, &dst_ini) {
            planted = true;
        }
        let dst_dll = target.join(DLL_FILENAME);
        if src_dll.is_file() && !dst_dll.exists() && copy_atomic(&src_dll, &dst_dll) {
            planted = true;
        }
        for extra in drover_core::config::extra_filenames() {
            let src = dir.join(extra);
            let dst = target.join(extra);
            if src.is_file() && !dst.exists() && copy_atomic(&src, &dst) {
                planted = true;
            }
        }
        if planted && logging_on() {
            log_line(&format!("[copy] planted into {}", target.display()));
        }
    }
}

