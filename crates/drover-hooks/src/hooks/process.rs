/// Extract the executable path from a CreateProcessW command line,
/// respecting quotes and falling back to an `.exe` boundary for unquoted
/// paths containing spaces (e.g. `C:\Program Files\...\Discord.exe --flag`).
fn extract_cmdline_exe(cmd: &str) -> Option<PathBuf> {
    let first = cmd.trim_start();
    if first.is_empty() {
        return None;
    }
    if let Some(rest) = first.strip_prefix('"') {
        let token = rest.split('"').next().unwrap_or(rest);
        return (!token.is_empty()).then(|| PathBuf::from(token));
    }
    let lower = first.to_ascii_lowercase();
    if let Some(exe_idx) = lower.find(".exe") {
        let end = exe_idx + 4;
        if end == lower.len() || first.as_bytes()[end].is_ascii_whitespace() {
            return Some(PathBuf::from(&first[..end]));
        }
    }
    let token = first.split_whitespace().next().unwrap_or(first);
    (!token.is_empty()).then(|| PathBuf::from(token))
}

fn is_discord_updater_exe(child_full: Option<&Path>, child_base: &str) -> bool {
    let lower = child_base.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "updater_bootstrap.exe" | "updater_launcher.exe" | "update.exe"
    ) {
        return true;
    }
    if lower.contains("updater") && lower.ends_with(".exe") {
        return child_full
            .and_then(|p| p.parent())
            .and_then(|d| {
                let name = d.file_name()?.to_string_lossy().to_ascii_lowercase();
                if matches!(name.as_str(), "discord" | "discordcanary" | "discordptb") {
                    return Some(true);
                }
                if name.starts_with("app-") || name.starts_with("phoenix-") {
                    let g = d.parent()?.file_name()?.to_string_lossy().to_ascii_lowercase();
                    return Some(matches!(
                        g.as_str(),
                        "discord" | "discordcanary" | "discordptb"
                    ));
                }
                Some(false)
            })
            .unwrap_or(false);
    }
    false
}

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
    // Full child path (when present) plus base name: from application_name,
    // else first token of the command line (quoted or bare/.exe-bounded).
    let child_full: Option<PathBuf> = if !application_name.is_null() {
        let app = w::wide_from_ptr(application_name);
        if app.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(app.trim()))
        }
    } else if !command_line.is_null() {
        let cmd = w::wide_from_ptr(command_line);
        extract_cmdline_exe(&cmd)
    } else {
        None
    };
    let child_base: String = child_full
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let cur_dir_opt: Option<PathBuf> = if !current_directory.is_null() {
        let cd = w::wide_from_ptr(current_directory);
        (!cd.trim().is_empty()).then(|| PathBuf::from(cd.trim()))
    } else {
        None
    };
    if folders::is_discord_executable(&child_base)
        || child_base.eq_ignore_ascii_case(REG_EXE_NAME)
        || is_injectable_child(&child_base)
    {
        copy_files_to_sibling_app_dirs();
    }
    // Updater env inheritance: updater_bootstrap.exe / updater_launcher.exe
    // are spawned by the (hooked) client process; pass them our proxy via
    // environment block (they honor *_proxy env natively).
    //
    // The caller's block is UTF-16 only when CREATE_UNICODE_ENVIRONMENT is
    // set (a null block means "inherit ours", which is Unicode). Parsing an
    // ANSI block as UTF-16 would hand the child a corrupted environment.
    let env_is_unicode =
        environment.is_null() || (creation_flags & CREATE_UNICODE_ENVIRONMENT) != 0;
    let mut env_storage: Option<Vec<u16>> = None;
    let mut flags = creation_flags;
    let is_updater_child = is_discord_updater_exe(child_full.as_deref(), &child_base);
    let need_inject = is_injectable_child(&child_base)
        && !should_skip_injection(child_full.as_deref(), cur_dir_opt.as_deref(), &child_base);
    if need_inject {
        flags |= w::CREATE_SUSPENDED;
    }
    if is_updater_child {
        if !env_is_unicode {
            if logging_on() {
                log_line("[env] updater env skipped: parent passed an ANSI environment block");
            }
        } else if let Some(block) = updater_proxy_env_block(environment) {
            env_storage = Some(block);
            flags |= CREATE_UNICODE_ENVIRONMENT;
            if logging_on() {
                log_line("[env] updater child gets proxy env");
            }
        }
    }
    let env_ptr = match env_storage.as_ref() {
        Some(block) => block.as_ptr() as *const c_void,
        None => environment,
    };
    let Some(real): Option<CreateProcessFn> = trampoline(&REAL_CREATE_PROCESS) else {
        return 0;
    };
    let result = real(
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
    );
    if result != 0 && need_inject && !process_information.is_null() {
        let saved_err = unsafe { w::GetLastError() };
        // Extract process and thread handles from PROCESS_INFORMATION.
        let pi: &mut w::PROCESS_INFORMATION =
            unsafe { &mut *(process_information as *mut w::PROCESS_INFORMATION) };
        let h_process = pi.h_process;
        let h_thread = pi.h_thread;
        if !h_process.is_null() {
            if let Some(inject_path) = carrier_for_injection() {
                if unsafe { inject_dll_into_process(h_process, &inject_path) } {
                    if logging_on() {
                        log_line(&format!(
                            "[inject] injected {} into {}",
                            inject_path.display(),
                            child_base
                        ));
                    }
                } else if logging_on() {
                    log_line(&format!("[inject] failed to inject into {}", child_base));
                }
            } else if logging_on() {
                log_line(&format!("[inject] no carrier dll found for {}", child_base));
            }
        }
        if (creation_flags & w::CREATE_SUSPENDED) == 0 && !h_thread.is_null() {
            let _ = unsafe { w::ResumeThread(h_thread) };
        }
        unsafe { w::SetLastError(saved_err) };
    }
    result
}

/// Carrier DLL to inject into a child process: strictly the carrier already
/// loaded here (so the child receives the same family), else our own module
/// path, else only the carrier name belonging to the current client family
/// (never the other family's DLL).
fn carrier_for_injection() -> Option<PathBuf> {
    if let Some(p) = CARRIER_PATH.get() {
        if p.is_file() {
            return Some(p.clone());
        }
    }
    if let Some(p) = own_carrier_path() {
        if p.is_file() {
            return Some(p);
        }
    }
    let kind = current_client_kind();
    let name = if kind == "phoenix" {
        COREMSG_FILENAME
    } else {
        DLL_FILENAME
    };
    find_kind_file(kind, name).filter(|p| p.is_file())
}

/// Skip injection when the child is an Electron client in an `app-*` folder
/// that already has its sideload `version.dll`; auxiliaries and Phoenix
/// (which has no sideload) are always injected.
fn should_skip_injection(
    child_path: Option<&Path>,
    current_dir: Option<&Path>,
    child_base: &str,
) -> bool {
    if !folders::is_discord_executable(child_base) {
        return false;
    }
    let dir = child_path
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty())
        .or(current_dir);
    let Some(dir) = dir else {
        return false;
    };
    folders::is_electron_dir(dir) && dir.join(DLL_FILENAME).is_file()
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
                if i > 131_072 {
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
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        entries.push((
            key.to_lowercase(),
            key.encode_utf16().collect(),
            value.encode_utf16().collect(),
        ));
    }
    entries.push((
        "no_proxy".to_string(),
        "NO_PROXY".encode_utf16().collect(),
        "localhost,127.0.0.1,::1".encode_utf16().collect(),
    ));
    // CreateProcessW requires Unicode environment blocks to be sorted
    // alphabetically, case-insensitively, without duplicate names.
    entries.sort_by(|a, b| a.0.cmp(&b.0));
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

fn normalize_cmp_path(p: &Path) -> String {
    let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = resolved.to_string_lossy().to_ascii_lowercase();
    s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string()
}

fn same_path(a: &Path, b: &Path) -> bool {
    a == b || normalize_cmp_path(a) == normalize_cmp_path(b)
}

/// Validate a file before backing it up or planting it: refuse symlinks /
/// reparse points, and refuse truncated/non-PE DLLs so a corrupted copy can
/// never overwrite a healthy backup or break Discord on next launch.
fn is_valid_copy_source(src: &Path) -> bool {
    use std::io::Read as _;
    let Ok(meta) = std::fs::symlink_metadata(src) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let is_dll = src
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("dll"))
        .unwrap_or(false);
    if is_dll {
        if meta.len() < 4096 {
            return false;
        }
        let Ok(mut f) = std::fs::File::open(src) else {
            return false;
        };
        let mut mz = [0u8; 2];
        if f.read_exact(&mut mz).is_err() || mz != *b"MZ" {
            return false;
        }
    }
    true
}

fn backup_needs_refresh(src: &Path, dst: &Path) -> bool {
    if !is_valid_copy_source(src) {
        return false;
    }
    let Ok(sm) = std::fs::metadata(src) else {
        return false;
    };
    if !is_valid_copy_source(dst) {
        return true;
    }
    let Ok(dm) = std::fs::metadata(dst) else {
        return true;
    };
    if sm.len() != dm.len() {
        return true;
    }
    // Small config/packet files: compare bytes so same-length/same-tick or
    // older-mtime restored edits still refresh the backup.
    if sm.len() <= 64 * 1024 {
        if let (Ok(sb), Ok(db)) = (std::fs::read(src), std::fs::read(dst)) {
            return sb != db;
        }
    }
    match (sm.modified().ok(), dm.modified().ok()) {
        (Some(s), Some(d)) => s > d,
        _ => true,
    }
}

fn move_file_ex_raw(tmp: &Path, dst: &Path, flags: u32) -> bool {
    let tmp_w: Vec<u16> = tmp.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
    // Use the stored MinHook trampoline when available so internal
    // replaces never re-enter our MoveFileExW hook.
    if let Some(real) = trampoline::<MoveFileExFn>(&REAL_MOVE_FILE_EX_W) {
        unsafe { real(tmp_w.as_ptr(), dst_w.as_ptr(), flags) != 0 }
    } else {
        unsafe { w::MoveFileExW(tmp_w.as_ptr(), dst_w.as_ptr(), flags) != 0 }
    }
}

fn unique_tmp_sibling(dst: &Path) -> PathBuf {
    static COPY_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);
    let pid = unsafe { w::GetCurrentProcessId() };
    let seq = COPY_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = dst.as_os_str().to_os_string();
    tmp_os.push(format!(".{pid}.{seq}.tmp"));
    PathBuf::from(tmp_os)
}

/// Write `bytes` to `dst` atomically only if `dst` does not already exist
/// (create-only rename, no TOCTOU overwrite).
fn write_bytes_if_missing(dst: &Path, bytes: &[u8]) -> bool {
    let tmp = unique_tmp_sibling(dst);
    let write_ok = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.flush()
        })
        .is_ok();
    if !write_ok {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    let ok = move_file_ex_raw(&tmp, dst, w::MOVEFILE_WRITE_THROUGH);
    if !ok {
        let _ = std::fs::remove_file(&tmp);
    }
    ok
}

/// Copy via a process- and call-unique temp sibling then atomic rename
/// (`MoveFileExW`). When `replace` is false, the rename is create-only
/// (no `MOVEFILE_REPLACE_EXISTING`), eliminating TOCTOU overwrites when
/// planting files into version folders.
fn copy_atomic_impl(src: &Path, dst: &Path, replace: bool) -> bool {
    if !is_valid_copy_source(src) || same_path(src, dst) {
        return false;
    }
    let tmp = unique_tmp_sibling(dst);
    let copied = (|| -> std::io::Result<()> {
        let mut r = std::fs::File::open(src)?;
        let mut w_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        std::io::copy(&mut r, &mut w_file)?;
        w_file.flush()
    })();
    if copied.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    let flags = if replace {
        w::MOVEFILE_REPLACE_EXISTING | w::MOVEFILE_WRITE_THROUGH
    } else {
        w::MOVEFILE_WRITE_THROUGH
    };
    let ok = move_file_ex_raw(&tmp, dst, flags);
    if !ok {
        let _ = std::fs::remove_file(&tmp);
    }
    ok
}

#[cfg(test)]
fn copy_atomic(src: &Path, dst: &Path) -> bool {
    copy_atomic_impl(src, dst, true)
}

fn copy_if_missing(src: &Path, dst: &Path) -> bool {
    if dst.exists() {
        return false;
    }
    copy_atomic_impl(src, dst, false)
}

fn backup_copy_if_needed(src: &Path, dst: &Path) -> bool {
    if same_path(src, dst) || !backup_needs_refresh(src, dst) {
        return true;
    }
    copy_atomic_impl(src, dst, true)
}

/// Save this client family's carrier + config + packet into its own temp
/// backup (`%TEMP%\DroverBackup\<app|phoenix>\`). Family is determined by
/// the carrier/host (`current_client_kind`), not by the updater exe folder.
pub fn save_client_backup() {
    let kind = current_client_kind();
    let bdir = client_backup_dir(kind);
    if std::fs::create_dir_all(&bdir).is_err() {
        return;
    }
    let dll_name = if kind == "phoenix" {
        COREMSG_FILENAME
    } else {
        DLL_FILENAME
    };
    let mut dll_src: Option<PathBuf> = None;
    if let Some(cp) = CARRIER_PATH.get() {
        let matches = cp
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case(dll_name))
            .unwrap_or(false);
        if matches && cp.is_file() {
            dll_src = Some(cp.clone());
        }
    }
    if dll_src.is_none() {
        dll_src = find_family_newest(kind, dll_name);
    }
    if let Some(src) = dll_src {
        let _ = backup_copy_if_needed(&src, &bdir.join(dll_name));
    }
    for name in [OPTIONS_FILENAME, PACKET_FILENAME] {
        if let Some(src) = find_family_newest(kind, name) {
            let _ = backup_copy_if_needed(&src, &bdir.join(name));
        }
    }
}

/// Seed/refresh per-client temp backups from the newest existing version
/// folders of BOTH families, before an updater can delete old folders.
/// Refresh also updates a changed config/packet/carrier instead of keeping a
/// stale backup forever.
pub fn seed_client_backups() {
    if discord_base_dir().is_none() {
        return;
    }
    for kind in ["app", "phoenix"] {
        let carrier_name = if kind == "phoenix" {
            COREMSG_FILENAME
        } else {
            DLL_FILENAME
        };
        let sources = family_source_dirs(kind);
        let bdir = client_backup_dir(kind);
        if std::fs::create_dir_all(&bdir).is_err() {
            continue;
        }
        for name in [carrier_name, OPTIONS_FILENAME, PACKET_FILENAME] {
            let dst = bdir.join(name);
            if let Some(src) = newest_file_in_dirs(&sources, name) {
                let _ = backup_copy_if_needed(&src, &dst);
            }
        }
    }
}

/// Only main client/updater processes manage per-client backups: Electron
/// renderer/utility children (`--type=...`) and media/crash helpers skip the
/// filesystem work under the loader lock.
pub fn should_manage_backups(host_name: &str) -> bool {
    let lower = host_name.to_ascii_lowercase();
    if lower == "updater_bootstrap.exe"
        || lower == "updater_launcher.exe"
        || lower == "discord_orig.exe"
    {
        return true;
    }
    if !folders::is_discord_executable(&lower) {
        return false;
    }
    let cmdline = unsafe { w::wide_from_ptr(w::GetCommandLineW()) };
    !cmdline
        .split_whitespace()
        .any(|arg| arg.starts_with("--type="))
}

/// Plant missing carrier/config/packet files into target client folders.
/// Each target family is restored only from its own temp backup / own
/// sibling versions / same-family carrier folder (never the other client's
/// DLL), so Electron keeps its `version.dll` and Phoenix its
/// `CoreMessaging.dll` without any shared staging folder or script.
fn plant_into_targets(targets: &[PathBuf], log_tag: &str) -> bool {
    let mut any_planted = false;
    // Refresh per-client backups before planting so a config/packet edited
    // while only renderer/utility/media processes were running is not stale
    // when an updater moves a fresh version folder into place.
    seed_client_backups();

    for target in targets {
        if !folders::dir_has_discord_executable(target) {
            continue;
        }
        let Some(kind) = dir_client_kind(target) else {
            continue;
        };
        let is_phoenix = kind == "phoenix";
        let name = target
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let carrier_name = if is_phoenix {
            COREMSG_FILENAME
        } else {
            DLL_FILENAME
        };
        let src_carrier = find_plant_source(kind, carrier_name);
        let src_ini = find_plant_source(kind, OPTIONS_FILENAME);
        let src_packet = find_plant_source(kind, PACKET_FILENAME);

        let mut planted = false;
        let mut copy_missing = |src: &Option<PathBuf>, file: &str| {
            if let Some(src) = src {
                let dst = target.join(file);
                if copy_if_missing(src, &dst) {
                    planted = true;
                }
            }
        };

        copy_missing(&src_ini, OPTIONS_FILENAME);
        // Phoenix folder: CoreMessaging.dll carrier. version.dll is
        // deliberately not planted there (Phoenix does not sideload it).
        // Electron folder: version.dll carrier.
        copy_missing(&src_carrier, carrier_name);
        copy_missing(&src_packet, PACKET_FILENAME);
        for extra in drover_core::config::extra_filenames() {
            if extra == PACKET_FILENAME {
                continue;
            }
            let src = find_plant_source(kind, extra);
            copy_missing(&src, extra);
        }

        if planted {
            any_planted = true;
            if logging_on() {
                log_line(&format!(
                    "[copy][{log_tag}] planted into {} ({name})",
                    target.display()
                ));
            }
        }
    }
    any_planted
}

fn copy_files_to_sibling_app_dirs() {
    let Some(exe) = EXE_PATH.get() else { return };
    let targets = folders::sibling_app_dirs(exe);
    plant_into_targets(&targets, "proc");
}

/// Remote DLL injection via CreateRemoteThread + LoadLibraryW. Parity with
/// Delphi `Injector.InjectDllIntoProcess`. Used to load our carrier into
/// auxiliary Discord processes that do not statically import it
/// (discord_media.exe, updater_bootstrap.exe, updater_launcher.exe,
/// Discord_orig.exe).
unsafe fn inject_dll_into_process(h_process: *mut c_void, dll_path: &Path) -> bool {
    // Do not inject an x64 carrier using parent LoadLibraryW address into a
    // 32-bit WoW64 child process.
    let mut is_wow64: i32 = 0;
    if unsafe { w::IsWow64Process(h_process, &mut is_wow64) } != 0 && is_wow64 != 0 {
        if logging_on() {
            log_line("[inject] skipped: target process is WoW64 (32-bit)");
        }
        return false;
    }
    let dll_wide: Vec<u16> = dll_path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let alloc_size = dll_wide.len() * std::mem::size_of::<u16>();
    let remote_mem = unsafe {
        w::VirtualAllocEx(
            h_process,
            std::ptr::null_mut(),
            alloc_size,
            w::MEM_COMMIT | w::MEM_RESERVE,
            w::PAGE_READWRITE,
        )
    };
    if remote_mem.is_null() {
        if logging_on() {
            log_line("[inject] VirtualAllocEx failed");
        }
        return false;
    }
    let mut written: usize = 0;
    let ok = unsafe {
        w::WriteProcessMemory(
            h_process,
            remote_mem,
            dll_wide.as_ptr() as *const c_void,
            alloc_size,
            &mut written,
        )
    } != 0
        && written == alloc_size;
    if !ok {
        let _ = unsafe { w::VirtualFreeEx(h_process, remote_mem, 0, w::MEM_RELEASE) };
        if logging_on() {
            log_line("[inject] WriteProcessMemory failed");
        }
        return false;
    }
    let kernel32 = unsafe { w::GetModuleHandleW(w::wide_z("kernel32.dll").as_ptr()) };
    if kernel32.is_null() {
        let _ = unsafe { w::VirtualFreeEx(h_process, remote_mem, 0, w::MEM_RELEASE) };
        return false;
    }
    let load_lib = unsafe { w::GetProcAddress(kernel32, c"LoadLibraryW".as_ptr() as *const u8) };
    if load_lib.is_null() {
        let _ = unsafe { w::VirtualFreeEx(h_process, remote_mem, 0, w::MEM_RELEASE) };
        return false;
    }
    let mut thread_id: u32 = 0;
    // On x64 Windows `LoadLibraryW` returns a 64-bit HMODULE; note
    // `GetExitCodeThread` below truncates to the low 32 bits.
    type LoadLibraryFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
    let h_thread = unsafe {
        w::CreateRemoteThread(
            h_process,
            std::ptr::null_mut(),
            0,
            std::mem::transmute::<*mut c_void, LoadLibraryFn>(load_lib) as *mut c_void,
            remote_mem,
            0,
            &mut thread_id,
        )
    };
    if h_thread.is_null() {
        let _ = unsafe { w::VirtualFreeEx(h_process, remote_mem, 0, w::MEM_RELEASE) };
        if logging_on() {
            log_line("[inject] CreateRemoteThread failed");
        }
        return false;
    }
    let wait_res = unsafe { w::WaitForSingleObject(h_thread, 10000) };
    let mut remote_exit: u32 = 0;
    let got_exit = if wait_res == w::WAIT_OBJECT_0 {
        unsafe { w::GetExitCodeThread(h_thread, &mut remote_exit) != 0 }
    } else {
        false
    };
    let _ = unsafe { w::CloseHandle(h_thread) };
    if wait_res != w::WAIT_OBJECT_0 {
        // On timeout leave remote memory: the remote thread may still read it.
        if logging_on() {
            log_line(&format!("[inject] WaitForSingleObject={wait_res}"));
        }
        return false;
    }
    let _ = unsafe { w::VirtualFreeEx(h_process, remote_mem, 0, w::MEM_RELEASE) };
    if got_exit && remote_exit == 0 {
        if logging_on() {
            log_line("[inject] remote LoadLibraryW returned NULL");
        }
        return false;
    }
    if logging_on() {
        log_line("[inject] remote LoadLibraryW completed");
    }
    true
}

/// Whether a child executable should receive our carrier via remote injection.
fn is_injectable_child(base: &str) -> bool {
    let b = base.to_ascii_lowercase();
    b == "discord_media.exe"
        || b == "updater_bootstrap.exe"
        || b == "updater_launcher.exe"
        || b == "discord_orig.exe"
        || folders::is_discord_executable(base)
}

/// Plant our carrier + config into every `app-*` / `phoenix-*` sibling of the
/// folder that contains `path`. Used when the updater moves a new version
/// folder/file into place via `MoveFileExW` / `ReplaceFileW`.
pub fn plant_into_client_siblings_of(path: &Path) {
    // `path` may be the client folder itself or a file inside it.
    let client_dir = if path.is_dir() {
        path
    } else {
        match path.parent() {
            Some(p) => p,
            None => return,
        }
    };
    if !folders::is_client_host_dir(client_dir)
        || !folders::dir_has_discord_executable(client_dir)
    {
        return;
    }
    let Some(base) = client_dir.parent() else {
        return;
    };
    let targets = folders::app_dirs_in_base(base);
    plant_into_targets(&targets, "movefile");
}

