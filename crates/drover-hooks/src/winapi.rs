//! Minimal raw Win32/Winsock FFI. Deliberately dependency-free: every
//! signature here is trivially auditable and matches the MSVC headers
//! for x86-64 Windows.

#![allow(non_snake_case)]

use std::ffi::c_void;

pub type SOCKET = usize;
pub const INVALID_SOCKET: usize = usize::MAX;
pub const SOCKET_ERROR: i32 = -1;
pub const WSAEWOULDBLOCK: i32 = 10035;
pub const WSA_IO_PENDING: i32 = 997;
pub const WSAECONNREFUSED: i32 = 10061;
pub const WSAECONNABORTED: i32 = 10053;
pub const WSAENETUNREACH: i32 = 10051;
pub const FIONBIO: u32 = 0x8004_667E;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 23;
pub const FD_SET_SIZE: usize = 64;

pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;

#[repr(C)]
pub struct WSABUF {
    pub len: u32,
    pub buf: *mut u8,
}

#[repr(C)]
pub struct WSAMSG {
    pub name: *mut u8,
    pub name_len: u32,
    pub buffers: *mut WSABUF,
    pub buffer_count: u32,
    pub control: WSABUF,
    pub flags: u32,
}

#[repr(C)]
struct FdSet {
    count: u32,
    sockets: [usize; FD_SET_SIZE],
}

impl Default for FdSet {
    fn default() -> Self {
        FdSet {
            count: 0,
            sockets: [0; FD_SET_SIZE],
        }
    }
}

#[repr(C)]
pub struct TimeVal {
    sec: i32,
    usec: i32,
}

extern "system" {
    pub fn GetModuleFileNameW(module: *mut c_void, buffer: *mut u16, size: u32) -> u32;
    pub fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut *mut c_void) -> i32;
    pub fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    pub fn LoadLibraryW(filename: *const u16) -> *mut c_void;
    pub fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    pub fn GetCommandLineW() -> *mut u16;
    pub fn CreateMutexW(
        attributes: *mut c_void,
        initial_owner: i32,
        name: *const u16,
    ) -> *mut c_void;
    pub fn GetLastError() -> u32;
    pub fn SetLastError(code: u32);
    pub fn Sleep(milliseconds: u32);
    pub fn SleepEx(milliseconds: u32, alertable: i32) -> u32;
    pub fn GetCurrentProcessId() -> u32;
    pub fn GetCurrentThread() -> *mut c_void;
    pub fn SetEvent(event: *mut c_void) -> i32;
    pub fn QueueUserAPC(
        pfn_apc: unsafe extern "system" fn(usize),
        thread: *mut c_void,
        data: usize,
    ) -> u32;
    pub fn ioctlsocket(socket: usize, command: u32, argument: *mut u32) -> i32;
    pub fn WSAGetLastError() -> i32;
    pub fn WSASetLastError(error: i32);
    pub fn getpeername(socket: usize, address: *mut u8, address_len: *mut i32) -> i32;
    pub fn select(
        ignored: i32,
        readfds: *mut c_void,
        writefds: *mut c_void,
        exceptfds: *mut c_void,
        timeout: *const TimeVal,
    ) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> *mut c_void;
    pub fn OpenServiceW(manager: *mut c_void, service_name: *const u16, access: u32)
        -> *mut c_void;
    pub fn StartServiceW(service: *mut c_void, num_args: u32, args: *const *const u16) -> i32;
    pub fn CloseServiceHandle(handle: *mut c_void) -> i32;
}

pub const SC_MANAGER_CONNECT: u32 = 0x0001;
pub const SERVICE_START: u32 = 0x0010;
pub const SERVICE_QUERY_STATUS: u32 = 0x0004;

pub fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub const GET_MODULE_HANDLE_EX_FLAG_PIN: u32 = 0x0000_0001;
pub const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;

/// Pin this module for the process lifetime.
///
/// The Phoenix carrier is loaded with `LoadLibraryW`, so its owner may call
/// `FreeLibrary`; the MinHook detours installed by `install()` live in
/// `ws2_32`/`kernel32` and would then jump into unmapped memory. Pinning makes
/// the unload a no-op. `module` is the HMODULE from DllMain; with
/// FROM_ADDRESS it is also the module-identifying address.
pub fn pin_self_module(module: *mut c_void) {
    if module.is_null() {
        return;
    }
    let mut pinned: *mut c_void = std::ptr::null_mut();
    unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            module as *const u16,
            &mut pinned,
        );
    }
}

pub fn wide_from_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        String::from_utf16_lossy(slice)
    }
}

pub fn module_path(module: *mut c_void) -> Option<std::path::PathBuf> {
    let mut size = 1024usize;
    loop {
        let mut buf = vec![0u16; size];
        let written = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) };
        if written == 0 {
            return None;
        }
        if (written as usize) < size {
            buf.truncate(written as usize);
            return Some(std::path::PathBuf::from(String::from_utf16_lossy(&buf)));
        }
        // Buffer was full: the path may have been truncated, grow and retry.
        size *= 2;
        if size > 32768 {
            return None;
        }
    }
}

/// Load a system DLL by absolute path inside System32 (never resolves to
/// ourselves through the application directory search order).
pub fn load_system_dll(name: &str) -> *mut c_void {
    unsafe {
        let mut size = 260usize;
        let sys_dir = loop {
            let mut buf = vec![0u16; size];
            let written = GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32);
            if written == 0 {
                return std::ptr::null_mut();
            }
            if (written as usize) < size {
                buf.truncate(written as usize);
                break String::from_utf16_lossy(&buf);
            }
            size = (written as usize).saturating_add(1).max(size * 2);
            if size > 32768 {
                return std::ptr::null_mut();
            }
        };
        let path = format!("{sys_dir}\\{name}");
        LoadLibraryW(wide_z(&path).as_ptr())
    }
}

pub fn load_library(name: &str) -> *mut c_void {
    unsafe { LoadLibraryW(wide_z(name).as_ptr()) }
}

pub fn proc_address(module: *mut c_void, name: &str) -> *mut c_void {
    if module.is_null() {
        return std::ptr::null_mut();
    }
    let mut bytes = name.as_bytes().to_vec();
    bytes.push(0);
    unsafe { GetProcAddress(module, bytes.as_ptr()) }
}

/// Start an already-installed demand-start Windows service. Returns the
/// Win32 error from the last attempt; `ERROR_SERVICE_ALREADY_RUNNING`
/// (1056) is treated as success by the caller.
pub fn start_service(name: &str) -> Result<(), u32> {
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(GetLastError());
        }
        let service = OpenServiceW(
            manager,
            wide_z(name).as_ptr(),
            SERVICE_START | SERVICE_QUERY_STATUS,
        );
        if service.is_null() {
            let err = GetLastError();
            CloseServiceHandle(manager);
            return Err(err);
        }
        let ok = StartServiceW(service, 0, std::ptr::null());
        let err = GetLastError();
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        if ok != 0 {
            Ok(())
        } else {
            Err(err)
        }
    }
}

/// `select()` readability probe with a millisecond timeout.
pub fn socket_readable_ms(socket: SOCKET, timeout_ms: u32) -> bool {
    let mut set = FdSet {
        count: 1,
        ..Default::default()
    };
    set.sockets[0] = socket;
    let tv = TimeVal {
        sec: (timeout_ms / 1000) as i32,
        usec: ((timeout_ms % 1000) * 1000) as i32,
    };
    unsafe {
        let ready = select(
            0,
            &mut set as *mut _ as *mut c_void,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &tv,
        );
        ready >= 1 && set.count >= 1 && set.sockets[0] == socket
    }
}

/// `select()` readability probe with a timeout, for the SOCKS5 handshake.
pub fn socket_readable(socket: SOCKET, timeout_sec: i32) -> bool {
    socket_readable_ms(socket, timeout_sec.max(0) as u32 * 1000)
}

/// `select()` writability probe with a timeout (send-side WouldBlock retry).
pub fn socket_writable(socket: SOCKET, timeout_sec: i32) -> bool {
    let mut set = FdSet {
        count: 1,
        ..Default::default()
    };
    set.sockets[0] = socket;
    let tv = TimeVal {
        sec: timeout_sec,
        usec: 0,
    };
    unsafe {
        let ready = select(
            0,
            std::ptr::null_mut(),
            &mut set as *mut _ as *mut c_void,
            std::ptr::null_mut(),
            &tv,
        );
        ready >= 1 && set.count >= 1 && set.sockets[0] == socket
    }
}

// ---------------------------------------------------------------------------
// Remote DLL injection (CreateRemoteThread + LoadLibraryW), used by the
// CreateProcessW hook to plant the carrier into auxiliary Discord processes
// (discord_media.exe, updater_bootstrap.exe, updater_launcher.exe, Phoenix
// Discord.exe) that do not statically import our carrier.
// ---------------------------------------------------------------------------

pub const MEM_COMMIT: u32 = 0x0000_1000;
pub const MEM_RESERVE: u32 = 0x0000_2000;
pub const MEM_RELEASE: u32 = 0x0000_8000;
pub const PAGE_READWRITE: u32 = 0x04;
pub const CREATE_SUSPENDED: u32 = 0x0000_0004;
pub const WAIT_OBJECT_0: u32 = 0x0000_0000;
pub const INFINITE: u32 = 0xFFFF_FFFF;

extern "system" {
    pub fn VirtualAllocEx(
        process: *mut c_void,
        address: *mut c_void,
        size: usize,
        alloc_type: u32,
        protect: u32,
    ) -> *mut c_void;
    pub fn VirtualFreeEx(
        process: *mut c_void,
        address: *mut c_void,
        size: usize,
        free_type: u32,
    ) -> i32;
    pub fn WriteProcessMemory(
        process: *mut c_void,
        base_address: *mut c_void,
        buffer: *const c_void,
        size: usize,
        written: *mut usize,
    ) -> i32;
    pub fn CreateRemoteThread(
        process: *mut c_void,
        attributes: *mut c_void,
        stack_size: usize,
        start_address: *mut c_void,
        parameter: *mut c_void,
        creation_flags: u32,
        thread_id: *mut u32,
    ) -> *mut c_void;
    pub fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    pub fn CloseHandle(handle: *mut c_void) -> i32;
    pub fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    pub fn ResumeThread(thread: *mut c_void) -> u32;
    pub fn TerminateProcess(process: *mut c_void, exit_code: u32) -> i32;
    pub fn GetExitCodeProcess(process: *mut c_void, exit_code: *mut u32) -> i32;
    pub fn GetExitCodeThread(thread: *mut c_void, exit_code: *mut u32) -> i32;
    pub fn IsWow64Process(process: *mut c_void, wow64: *mut i32) -> i32;
    pub fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    pub fn ReplaceFileW(
        existing: *const u16,
        replacement: *const u16,
        backup: *const u16,
        flags: u32,
        reserved: *mut c_void,
        reserved2: *mut c_void,
    ) -> i32;
    pub fn QueryFullProcessImageNameW(
        process: *mut c_void,
        flags: u32,
        buffer: *mut u16,
        size: *mut u32,
    ) -> i32;
}

pub const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
pub const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[repr(C)]
pub struct PROCESS_INFORMATION {
    pub h_process: *mut c_void,
    pub h_thread: *mut c_void,
    pub process_id: u32,
    pub thread_id: u32,
}

extern "system" {
    pub fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
}

#[link(name = "ntdll")]
extern "system" {
    pub fn NtQueryKey(
        key: *mut c_void,
        info_class: i32,
        info: *mut c_void,
        length: u32,
        result_len: *mut u32,
    ) -> i32;
}

pub const GMEM_FIXED: u32 = 0x0000;
pub const ERROR_MORE_DATA: i32 = 234;
pub const ERROR_INVALID_PARAMETER: i32 = 87;
