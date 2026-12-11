//! Minimal raw Win32/Winsock FFI. Deliberately dependency-free: every
//! signature here is trivially auditable and matches the MSVC headers
//! for x86-64 Windows.

#![allow(non_snake_case)]

use std::ffi::c_void;

pub type SOCKET = usize;
pub const INVALID_SOCKET: usize = usize::MAX;
pub const SOCKET_ERROR: i32 = -1;
pub const WSAEWOULDBLOCK: i32 = 10035;
pub const WSAECONNREFUSED: i32 = 10061;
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
    pub fn GetCurrentProcessId() -> u32;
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

pub fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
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
        let mut buf = vec![0u16; 260];
        let written = GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32);
        if written == 0 {
            return std::ptr::null_mut();
        }
        buf.truncate(written as usize);
        let path = format!("{}\\{}", String::from_utf16_lossy(&buf), name);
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

/// `select()` readability probe with a timeout, for the SOCKS5 handshake.
pub fn socket_readable(socket: SOCKET, timeout_sec: i32) -> bool {
    let mut set = FdSet::default();
    set.count = 1;
    set.sockets[0] = socket;
    let tv = TimeVal {
        sec: timeout_sec,
        usec: 0,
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

/// `select()` writability probe with a timeout (send-side WouldBlock retry).
pub fn socket_writable(socket: SOCKET, timeout_sec: i32) -> bool {
    let mut set = FdSet::default();
    set.count = 1;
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
