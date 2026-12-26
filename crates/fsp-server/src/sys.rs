// SPDX-License-Identifier: MPL-2.0

//! Safe wrappers for the system calls through the Plane 9 libc.

use std::ffi::{CStr, c_char, c_void};
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::Channel;

const RFPROC: u32 = 1;
const RFFD: u32 = 2;
const RFNOWAIT: u32 = 8;
const RFNOTEG: u32 = 32;

unsafe extern "C" {
    fn __deffsp(name: *const c_char) -> i64;
    fn __create_attachment(
        path: *const c_char,
        provider: *const c_char,
        args: *const c_char,
    ) -> i64;
    fn __rfork(flags: u32, stack: *mut c_void) -> i64;
    fn close(fd: i32) -> i32;
}

/// These calls return `-errno`.
fn check(result: i64) -> io::Result<i64> {
    match result {
        0.. => Ok(result),
        _ => Err(io::Error::from_raw_os_error(-result as i32)),
    }
}

/// A defined provider type. Dropping it undefines the type.
#[derive(Debug)]
pub struct Provider(File);

impl Provider {
    /// Defines the provider type `name`. Fails with `AlreadyExists` if someone serves it.
    pub fn define(name: &CStr) -> io::Result<Self> {
        // SAFETY: `name` is NUL-terminated.
        let fd = check(unsafe { __deffsp(name.as_ptr()) })?;
        // SAFETY: the descriptor is new and nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        Ok(Provider(File::from(fd)))
    }
}

impl AsRawFd for Provider {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl Channel for Provider {
    type Error = io::Error;

    fn receive(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.0.read(buf) {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                result => return result,
            }
        }
    }

    fn send(&mut self, reply: &[u8]) -> io::Result<()> {
        self.0.write_all(reply)
    }
}

/// Attaches the provider type `name` at `path`, unless something is there already.
pub fn mount(path: &CStr, name: &CStr) -> io::Result<()> {
    // SAFETY: the strings are NUL-terminated.
    let result = unsafe { __create_attachment(path.as_ptr(), name.as_ptr(), c"".as_ptr()) };
    match check(result) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    }
}

/// Forks a process that outlives the caller and ignores its notes. Returns true in the child.
pub fn fork_detached() -> io::Result<bool> {
    // SAFETY: without RFMEM the child has its own copy of the memory.
    let pid = unsafe { __rfork(RFPROC | RFFD | RFNOWAIT | RFNOTEG, std::ptr::null_mut()) };
    Ok(check(pid)? == 0)
}

/// Closes standard input and output, so a server does not hold the pipes of its caller.
///
/// Call it after [`Provider::define`], so the channel does not take their place.
pub fn close_standard_streams() {
    for fd in 0..=1 {
        // SAFETY: closing a descriptor cannot break memory safety here.
        unsafe { close(fd) };
    }
}
