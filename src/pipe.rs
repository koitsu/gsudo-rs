//! A one-connection named pipe between the normal gsudo-rs and its elevated helper.
//!
//! All I/O is overlapped so that every wait also watches the *other* process:
//! if it dies we fail fast instead of hanging forever.

use std::ptr::{null, null_mut};

use crate::error::Result;
use crate::{bail, err};
use windows_sys::Win32::Foundation::{
    GetLastError, BOOL, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FlushFileBuffers, ReadFile, WriteFile};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForMultipleObjects};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::win::{check, last_error, wide, win32_error, Handle};

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_BYTE_READMODE_BYTE_WAIT: u32 = 0;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
// Stops the pipe's creator from impersonating the (elevated) side that connects.
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

pub const PIPE_PREFIX: &str = r"\\.\pipe\gsudo-rs-";

pub struct Pipe {
    h: Handle,
    event: Handle,
}

fn new_event() -> Result<Handle> {
    // Manual-reset; overlapped calls reset it themselves when they start.
    Handle::new(unsafe { CreateEventW(null(), 1, 0, null()) }, "CreateEventW")
}

impl Pipe {
    /// Creates the pipe (the non-elevated side does this). Only one instance can
    /// ever exist under this name, and only local clients may connect.
    pub fn create(name: &str) -> Result<Pipe> {
        let n = wide(name);
        let h = unsafe {
            CreateNamedPipeW(
                n.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE_READMODE_BYTE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                null(),
            )
        };
        Ok(Pipe { h: Handle::new(h, "CreateNamedPipeW")?, event: new_event()? })
    }

    /// Opens an existing pipe (the elevated side does this).
    pub fn open(name: &str) -> Result<Pipe> {
        let n = wide(name);
        let h = unsafe {
            CreateFileW(
                n.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        Ok(Pipe { h: Handle::new(h, "CreateFileW(pipe)")?, event: new_event()? })
    }

    pub fn client_pid(&self) -> Result<u32> {
        let mut pid = 0;
        check(unsafe { GetNamedPipeClientProcessId(self.h.0, &mut pid) }, "GetNamedPipeClientProcessId")?;
        Ok(pid)
    }

    pub fn server_pid(&self) -> Result<u32> {
        let mut pid = 0;
        check(unsafe { GetNamedPipeServerProcessId(self.h.0, &mut pid) }, "GetNamedPipeServerProcessId")?;
        Ok(pid)
    }

    /// Waits for the other side to connect. `peer` is that process's handle.
    pub fn connect(&self, peer: HANDLE, timeout_ms: u32) -> Result<()> {
        self.overlapped("ConnectNamedPipe", peer, timeout_ms, |ov| unsafe {
            ConnectNamedPipe(self.h.0, ov)
        })?;
        Ok(())
    }

    pub fn write_all(&self, mut data: &[u8], peer: HANDLE, timeout_ms: u32) -> Result<()> {
        while !data.is_empty() {
            let n = self.overlapped("WriteFile(pipe)", peer, timeout_ms, |ov| unsafe {
                WriteFile(self.h.0, data.as_ptr(), data.len() as u32, null_mut(), ov)
            })?;
            if n == 0 {
                bail!("WriteFile(pipe): wrote 0 bytes");
            }
            data = &data[n as usize..];
        }
        Ok(())
    }

    pub fn read_exact(&self, buf: &mut [u8], peer: HANDLE, timeout_ms: u32) -> Result<()> {
        let mut off = 0;
        while off < buf.len() {
            let rest = &mut buf[off..];
            let n = self.overlapped("ReadFile(pipe)", peer, timeout_ms, |ov| unsafe {
                ReadFile(self.h.0, rest.as_mut_ptr(), rest.len() as u32, null_mut(), ov)
            })?;
            if n == 0 {
                bail!("ReadFile(pipe): the other side closed the pipe");
            }
            off += n as usize;
        }
        Ok(())
    }

    /// Blocks until the other side has read everything we wrote.
    pub fn flush(&self) -> Result<()> {
        check(unsafe { FlushFileBuffers(self.h.0) }, "FlushFileBuffers(pipe)")
    }

    /// Runs one overlapped operation to completion, giving up if `peer` exits
    /// or `timeout_ms` passes. Returns the number of bytes transferred.
    fn overlapped(
        &self,
        what: &str,
        peer: HANDLE,
        timeout_ms: u32,
        start: impl FnOnce(*mut OVERLAPPED) -> BOOL,
    ) -> Result<u32> {
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.event.0;

        if start(&mut ov) == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                return Ok(0); // client connected before we called ConnectNamedPipe
            }
            if err != ERROR_IO_PENDING {
                return Err(win32_error(what, err));
            }
            let handles = [self.event.0, peer];
            let r = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout_ms) };
            if r != WAIT_OBJECT_0 {
                // Cancel, then wait for the cancellation so `ov` isn't used after we return.
                unsafe {
                    CancelIoEx(self.h.0, &ov);
                    let mut n = 0;
                    GetOverlappedResult(self.h.0, &ov, &mut n, 1);
                }
                return Err(if r == WAIT_OBJECT_0 + 1 {
                    err!("{what}: the other gsudo-rs process exited")
                } else if r == WAIT_TIMEOUT {
                    err!("{what}: timed out")
                } else {
                    last_error(what)
                });
            }
        }
        let mut n = 0;
        check(unsafe { GetOverlappedResult(self.h.0, &ov, &mut n, 0) }, what)?;
        Ok(n)
    }
}
