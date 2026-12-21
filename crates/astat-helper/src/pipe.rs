use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::protocol::{
    parse_request_line, serialize_response, HelperRequest, HelperResponse, MAX_FRAME_BYTES,
    PIPE_NAME,
};

/// Validates a Windows SID string (`S-1-<authority>-<subauth>...`) before embedding into SDDL.
pub fn is_valid_sid(sid: &str) -> bool {
    let parts: Vec<&str> = sid.split('-').collect();
    if parts.len() < 4 {
        return false;
    }
    if parts[0] != "S" || parts[1] != "1" {
        return false;
    }
    parts[2..]
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 12 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Builds the strict Named Pipe SDDL DACL string:
/// - `SY` (LocalSystem): Generic All
/// - `BA` (Built-in Administrators): Generic All
/// - `<user_sid>` (optional authorized interactive user): Generic Read + Generic Write
pub fn build_pipe_sddl(user_sid: Option<&str>) -> Result<String, String> {
    match user_sid.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sid) => {
            if !is_valid_sid(sid) {
                return Err(format!("invalid Windows user SID format: {sid}"));
            }
            Ok(format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"))
        }
        None => Ok("D:(A;;GA;;;SY)(A;;GA;;;BA)".to_string()),
    }
}

/// Runs the blocking single-client-at-a-time Named Pipe server until `shutdown` is set.
pub fn run_pipe_server<F>(
    user_sid: Option<&str>,
    shutdown: Arc<AtomicBool>,
    handler: F,
) -> Result<(), String>
where
    F: Fn(HelperRequest) -> HelperResponse + Send + Sync + 'static,
{
    let sddl = build_pipe_sddl(user_sid)?;
    #[cfg(windows)]
    {
        imp::run_server(&sddl, shutdown, handler)
    }
    #[cfg(not(windows))]
    {
        let _ = (sddl, shutdown, handler);
        Err("Named Pipe server is only supported on Windows".to_string())
    }
}

/// Sends a single dummy connection to unblock `ConnectNamedPipe` during graceful shutdown.
pub fn wake_pipe_listener() {
    #[cfg(windows)]
    {
        imp::wake_listener();
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_MORE_DATA, ERROR_NO_DATA,
        ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL,
        FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    const SDDL_REVISION_1: u32 = 1;

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SecurityDescriptorGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    fn create_pipe_instance(
        sddl_wide: &[u16],
        pipe_name_wide: &[u16],
        first_instance: bool,
    ) -> Result<OwnedHandle, String> {
        unsafe {
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            );
            if ok == 0 || sd.is_null() {
                return Err(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                    GetLastError()
                ));
            }
            let _sd_guard = SecurityDescriptorGuard(sd);

            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };

            let mut open_mode = PIPE_ACCESS_DUPLEX;
            if first_instance {
                open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
            }
            let pipe_mode =
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

            let handle = CreateNamedPipeW(
                pipe_name_wide.as_ptr(),
                open_mode,
                pipe_mode,
                1, // single active instance to avoid concurrent conflicting WFP/process ops
                MAX_FRAME_BYTES as u32,
                MAX_FRAME_BYTES as u32,
                0,
                &mut sa,
            );
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                return Err(format!("CreateNamedPipeW failed: {}", GetLastError()));
            }
            Ok(OwnedHandle(handle))
        }
    }

    fn write_all_pipe(handle: HANDLE, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            let mut written: u32 = 0;
            let chunk = bytes.len().min(u32::MAX as usize) as u32;
            let ok = unsafe { WriteFile(handle, bytes.as_ptr(), chunk, &mut written, null_mut()) };
            if ok == 0 || written == 0 {
                return false;
            }
            bytes = &bytes[written as usize..];
        }
        true
    }

    /// Reads newline-delimited frames bounded to `MAX_FRAME_BYTES` from a connected client.
    fn serve_client<F>(handle: HANDLE, shutdown: &AtomicBool, handler: &F)
    where
        F: Fn(HelperRequest) -> HelperResponse,
    {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];

        loop {
            if shutdown.load(Ordering::SeqCst) {
                break;
            }

            let mut read_bytes: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    handle,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut read_bytes,
                    null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_MORE_DATA && read_bytes > 0 {
                    // Continue appending partial message data.
                } else if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                    break;
                } else {
                    break;
                }
            }
            if read_bytes == 0 {
                break;
            }

            buf.extend_from_slice(&chunk[..read_bytes as usize]);

            // Drain all complete newline-delimited frames in buffer.
            while let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = buf.drain(..=nl_pos).collect();
                let payload = &line[..line.len().saturating_sub(1)];
                if payload.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                let resp = match parse_request_line(payload) {
                    Ok(req) => handler(req),
                    Err(e) => HelperResponse::err(0, e),
                };
                let wire = serialize_response(&resp);
                if !write_all_pipe(handle, &wire) {
                    return;
                }
                unsafe {
                    FlushFileBuffers(handle);
                }
                if shutdown.load(Ordering::SeqCst) {
                    return;
                }
            }

            if buf.len() > MAX_FRAME_BYTES {
                let resp = HelperResponse::err(
                    0,
                    format!("frame exceeds maximum size of {MAX_FRAME_BYTES} bytes"),
                );
                let _ = write_all_pipe(handle, &serialize_response(&resp));
                return;
            }
        }
    }

    pub fn run_server<F>(sddl: &str, shutdown: Arc<AtomicBool>, handler: F) -> Result<(), String>
    where
        F: Fn(HelperRequest) -> HelperResponse + Send + Sync + 'static,
    {
        let sddl_wide = to_wide(sddl);
        let pipe_name_wide = to_wide(PIPE_NAME);

        // Create a single persistent instance with FILE_FLAG_FIRST_PIPE_INSTANCE so no
        // unprivileged process can squat \\.\pipe\astat-helper before us.
        let pipe = create_pipe_instance(&sddl_wide, &pipe_name_wide, true)?;

        while !shutdown.load(Ordering::SeqCst) {
            let connected = unsafe { ConnectNamedPipe(pipe.0, null_mut()) };
            if connected == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_PIPE_CONNECTED {
                    if shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    continue;
                }
            }

            if shutdown.load(Ordering::SeqCst) {
                unsafe {
                    DisconnectNamedPipe(pipe.0);
                }
                break;
            }

            serve_client(pipe.0, &shutdown, &handler);

            unsafe {
                FlushFileBuffers(pipe.0);
                DisconnectNamedPipe(pipe.0);
            }
        }

        Ok(())
    }

    pub fn wake_listener() {
        let name = to_wide(PIPE_NAME);
        unsafe {
            let h = CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            );
            if h != INVALID_HANDLE_VALUE && !h.is_null() {
                CloseHandle(h);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_sddl_and_sids() {
        assert!(is_valid_sid("S-1-5-21-123456789-987654321-111222333-1001"));
        assert!(!is_valid_sid("S-1-5-21-1001);(A;;GA;;;WD)"));
        assert!(!is_valid_sid("WD"));
        assert!(!is_valid_sid(""));

        assert_eq!(
            build_pipe_sddl(Some("S-1-5-21-100-200-300-1001")).unwrap(),
            "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-21-100-200-300-1001)"
        );
        assert_eq!(
            build_pipe_sddl(None).unwrap(),
            "D:(A;;GA;;;SY)(A;;GA;;;BA)"
        );
        assert!(build_pipe_sddl(Some("evil")).is_err());
    }
}
