use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{Error, PWSTR, Result};

/// Returns the current user's Windows SID string (e.g. `S-1-5-21-...`).
pub fn current_user_sid() -> Result<String> {
    // SAFETY: GetCurrentProcess returns a pseudo-handle that does not need to be closed.
    let process = unsafe { GetCurrentProcess() };
    let mut token = HANDLE::default();
    // SAFETY: `process` is the current process pseudo-handle and `token` is a live writable HANDLE.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token)? };

    let res = read_token_user_sid(token);
    // SAFETY: `token` was just opened by OpenProcessToken and is closed exactly once here.
    let _ = unsafe { CloseHandle(token) };
    res
}

/// Returns the per-user named pipe path `\\.\pipe\keyhaven-{SID}` per PLAN.md §7.
pub fn default_pipe_name() -> Result<String> {
    Ok(format!(r"\\.\pipe\keyhaven-{}", current_user_sid()?))
}

fn read_token_user_sid(token: HANDLE) -> Result<String> {
    let mut needed = 0u32;
    // SAFETY: First call queries required buffer size with a null output pointer and zero length.
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    if needed == 0 {
        return Err(Error::from_thread());
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` is allocated to `needed` bytes and remains live for the duration of the call.
    unsafe { GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), needed, &mut needed)? };

    // SAFETY: `GetTokenInformation(TokenUser)` initializes a `TOKEN_USER` at the start of `buf`,
    // and `buf` outlives the SID pointer passed to `ConvertSidToStringSidW`.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let mut raw_sid = PWSTR::null();
    // SAFETY: `sid` is a valid PSID inside `buf` and `raw_sid` receives a LocalAlloc string buffer.
    unsafe { ConvertSidToStringSidW(sid, &mut raw_sid)? };

    // SAFETY: `ConvertSidToStringSidW` succeeded and returned a NUL-terminated UTF-16 string.
    let converted = unsafe { raw_sid.to_string() }.map_err(|_| Error::from_thread());
    // SAFETY: `raw_sid` was allocated by `ConvertSidToStringSidW` and must be freed via `LocalFree`.
    let _ = unsafe { LocalFree(Some(HLOCAL(raw_sid.0.cast()))) };
    converted
}
