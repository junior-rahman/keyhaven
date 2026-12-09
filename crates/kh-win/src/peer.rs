// apps/desktop/src-tauri/src/peer.rs
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_DATA_UICONTEXT, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
    WTD_UI_NONE, WinVerifyTrust,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{PCWSTR, PWSTR, Result};

/// Who is really on the other end of a pipe connection: asked of Windows, not of the client.
pub struct Peer {
    pub pid: u32,
    pub exe: PathBuf,
    pub ancestors: Vec<PathBuf>, // parent, grandparent, ... for example chrome.exe or msedge.exe
    pub authenticode_valid: bool,
    pub ancestors_authenticode_valid: Vec<bool>,
}

/// Verifies the Windows Authenticode digital signature of `path` using `WinVerifyTrust`.
/// Uses cache-only URL checks and no UI so offline named-pipe acceptance never stalls.
pub fn verify_authenticode(path: &Path) -> bool {
    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide_path.is_empty() {
        return false;
    }
    wide_path.push(0);

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide_path.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &raw mut file_info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: PWSTR::null(),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };

    // SAFETY: `action_guid` and `trust_data` are valid mutable stack structs matching WinVerifyTrust's
    // contract; `file_info` and `wide_path` outlive both the VERIFY and CLOSE calls below.
    let status = unsafe { WinVerifyTrust(HWND::default(), &raw mut action_guid, (&raw mut trust_data).cast()) };

    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: Closes state handle populated by `WTD_STATEACTION_VERIFY` using the same live structs.
    let _ = unsafe { WinVerifyTrust(HWND::default(), &raw mut action_guid, (&raw mut trust_data).cast()) };

    status == 0
}

pub fn identify(pipe: HANDLE) -> Result<Peer> {
    let mut pid = 0u32;
    // SAFETY: `pipe` is a server-end pipe handle owned by the caller for the duration of this call, and
    // `pid` is a live, writable u32 that the function fills in.
    unsafe { GetNamedPipeClientProcessId(pipe, &mut pid)? };
    let exe = exe_path(pid)?;
    let ancestors = parent_chain(pid)?;
    let authenticode_valid = verify_authenticode(&exe);
    let ancestors_authenticode_valid = ancestors.iter().map(|p| verify_authenticode(p)).collect();
    Ok(Peer { pid, exe, ancestors, authenticode_valid, ancestors_authenticode_valid })
}

/// Identifies the process hosting the named pipe server from a client pipe handle.
pub fn identify_pipe_server(pipe: HANDLE) -> Result<Peer> {
    let mut pid = 0u32;
    // SAFETY: `pipe` is an open client-end pipe handle owned by the caller, and `pid` is a writable u32.
    unsafe { GetNamedPipeServerProcessId(pipe, &mut pid)? };
    let exe = exe_path(pid)?;
    let authenticode_valid = verify_authenticode(&exe);
    Ok(Peer { pid, exe, ancestors: Vec::new(), authenticode_valid, ancestors_authenticode_valid: Vec::new() })
}

/// Walks the process parent chain upward (up to 8 ancestors) using Toolhelp32.
/// Stops cleanly if any parent PID cannot be opened/queried so dead intermediate processes are never skipped.
pub fn parent_chain(pid: u32) -> Result<Vec<PathBuf>> {
    let parents = parent_map()?;
    let mut ancestors = Vec::new();
    let mut current = pid;
    while let Some(&(_, parent)) = parents.iter().find(|(child, _)| *child == current) {
        if parent == 0 || ancestors.len() >= 8 {
            break;
        }
        let Ok(path) = exe_path(parent) else {
            break;
        };
        ancestors.push(path);
        current = parent;
    }
    Ok(ancestors)
}

fn exe_path(pid: u32) -> Result<PathBuf> {
    // SAFETY: plain FFI call with no pointer arguments; failure (for example, the process has exited) is an Err.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)? };
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `process` was just opened with PROCESS_QUERY_LIMITED_INFORMATION, which this call requires.
    // `buf` is a writable buffer of `len` UTF-16 units; on success Windows sets `len` to the number written
    // (never more than the buffer size), so the slice below stays in bounds.
    let named = unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) };
    // SAFETY: `process` is a handle we own, closed exactly once and not used afterwards.
    unsafe { CloseHandle(process)? };
    named?;
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
}

fn parent_map() -> Result<Vec<(u32, u32)>> {
    // SAFETY: plain FFI call with no pointer arguments; failure is an Err.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)? };
    let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    let mut pairs = Vec::new();
    // SAFETY: `snapshot` is a live Toolhelp32 snapshot handle, and `entry` is a writable PROCESSENTRY32W whose
    // dwSize is set to its own size, as both functions require.
    if unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok() {
        loop {
            pairs.push((entry.th32ProcessID, entry.th32ParentProcessID));
            // SAFETY: same handle and buffer as above, still valid.
            if unsafe { Process32NextW(snapshot, &mut entry) }.is_err() {
                break;
            }
        }
    }
    // SAFETY: `snapshot` is a handle we own, closed exactly once and not used afterwards.
    unsafe { CloseHandle(snapshot)? };
    Ok(pairs)
}
