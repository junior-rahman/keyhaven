use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::core::{Error, HSTRING, Result};
use zeroize::Zeroizing;

const CF_UNICODETEXT: u32 = 13;

struct ClipboardGuard;

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        // SAFETY: ClipboardGuard is constructed only after a successful `OpenClipboard`.
        let _ = unsafe { CloseClipboard() };
    }
}

/// Copies a secret to the Windows clipboard while excluding it from clipboard history,
/// cloud clipboard sync, and clipboard monitor processing (PLAN.md §7 / DECISIONS #11).
pub fn copy_secret_excluded(secret: &str) -> Result<()> {
    // SAFETY: Passing None associates the open clipboard with the current task.
    unsafe { OpenClipboard(None)? };
    let _guard = ClipboardGuard;
    // SAFETY: Clipboard is currently open by this thread.
    unsafe { EmptyClipboard()? };

    let utf16: Zeroizing<Vec<u16>> = Zeroizing::new(secret.encode_utf16().chain(std::iter::once(0)).collect());
    let utf16_bytes: Zeroizing<Vec<u8>> = Zeroizing::new(utf16.iter().flat_map(|u| u.to_le_bytes()).collect());
    set_format_bytes(CF_UNICODETEXT, &utf16_bytes)?;

    let zero_dword = 0u32.to_le_bytes();
    for format_name in
        ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"]
    {
        let hname = HSTRING::from(format_name);
        // SAFETY: `hname` is a valid NUL-terminated UTF-16 string.
        let fmt = unsafe { RegisterClipboardFormatW(&hname) };
        if fmt == 0 {
            return Err(Error::from_thread());
        }
        set_format_bytes(fmt, &zero_dword)?;
    }

    Ok(())
}

/// Clears the clipboard only if its current `CF_UNICODETEXT` content still matches `expected`.
pub fn clear_if_matches(expected: &str) -> Result<bool> {
    // SAFETY: Passing None associates the open clipboard with the current task.
    unsafe { OpenClipboard(None)? };
    let _guard = ClipboardGuard;

    // SAFETY: Clipboard is open by this thread.
    let Ok(handle) = (unsafe { GetClipboardData(CF_UNICODETEXT) }) else {
        return Ok(false);
    };
    let hglobal = HGLOBAL(handle.0);
    // SAFETY: `hglobal` is a valid clipboard global memory handle for `CF_UNICODETEXT`.
    let ptr = unsafe { GlobalLock(hglobal) }.cast::<u16>();
    if ptr.is_null() {
        return Ok(false);
    }

    let mut len = 0usize;
    // SAFETY: `CF_UNICODETEXT` data is NUL-terminated UTF-16; scan until NUL (capped at 1 MiB).
    unsafe {
        while len < 524_288 && *ptr.add(len) != 0 {
            len += 1;
        }
    }
    // SAFETY: `ptr` is valid for `len` u16 elements while locked.
    let current = Zeroizing::new(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) }));
    // SAFETY: Matching unlock for the successful `GlobalLock` above.
    let _ = unsafe { GlobalUnlock(hglobal) };

    if current.as_str() == expected {
        // SAFETY: Clipboard is still open by this thread.
        unsafe { EmptyClipboard()? };
        Ok(true)
    } else {
        Ok(false)
    }
}

fn set_format_bytes(format: u32, bytes: &[u8]) -> Result<()> {
    // SAFETY: Allocates moveable global memory of `bytes.len()` bytes.
    let hglobal = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len())? };
    // SAFETY: `hglobal` was just allocated by `GlobalAlloc`.
    let ptr = unsafe { GlobalLock(hglobal) }.cast::<u8>();
    if ptr.is_null() {
        // SAFETY: Allocation failed to lock; free owned `hglobal`.
        let _ = unsafe { GlobalFree(Some(hglobal)) };
        return Err(Error::from_thread());
    }
    // SAFETY: `ptr` points to `bytes.len()` writable bytes inside the locked global block.
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len()) };
    // SAFETY: Matching unlock for `GlobalLock`.
    let _ = unsafe { GlobalUnlock(hglobal) };

    // SAFETY: Clipboard is open; on success Windows takes ownership of `hglobal`.
    let res = unsafe { SetClipboardData(format, Some(HANDLE(hglobal.0))) };
    if let Err(err) = res {
        // SAFETY: `SetClipboardData` failed, so ownership remains with us and we must free `hglobal`.
        let _ = unsafe { GlobalFree(Some(hglobal)) };
        return Err(err);
    }
    Ok(())
}
