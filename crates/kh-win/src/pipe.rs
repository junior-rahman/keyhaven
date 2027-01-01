use crate::sid::current_user_sid;
use std::io;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::core::HSTRING;

pub const DEFAULT_PIPE_MAX_INSTANCES: usize = 16;

/// Creates a named pipe server instance whose DACL grants access ONLY to the current user's SID.
/// When `first_instance` is true, creation fails if a squatter already owns `pipe_name`.
pub fn create_user_only_pipe(pipe_name: &str, first_instance: bool) -> io::Result<NamedPipeServer> {
    create_user_only_pipe_with_max(pipe_name, first_instance, DEFAULT_PIPE_MAX_INSTANCES)
}

/// Creates a named pipe server instance pinned to `max_instances` slots so the owning server can
/// pre-allocate every instance slot and block same-user secondary `CreateNamedPipeW` hijackers.
pub fn create_user_only_pipe_with_max(
    pipe_name: &str,
    first_instance: bool,
    max_instances: usize,
) -> io::Result<NamedPipeServer> {
    let sid = current_user_sid().map_err(|e| io::Error::other(e.to_string()))?;
    // Protected DACL granting Generic All exclusively to the current user SID.
    let sddl = HSTRING::from(format!("D:P(A;;GA;;;{sid})"));
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl` is a valid NUL-terminated HSTRING and `sd` receives a LocalAlloc descriptor.
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&sddl, SDDL_REVISION_1, &mut sd, None) }
        .map_err(|e| io::Error::other(e.to_string()))?;

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance).reject_remote_clients(true).max_instances(max_instances.clamp(1, 254));
    // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` with an initialized `SECURITY_DESCRIPTOR`
    // that stays alive for the synchronous `CreateNamedPipeW` call inside `create_with_security_attributes_raw`.
    let created =
        unsafe { opts.create_with_security_attributes_raw(pipe_name, (&mut sa as *mut SECURITY_ATTRIBUTES).cast()) };

    // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW` and is freed once.
    let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    created
}
