use crate::peer::{PeerAllowlist, PeerInfo};
use crate::protocol::{
    HelloFinishParams, HelloFinishResult, HelloStartParams, HelloStartResult, MAX_FRAME_BYTES, RpcError, RpcRequest,
    RpcResponse, read_bounded_line,
};
use crate::runtime::CoreRuntime;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kh_core::approvals::{Presence, Prompt};
use kh_core::handshake::{client_proof_ok, core_proof};
use std::io;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

const PREAUTH_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub enum IpcEndpoint {
    #[cfg(unix)]
    Unix(PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
}

impl IpcEndpoint {
    #[cfg(unix)]
    pub fn unix(path: PathBuf) -> Self {
        Self::Unix(path)
    }

    #[cfg(unix)]
    pub fn unix_path(&self) -> Option<&Path> {
        match self {
            Self::Unix(p) => Some(p),
        }
    }

    #[cfg(windows)]
    pub fn named_pipe(name: impl Into<String>) -> Self {
        Self::NamedPipe(name.into())
    }

    #[cfg(windows)]
    pub fn pipe_name(&self) -> &str {
        match self {
            Self::NamedPipe(s) => s,
        }
    }
}

pub struct IpcServer<U: Prompt, P: Presence> {
    endpoint: IpcEndpoint,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(windows)]
    first_server: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
    #[cfg(windows)]
    extra_servers: Vec<tokio::net::windows::named_pipe::NamedPipeServer>,
    allowlist: PeerAllowlist,
    runtime: Arc<CoreRuntime<U, P>>,
}

impl<U: Prompt + 'static, P: Presence + 'static> IpcServer<U, P> {
    pub fn bind(endpoint: IpcEndpoint, allowlist: PeerAllowlist, runtime: Arc<CoreRuntime<U, P>>) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let path = match &endpoint {
                IpcEndpoint::Unix(p) => p.clone(),
            };
            if path.exists() {
                // Refuse to steal or unlink a live squatter's socket.
                if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                    return Err(io::Error::new(io::ErrorKind::AddrInUse, "pipe endpoint already in use"));
                }
                std::fs::remove_file(&path)?;
            }
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let listener = tokio::net::UnixListener::bind(&path)?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self { endpoint, listener, allowlist, runtime })
        }

        #[cfg(windows)]
        {
            let mut pool = Vec::with_capacity(kh_win::pipe::DEFAULT_PIPE_MAX_INSTANCES);
            let first = kh_win::pipe::create_user_only_pipe(endpoint.pipe_name(), true)?;
            pool.push(first);
            for _ in 1..kh_win::pipe::DEFAULT_PIPE_MAX_INSTANCES {
                pool.push(kh_win::pipe::create_user_only_pipe(endpoint.pipe_name(), false)?);
            }
            let first_server = pool.drain(..1).next();
            Ok(Self { endpoint, first_server, extra_servers: pool, allowlist, runtime })
        }
    }

    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    #[cfg_attr(unix, allow(unused_mut))]
    pub async fn serve(mut self) -> io::Result<()> {
        #[cfg(unix)]
        {
            loop {
                let (stream, _) = self.listener.accept().await?;
                let peer = match crate::peer::identify_unix_peer(&stream) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                if !self.allowlist.is_connected_peer_allowed(&peer) {
                    continue;
                }
                let allowlist = self.allowlist.clone();
                let runtime = self.runtime.clone();
                tokio::spawn(async move {
                    let (r, w) = stream.into_split();
                    let _ = handle_connection(r, w, peer, allowlist, runtime).await;
                });
            }
        }

        #[cfg(windows)]
        {
            let (tx, mut rx) = tokio::sync::mpsc::channel(kh_win::pipe::DEFAULT_PIPE_MAX_INSTANCES);
            if let Some(s) = self.first_server.take() {
                let _ = tx.try_send(s);
            }
            for s in self.extra_servers.drain(..) {
                let _ = tx.try_send(s);
            }
            while let Some(server) = rx.recv().await {
                if server.connect().await.is_err() {
                    let _ = server.disconnect();
                    let _ = tx.try_send(server);
                    continue;
                }
                let peer = match crate::peer::identify_windows_peer(&server) {
                    Ok(p) => p,
                    Err(_) => {
                        let _ = server.disconnect();
                        let _ = tx.try_send(server);
                        continue;
                    }
                };
                if !self.allowlist.is_connected_peer_allowed(&peer) {
                    let _ = server.disconnect();
                    let _ = tx.try_send(server);
                    continue;
                }
                let allowlist = self.allowlist.clone();
                let runtime = self.runtime.clone();
                let tx_back = tx.clone();
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(server);
                    let _ = handle_connection(&mut r, &mut w, peer, allowlist, runtime).await;
                    let server = r.unsplit(w);
                    let _ = server.disconnect();
                    let _ = tx_back.try_send(server);
                });
            }
            Ok(())
        }
    }
}

async fn handle_connection<R, W, U, P>(
    reader: R,
    mut writer: W,
    peer: PeerInfo,
    allowlist: PeerAllowlist,
    runtime: Arc<CoreRuntime<U, P>>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    U: Prompt,
    P: Presence,
{
    let mut reader = BufReader::new(reader);
    let peer_label = peer.exe.file_name().and_then(|s| s.to_str()).unwrap_or("unknown").to_string();

    // Step 1: hello.start
    let Some(start_line) = read_preauth_frame(&mut reader, &mut writer).await? else {
        return Ok(());
    };
    let start_req: RpcRequest = match serde_json::from_str::<RpcRequest>(&start_line) {
        Ok(r) if r.jsonrpc == "2.0" && r.method == "hello.start" => r,
        Ok(r) => {
            write_response(&mut writer, &RpcResponse::err(r.id, RpcError::invalid_request("expected hello.start")))
                .await?;
            return Ok(());
        }
        Err(e) => {
            write_response(
                &mut writer,
                &RpcResponse::err(serde_json::Value::Null, RpcError::parse_error(e.to_string())),
            )
            .await?;
            return Ok(());
        }
    };
    let start_params: HelloStartParams = match serde_json::from_value(start_req.params) {
        Ok(p) => p,
        Err(e) => {
            write_response(&mut writer, &RpcResponse::err(start_req.id, RpcError::invalid_params(e.to_string())))
                .await?;
            return Ok(());
        }
    };
    let Ok(client_nonce) = B64.decode(&start_params.client_nonce) else {
        write_response(&mut writer, &RpcResponse::err(start_req.id, RpcError::invalid_params("bad clientNonce")))
            .await?;
        return Ok(());
    };
    if client_nonce.len() != 32 {
        write_response(
            &mut writer,
            &RpcResponse::err(start_req.id, RpcError::invalid_params("clientNonce must be 32 bytes")),
        )
        .await?;
        return Ok(());
    }

    let auth = runtime.profile_auth_info(&start_params.profile).filter(|(kind, _)| allowlist.is_allowed(*kind, &peer));
    let Some((_kind, token)) = auth else {
        write_response(&mut writer, &RpcResponse::err(start_req.id, RpcError::server_error("authentication failed")))
            .await?;
        return Ok(());
    };

    let mut core_nonce = [0u8; 32];
    getrandom::fill(&mut core_nonce).expect("operating system randomness");
    let c_proof = core_proof(&token, &client_nonce, &core_nonce);
    let start_res = HelloStartResult { core_nonce: B64.encode(core_nonce), core_proof: B64.encode(c_proof) };
    write_response(&mut writer, &RpcResponse::ok(start_req.id, serde_json::to_value(start_res).unwrap())).await?;

    // Step 2: hello.finish
    let Some(finish_line) = read_preauth_frame(&mut reader, &mut writer).await? else {
        return Ok(());
    };
    let finish_req: RpcRequest = match serde_json::from_str::<RpcRequest>(&finish_line) {
        Ok(r) if r.jsonrpc == "2.0" && r.method == "hello.finish" => r,
        Ok(r) => {
            write_response(&mut writer, &RpcResponse::err(r.id, RpcError::invalid_request("expected hello.finish")))
                .await?;
            return Ok(());
        }
        Err(e) => {
            write_response(
                &mut writer,
                &RpcResponse::err(serde_json::Value::Null, RpcError::parse_error(e.to_string())),
            )
            .await?;
            return Ok(());
        }
    };
    let finish_params: HelloFinishParams = match serde_json::from_value(finish_req.params) {
        Ok(p) => p,
        Err(e) => {
            write_response(&mut writer, &RpcResponse::err(finish_req.id, RpcError::invalid_params(e.to_string())))
                .await?;
            return Ok(());
        }
    };
    let Ok(claimed_proof) = B64.decode(&finish_params.client_proof) else {
        write_response(&mut writer, &RpcResponse::err(finish_req.id, RpcError::invalid_params("bad clientProof")))
            .await?;
        return Ok(());
    };
    if !client_proof_ok(&token, &client_nonce, &core_nonce, &claimed_proof) {
        write_response(&mut writer, &RpcResponse::err(finish_req.id, RpcError::server_error("handshake failed")))
            .await?;
        return Ok(());
    }
    write_response(
        &mut writer,
        &RpcResponse::ok(finish_req.id, serde_json::to_value(HelloFinishResult { authenticated: true }).unwrap()),
    )
    .await?;

    // Step 3: Post-auth JSON-RPC loop (strictly limited to ALLOWED_METHODS).
    loop {
        let Some(line) = read_frame(&mut reader, &mut writer).await? else {
            return Ok(());
        };
        let req: RpcRequest = match serde_json::from_str::<RpcRequest>(&line) {
            Ok(r) if r.jsonrpc == "2.0" => r,
            Ok(r) => {
                write_response(&mut writer, &RpcResponse::err(r.id, RpcError::invalid_request("invalid jsonrpc")))
                    .await?;
                continue;
            }
            Err(e) => {
                write_response(
                    &mut writer,
                    &RpcResponse::err(serde_json::Value::Null, RpcError::parse_error(e.to_string())),
                )
                .await?;
                continue;
            }
        };
        let resp = match runtime.handle_pipe_request(&start_params.profile, &peer_label, &req.method, req.params).await
        {
            Ok(val) => RpcResponse::ok(req.id, val),
            Err(err) => RpcResponse::err(req.id, err),
        };
        write_response(&mut writer, &resp).await?;
    }
}

async fn read_preauth_frame<R: tokio::io::AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
) -> io::Result<Option<String>> {
    match tokio::time::timeout(PREAUTH_READ_TIMEOUT, read_frame(reader, writer)).await {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "pre-auth handshake timed out")),
    }
}

async fn read_frame<R: tokio::io::AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
) -> io::Result<Option<String>> {
    match read_bounded_line(reader, MAX_FRAME_BYTES).await {
        Ok(line) => Ok(line),
        Err(err) => {
            let _ = write_response(
                writer,
                &RpcResponse::err(serde_json::Value::Null, RpcError::invalid_request(err.to_string())),
            )
            .await;
            Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
        }
    }
}

async fn write_response<W: AsyncWrite + Unpin>(writer: &mut W, resp: &RpcResponse) -> io::Result<()> {
    let encoded =
        Zeroizing::new(format!("{}\n", serde_json::to_string(resp).map_err(|e| io::Error::other(e.to_string()))?));
    writer.write_all(encoded.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}
