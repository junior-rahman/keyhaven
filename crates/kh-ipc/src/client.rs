use crate::protocol::{
    HelloFinishParams, HelloFinishResult, HelloStartParams, HelloStartResult, MAX_FRAME_BYTES, RpcRequest, RpcResponse,
    read_bounded_line,
};
use crate::server::IpcEndpoint;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kh_core::handshake::{client_proof, core_proof};
use serde::Serialize;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("The program answering on the Keyhaven pipe is not Keyhaven.")]
    InvalidServerProof,
    #[error("remote error ({code}): {message}")]
    Remote { code: i32, message: String },
    #[error("protocol error: {0}")]
    Protocol(String),
}

pub struct IpcClient {
    reader: BufReader<Box<dyn AsyncRead + Send + Unpin>>,
    writer: Box<dyn AsyncWrite + Send + Unpin>,
    next_id: u64,
}

impl IpcClient {
    pub async fn connect(endpoint: &IpcEndpoint, profile: &str, token_b64: &str) -> Result<Self, ClientError> {
        let token = Zeroizing::new(
            B64.decode(token_b64.trim()).map_err(|_| ClientError::Protocol("invalid base64url token".into()))?,
        );

        let (reader, writer): (Box<dyn AsyncRead + Send + Unpin>, Box<dyn AsyncWrite + Send + Unpin>) = {
            #[cfg(unix)]
            {
                let path = endpoint.unix_path().ok_or_else(|| ClientError::Protocol("missing unix path".into()))?;
                let stream = tokio::net::UnixStream::connect(path).await?;
                let (r, w) = stream.into_split();
                (Box::new(r), Box::new(w))
            }
            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawHandle;
                use tokio::net::windows::named_pipe::ClientOptions;
                use windows::Win32::Foundation::HANDLE;
                let pipe = ClientOptions::new().open(endpoint.pipe_name())?;
                let server_peer = kh_win::peer::identify_pipe_server(HANDLE(pipe.as_raw_handle()))
                    .map_err(|_| ClientError::InvalidServerProof)?;
                let official_desktop = std::env::var_os("KEYHAVEN_INSTALL_DIR")
                    .filter(|s| !s.is_empty())
                    .map(|dir| std::path::PathBuf::from(dir).join("Keyhaven.exe"))
                    .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files\Keyhaven\Keyhaven.exe"));
                let server_canon = crate::peer::strip_windows_verbatim_prefix(
                    &std::fs::canonicalize(&server_peer.exe).unwrap_or_else(|_| server_peer.exe.clone()),
                );
                let official_canon = crate::peer::strip_windows_verbatim_prefix(
                    &std::fs::canonicalize(&official_desktop).unwrap_or(official_desktop),
                );
                let same_process_test = std::env::current_exe().ok().is_some_and(|cur| {
                    crate::peer::strip_windows_verbatim_prefix(&std::fs::canonicalize(&cur).unwrap_or(cur))
                        == server_canon
                });
                let official_path_ok =
                    server_canon.to_string_lossy().eq_ignore_ascii_case(&official_canon.to_string_lossy());
                let pinned_ok = !server_peer.authenticode_valid
                    && crate::peer::BinaryPinStore::load(&crate::peer::default_pins_path())
                        .is_ok_and(|pins| pins.verify(&server_peer.exe));
                let official_ok = official_path_ok && (server_peer.authenticode_valid || pinned_ok);
                if !same_process_test && !official_ok {
                    return Err(ClientError::InvalidServerProof);
                }
                let (r, w) = tokio::io::split(pipe);
                (Box::new(r), Box::new(w))
            }
        };

        let mut client = Self { reader: BufReader::new(reader), writer, next_id: 1 };

        // 1. Send hello.start with 32-byte client nonce.
        let mut client_nonce = [0u8; 32];
        getrandom::fill(&mut client_nonce).expect("operating system randomness");
        let start_val = client
            .call("hello.start", &HelloStartParams { profile: profile.into(), client_nonce: B64.encode(client_nonce) })
            .await?;
        let started: HelloStartResult = serde_json::from_value(start_val)?;
        let core_nonce = B64.decode(&started.core_nonce).map_err(|_| ClientError::InvalidServerProof)?;
        let got_proof = B64.decode(&started.core_proof).map_err(|_| ClientError::InvalidServerProof)?;
        let expected_proof = core_proof(&token, &client_nonce, &core_nonce);
        if got_proof.len() != expected_proof.len() || got_proof.ct_eq(&expected_proof).unwrap_u8() != 1 {
            return Err(ClientError::InvalidServerProof);
        }

        // 2. Compute clientProof matching `handshake::client_proof_ok` ("kh/v1/client" || cN || kN).
        let proof_bytes = client_proof(&token, &client_nonce, &core_nonce);

        let finish_val =
            client.call("hello.finish", &HelloFinishParams { client_proof: B64.encode(proof_bytes) }).await?;
        let finished: HelloFinishResult = serde_json::from_value(finish_val)?;
        if !finished.authenticated {
            return Err(ClientError::Protocol("authentication rejected".into()));
        }

        Ok(client)
    }

    pub async fn call<P: Serialize>(&mut self, method: &str, params: &P) -> Result<serde_json::Value, ClientError> {
        self.call_raw(method, serde_json::to_value(params)?).await
    }

    pub async fn call_raw(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        let req = RpcRequest { jsonrpc: "2.0".into(), id: serde_json::Value::from(id), method: method.into(), params };
        let line = Zeroizing::new(format!("{}\n", serde_json::to_string(&req)?));
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.flush().await?;

        let raw = read_bounded_line(&mut self.reader, MAX_FRAME_BYTES)
            .await
            .map_err(|e| ClientError::Protocol(e.to_string()))?
            .ok_or_else(|| ClientError::Protocol("connection closed".into()))?;
        let resp: RpcResponse = serde_json::from_str(&raw)?;
        if let Some(err) = resp.error {
            return Err(ClientError::Remote { code: err.code, message: err.message });
        }
        resp.result.ok_or_else(|| ClientError::Protocol("missing result in RPC response".into()))
    }
}
