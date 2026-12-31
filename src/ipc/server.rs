use super::protocol::{IpcRequest, IpcResponse};
use super::socket_path;
use anyhow::{Context, Result};
use std::future::Future;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::broadcast;

const MAX_REQUEST_SIZE: usize = 64 * 1024;

async fn write_response<W>(writer: &mut W, response: &IpcResponse)
where
    W: AsyncWriteExt + Unpin,
{
    match serde_json::to_string(response) {
        Ok(mut json) => {
            json.push('\n');
            if let Err(e) = writer.write_all(json.as_bytes()).await {
                tracing::warn!("Failed to write response: {}", e);
            }
        }
        Err(e) => {
            tracing::warn!("Failed to serialize response: {}", e);
        }
    }
}

async fn handle_connection<F, Fut>(stream: tokio::net::UnixStream, handler: Arc<F>)
where
    F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = IpcResponse> + Send,
{
    let (reader, mut writer) = stream.into_split();
    let reader = BufReader::new(reader);
    let mut line = Vec::with_capacity(1024);

    let bytes_read = match reader
        .take((MAX_REQUEST_SIZE + 1) as u64)
        .read_until(b'\n', &mut line)
        .await
    {
        Ok(bytes_read) => bytes_read,
        Err(e) => {
            tracing::warn!("Failed to read request: {}", e);
            return;
        }
    };

    if bytes_read == 0 {
        tracing::debug!("Empty request received");
        return;
    }

    let had_newline = line.last() == Some(&b'\n');
    if had_newline {
        line.pop();
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }

    if line.len() > MAX_REQUEST_SIZE || (!had_newline && bytes_read > MAX_REQUEST_SIZE) {
        tracing::warn!("Request size exceeds 64KB limit");
        write_response(
            &mut writer,
            &IpcResponse::Error("Request too large".to_string()),
        )
        .await;
        return;
    }

    let response = match std::str::from_utf8(&line) {
        Ok(request) => match serde_json::from_str::<IpcRequest>(request.trim()) {
            Ok(request) => handler(request).await,
            Err(e) => {
                tracing::debug!("Invalid request: {}", e);
                IpcResponse::Error(format!("Invalid request: {e}"))
            }
        },
        Err(e) => {
            tracing::debug!("Invalid UTF-8 request: {}", e);
            IpcResponse::Error(format!("Invalid request encoding: {e}"))
        }
    };

    write_response(&mut writer, &response).await;
}

pub fn bind_listener() -> Result<UnixListener> {
    let path = socket_path();
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        if std::fs::symlink_metadata(parent)?.file_type().is_symlink() {
            anyhow::bail!("runtime directory {} is a symlink", parent.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }

    let listener = UnixListener::bind(&path)
        .with_context(|| format!("binding control socket {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(listener)
}

pub async fn serve<F, Fut>(
    listener: UnixListener,
    handler: F,
    mut shutdown_rx: broadcast::Receiver<()>,
) -> Result<()>
where
    F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = IpcResponse> + Send,
{
    let path = socket_path();
    let handler = Arc::new(handler);
    tracing::info!("IPC server listening on {}", path.display());

    loop {
        tokio::select! {
            accept = listener.accept() => {
                match accept {
                    Ok((stream, _addr)) => {
                        let handler = Arc::clone(&handler);
                        tokio::spawn(async move {
                            handle_connection(stream, handler).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!("Accept failed: {e}");
                    }
                }
            }
            _ = shutdown_rx.recv() => {
                tracing::info!("IPC server shutting down");
                break;
            }
        }
    }

    if let Err(e) = std::fs::remove_file(&path) {
        tracing::warn!("Failed to remove socket file: {}", e);
    }
    Ok(())
}
