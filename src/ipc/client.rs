use super::protocol::{IpcRequest, IpcResponse};
use super::socket_path;
use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::{Duration, timeout};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_SIZE: u64 = 1024 * 1024;

pub async fn send_request(request: &IpcRequest) -> Result<IpcResponse> {
    let path = socket_path();
    if !path.exists() {
        bail!(
            "Daemon is not running (socket not found at {})",
            path.display()
        );
    }

    let stream = timeout(CONNECT_TIMEOUT, UnixStream::connect(&path))
        .await
        .with_context(|| "Connection timed out")?
        .with_context(|| format!("Failed to connect to daemon at {}", path.display()))?;

    let (reader, mut writer) = stream.into_split();

    let mut json = serde_json::to_string(request)?;
    json.push('\n');

    timeout(WRITE_TIMEOUT, writer.write_all(json.as_bytes()))
        .await
        .with_context(|| "Write timed out")??;
    timeout(WRITE_TIMEOUT, writer.shutdown())
        .await
        .with_context(|| "Shutdown timed out")??;

    let limited_reader = reader.take(MAX_RESPONSE_SIZE);
    let mut reader = BufReader::new(limited_reader);
    let mut line = String::new();

    let bytes_read: usize = timeout(READ_TIMEOUT, reader.read_line(&mut line))
        .await
        .with_context(|| "Read timed out")??;

    if bytes_read == 0 {
        bail!("No response from daemon");
    }

    let response: IpcResponse =
        serde_json::from_str(line.trim()).context("Failed to parse daemon response")?;
    Ok(response)
}
