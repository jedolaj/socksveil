use anyhow::{Context, Result};
use std::process::Stdio;

pub(crate) fn command_failed(program: &str, args: &[&str], stderr: &[u8]) -> anyhow::Error {
    let stderr = String::from_utf8_lossy(stderr);
    anyhow::anyhow!("{program} {} failed: {stderr}", args.join(" "))
}

pub(crate) fn log_ignored_command_failure(error: &anyhow::Error) {
    tracing::debug!("Ignoring command failure: {error}");
}

pub(crate) fn run_cmd(program: &str, args: &[&str]) -> Result<()> {
    let output = std::process::Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .output()
        .with_context(|| format!("failed to execute {program}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(command_failed(program, args, &output.stderr))
}

pub(crate) fn run_cmd_ignore_error(program: &str, args: &[&str]) {
    if let Err(e) = run_cmd(program, args) {
        log_ignored_command_failure(&e);
    }
}

pub(crate) async fn run_cmd_async(program: &str, args: &[&str]) -> Result<()> {
    let output = run_cmd_async_output(program, args).await?;
    if output.status.success() {
        return Ok(());
    }
    Err(command_failed(program, args, &output.stderr))
}

pub(crate) async fn run_cmd_async_output(
    program: &str,
    args: &[&str],
) -> Result<std::process::Output> {
    tracing::debug!("Running: {program} {}", args.join(" "));
    tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
        .with_context(|| format!("failed to execute {program}"))
}

pub(crate) async fn run_cmd_async_ignore_error(program: &str, args: &[&str]) {
    if let Err(e) = run_cmd_async(program, args).await {
        log_ignored_command_failure(&e);
    }
}
