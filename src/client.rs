use crate::protocol::{
    FrameReader, Frontend, IO_TIMEOUT, MAX_SECRET, MAX_TIMEOUT_SECS, REPLY_FRAME, Reply, Secret,
    Snapshot, Status, Submission, send,
};
#[cfg(test)]
use crate::runtime::connect_in;
use crate::runtime::{FRONTEND, REQUEST, connect};
use anyhow::{Context, Result, bail, ensure};
use rustix::fd::AsFd;
use rustix::io::{Errno, read, write};
#[cfg(test)]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixStream;
use zeroize::Zeroizing;

pub async fn submit(request: Submission) -> Result<(Status, Option<Secret>)> {
    submit_stream(connect(REQUEST).await?, request).await
}

#[cfg(test)]
pub(crate) async fn submit_in(dir: &Path, request: Submission) -> Result<(Status, Option<Secret>)> {
    submit_stream(connect_in(dir, REQUEST).await?, request).await
}

async fn submit_stream(
    mut stream: UnixStream,
    request: Submission,
) -> Result<(Status, Option<Secret>)> {
    request.validate()?;
    let timeout = request
        .timeout_secs
        .unwrap_or(MAX_TIMEOUT_SECS)
        .min(MAX_TIMEOUT_SECS);
    let timeout = request
        .not_after_monotonic_usec
        .map(crate::protocol::monotonic_remaining)
        .unwrap_or(Duration::MAX)
        .min(Duration::from_secs(timeout));
    send(&mut stream, request).await?;
    let reply = tokio::time::timeout(
        timeout + IO_TIMEOUT,
        FrameReader::new(stream).receive(REPLY_FRAME),
    )
    .await
    .context("request timed out")??;
    match reply {
        Reply::Outcome { status, secret } => Ok((status, secret)),
        Reply::Error { message } => bail!("{message}"),
        _ => bail!("unexpected reply from uped"),
    }
}

pub async fn command(command: Frontend) -> Result<Reply> {
    command_stream(connect(FRONTEND).await?, command).await
}

#[cfg(test)]
pub(crate) async fn command_in(dir: &Path, command: Frontend) -> Result<Reply> {
    command_stream(connect_in(dir, FRONTEND).await?, command).await
}

async fn command_stream(mut stream: UnixStream, command: Frontend) -> Result<Reply> {
    send(&mut stream, command).await?;
    reply(&mut FrameReader::new(stream)).await
}

pub async fn change(request: Frontend) -> Result<()> {
    match command(request).await? {
        Reply::Ack => Ok(()),
        _ => bail!("unexpected reply from uped"),
    }
}

#[cfg(test)]
pub(crate) async fn change_in(dir: &Path, request: Frontend) -> Result<()> {
    match command_in(dir, request).await? {
        Reply::Ack => Ok(()),
        _ => bail!("unexpected reply from uped"),
    }
}

pub async fn snapshot() -> Result<Arc<Snapshot>> {
    match command(Frontend::Snapshot).await? {
        Reply::Snapshot { snapshot } => Ok(snapshot),
        _ => bail!("unexpected reply from uped"),
    }
}

#[cfg(test)]
pub(crate) async fn snapshot_in(dir: &Path) -> Result<Arc<Snapshot>> {
    match command_in(dir, Frontend::Snapshot).await? {
        Reply::Snapshot { snapshot } => Ok(snapshot),
        _ => bail!("unexpected reply from uped"),
    }
}

pub async fn subscribe() -> Result<FrameReader<UnixStream>> {
    let mut stream = connect(FRONTEND).await?;
    let ssh_connection = std::env::var("SSH_CONNECTION").ok();
    send(&mut stream, Frontend::Subscribe { ssh_connection }).await?;
    Ok(FrameReader::new(stream))
}

pub async fn reply<R: tokio::io::AsyncRead + Unpin>(reader: &mut FrameReader<R>) -> Result<Reply> {
    match tokio::time::timeout(IO_TIMEOUT, reader.receive(REPLY_FRAME))
        .await
        .context("IPC reply timed out")??
    {
        Reply::Error { message } => bail!("{message}"),
        reply => Ok(reply),
    }
}

pub fn stdin_secret() -> Result<Secret> {
    let stdin = std::io::stdin();
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SECRET + 3));
    let mut chunk = Zeroizing::new([0; 1024]);
    loop {
        let available = (MAX_SECRET + 3 - bytes.len()).min(chunk.len());
        ensure!(available != 0, "secret exceeds {MAX_SECRET} bytes");
        match read(stdin.as_fd(), &mut chunk[..available]) {
            Ok(0) => break,
            Ok(count) => bytes.extend_from_slice(&chunk[..count]),
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error).context("reading secret from stdin"),
        }
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    Secret::new(bytes)
}

pub fn stdout_bytes(mut bytes: &[u8]) -> Result<()> {
    let stdout = std::io::stdout();
    while !bytes.is_empty() {
        match write(stdout.as_fd(), bytes) {
            Ok(0) => bail!("writing to stdout made no progress"),
            Ok(count) => bytes = &bytes[count..],
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error).context("writing to stdout"),
        }
    }
    Ok(())
}
