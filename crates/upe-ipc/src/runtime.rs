use anyhow::{Context, Result, ensure};
use rustix::process::geteuid;
use std::fs::{self, Metadata};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use tokio::net::UnixStream;

pub const REQUEST: &str = "request.sock";
pub const FRONTEND: &str = "frontend.sock";

pub fn user_runtime_dir() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", geteuid().as_raw())));
    ensure!(base.is_absolute(), "XDG_RUNTIME_DIR must be absolute");
    Ok(base)
}

pub fn directory() -> Result<PathBuf> {
    Ok(user_runtime_dir()?.join("upe"))
}

pub fn check_directory(path: &Path) -> Result<()> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("checking {}", path.display()))?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == geteuid().as_raw()
            && metadata.mode() & 0o777 == 0o700,
        "{} must be a directory owned by this user with mode 0700",
        path.display()
    );
    Ok(())
}

pub fn socket_metadata(path: &Path) -> Result<Metadata> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("checking {}", path.display()))?;
    ensure!(
        metadata.file_type().is_socket() && metadata.uid() == geteuid().as_raw(),
        "{} must be a socket owned by this user",
        path.display()
    );
    Ok(metadata)
}

pub fn peer_pid(stream: &UnixStream) -> Result<Option<i32>> {
    let cred = stream
        .peer_cred()
        .context("reading socket peer credentials")?;
    ensure!(
        cred.uid() == geteuid().as_raw(),
        "socket peer has a different UID"
    );
    Ok(cred.pid().filter(|&pid| pid > 0))
}

pub async fn connect(name: &str) -> Result<UnixStream> {
    let dir = directory()?;
    connect_in(&dir, name).await
}

pub async fn connect_in(dir: &Path, name: &str) -> Result<UnixStream> {
    check_directory(dir)?;
    let path = dir.join(name);
    socket_metadata(&path)?;
    let stream = tokio::time::timeout(crate::protocol::IO_TIMEOUT, UnixStream::connect(&path))
        .await
        .context("IPC connect timed out")?
        .with_context(|| format!("connecting to {}", path.display()))?;
    peer_pid(&stream)?;
    Ok(stream)
}
