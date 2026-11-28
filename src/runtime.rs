use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use rustix::process::geteuid;
use std::fs::{self, DirBuilder, Metadata};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener as StdListener;
use std::path::{Path, PathBuf};
use tokio::net::{UnixListener, UnixStream};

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

fn check_directory(path: &Path) -> Result<()> {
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

fn socket_metadata(path: &Path) -> Result<Metadata> {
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

pub(crate) async fn connect_in(dir: &Path, name: &str) -> Result<UnixStream> {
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

pub struct Listeners {
    pub request: UnixListener,
    pub frontend: UnixListener,
    _direct: Option<DirectSockets>,
}

struct DirectSockets {
    _lock: rustix::fd::OwnedFd,
    sockets: Vec<(PathBuf, Metadata)>,
}

impl Drop for DirectSockets {
    fn drop(&mut self) {
        for (path, original) in &self.sockets {
            if socket_metadata(path)
                .is_ok_and(|entry| entry.ino() == original.ino() && entry.dev() == original.dev())
            {
                let _ = fs::remove_file(path);
            }
        }
    }
}

impl Listeners {
    pub fn open() -> Result<Self> {
        Self::open_in(directory()?, true)
    }

    #[cfg(test)]
    pub(crate) fn open_dir(dir: PathBuf) -> Result<Self> {
        Self::open_in(dir, false)
    }

    fn open_in(dir: PathBuf, allow_inherited: bool) -> Result<Self> {
        let request_path = dir.join(REQUEST);
        let frontend_path = dir.join(FRONTEND);
        if allow_inherited {
            let mut inherited = listenfd::ListenFd::from_env();
            if inherited.len() != 0 {
                check_directory(&dir)?;
                ensure!(inherited.len() == 2, "uped expects two activated sockets");
                let mut request = None;
                let mut frontend = None;
                for index in 0..2 {
                    let listener = inherited
                        .take_unix_listener(index)?
                        .context("missing activated socket")?;
                    ensure!(
                        rustix::net::sockopt::socket_acceptconn(&listener)?,
                        "inherited socket is not listening"
                    );
                    let address = listener.local_addr()?;
                    let path = address
                        .as_pathname()
                        .context("activated socket has no pathname")?;
                    socket_metadata(path)?;
                    listener.set_nonblocking(true)?;
                    let slot = if path == request_path {
                        &mut request
                    } else if path == frontend_path {
                        &mut frontend
                    } else {
                        bail!("unexpected activated socket pathname");
                    };
                    ensure!(slot.is_none(), "duplicate activated socket");
                    *slot = Some(UnixListener::from_std(listener)?);
                }
                return Ok(Self {
                    request: request.context("missing request socket")?,
                    frontend: frontend.context("missing frontend socket")?,
                    _direct: None,
                });
            }
        }

        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).with_context(|| format!("creating {}", dir.display())),
        }
        check_directory(&dir)?;
        let lock = rustix::fs::open(
            dir.join("uped.lock"),
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )?;
        ensure!(
            rustix::fs::FileType::from_raw_mode(rustix::fs::fstat(&lock)?.st_mode).is_file(),
            "uped.lock must be a regular file"
        );
        rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive)
            .context("another uped owns the runtime directory")?;
        let mut direct = DirectSockets {
            _lock: lock,
            sockets: Vec::new(),
        };
        for path in [&request_path, &frontend_path] {
            match fs::symlink_metadata(path) {
                Ok(_) => {
                    socket_metadata(path)?;
                    let probe = net::socket_with(
                        AddressFamily::UNIX,
                        SocketType::STREAM,
                        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
                        None,
                    )?;
                    match net::connect(&probe, &SocketAddrUnix::new(path)?) {
                        Err(Errno::CONNREFUSED) => fs::remove_file(path)?,
                        _ => bail!("{} is already in use", path.display()),
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let mut bind = |path: PathBuf| -> Result<UnixListener> {
            let listener =
                StdListener::bind(&path).with_context(|| format!("binding {}", path.display()))?;
            direct.sockets.push((path.clone(), socket_metadata(&path)?));
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;
            Ok(UnixListener::from_std(listener)?)
        };
        let request = bind(request_path)?;
        let frontend = bind(frontend_path)?;
        Ok(Self {
            request,
            frontend,
            _direct: Some(direct),
        })
    }
}
