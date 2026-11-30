use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use std::fs::{self, DirBuilder, Metadata};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener as StdListener;
use std::path::PathBuf;
use tokio::net::UnixListener;
pub use upe_ipc::runtime::*;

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
