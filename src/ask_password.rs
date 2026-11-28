use crate::protocol::{
    AskPasswordHint, ContextHint, Kind, MAX_SYSTEMD_PASSWORD_SECRET, Secret, Source, Status,
    Submission, monotonic_remaining,
};
use crate::{client, origin, runtime, sysagent};
use anyhow::{Context, Result, bail, ensure};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fd::{AsRawFd, OwnedFd};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, geteuid, pidfd_open};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::{AbortHandle, JoinSet};
use zeroize::Zeroizing;

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const MAX_ASK_FILE: usize = 16 * 1024;
const MAX_ACTIVE: usize = 64;

pub async fn run(mut args: impl Iterator<Item = OsString>, system: bool) -> Result<()> {
    ensure!(
        args.next().is_none(),
        "the ask-password agent takes no arguments"
    );
    let directory = Arc::new(Directory::open(system)?);
    let notify = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?;
    inotify::add_watch(
        &notify,
        directory.fd_path(),
        WatchFlags::CLOSE_WRITE
            | WatchFlags::MOVED_TO
            | WatchFlags::DELETE
            | WatchFlags::MOVED_FROM
            | WatchFlags::ATTRIB
            | WatchFlags::DELETE_SELF
            | WatchFlags::MOVE_SELF
            | WatchFlags::ONLYDIR,
    )?;
    // OwnedFd keeps the descriptor stable for the whole registration.
    let notify = unsafe { AsyncFd::register_with_interest(notify, Interest::READABLE)? };
    let mut termination = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut jobs = JoinSet::new();
    let mut observed = HashMap::<OsString, (FileIdentity, AbortHandle)>::new();

    loop {
        let current = directory.requests()?;
        observed.retain(|name, (identity, task)| {
            let same = current.get(name) == Some(identity);
            if !same {
                task.abort();
            }
            same
        });
        for (name, identity) in current {
            if jobs.len() >= MAX_ACTIVE {
                break;
            }
            observed.entry(name.clone()).or_insert_with(|| {
                let directory = Arc::clone(&directory);
                let task = jobs.spawn(async move {
                    if let Ok(query) = Query::open(directory, name, identity) {
                        query.run(system).await;
                    }
                });
                (identity, task)
            });
        }

        tokio::select! {
            _ = termination.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
            changes = wait_for_change(&notify) => changes?,
            _ = jobs.join_next(), if !jobs.is_empty() => {}
        }
    }
}

async fn wait_for_change(notify: &AsyncFd<OwnedFd>) -> Result<()> {
    let mut readiness = notify.readable().await?;
    let mut buffer = [MaybeUninit::uninit(); 4096];
    let mut reader = inotify::Reader::new(notify.get_ref(), &mut buffer);
    loop {
        match reader.next() {
            Ok(entry) => ensure!(
                !entry.events().intersects(
                    ReadFlags::DELETE_SELF
                        | ReadFlags::MOVE_SELF
                        | ReadFlags::IGNORED
                        | ReadFlags::UNMOUNT
                ),
                "ask-password directory was removed"
            ),
            Err(Errno::INTR) => continue,
            Err(Errno::AGAIN) => {
                readiness.clear_ready();
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
    }
}

struct Directory {
    path: PathBuf,
    fd: OwnedFd,
    uid: u32,
}

impl Directory {
    fn open(system: bool) -> Result<Self> {
        let uid = geteuid().as_raw();
        let (fd, path) = if system {
            ensure!(uid == 0, "upe-sysagent must run as root");
            rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
            let root = fs::open("/", DIR_FLAGS, Mode::empty())?;
            trusted_directory(&root, 0)?;
            let run = open_dir(&root, "run", 0, false)?;
            let fd = open_dir(&run, "systemd", 0, false)?;
            (fd, PathBuf::from("/run/systemd"))
        } else {
            let base = runtime::user_runtime_dir()?;
            let fd = fs::open(&base, DIR_FLAGS, Mode::empty())
                .context("opening the user runtime directory")?;
            trusted_directory(&fd, uid)?;
            let fd = open_dir(&fd, "systemd", uid, true)?;
            (fd, base.join("systemd"))
        };
        let fd = open_dir(&fd, "ask-password", uid, true)?;
        Ok(Self {
            path: path.join("ask-password"),
            fd,
            uid,
        })
    }

    fn fd_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd()))
    }

    fn stat(&self, name: &OsStr) -> rustix::io::Result<Stat> {
        fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW)
    }

    fn requests(&self) -> Result<HashMap<OsString, FileIdentity>> {
        trusted_directory(&self.fd, self.uid)?;
        let mut requests = HashMap::new();
        for entry in fs::Dir::read_from(&self.fd)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if !name.starts_with(b"ask.") || name.len() == 4 {
                continue;
            }
            let name = OsStr::from_bytes(name);
            if let Ok(stat) = self.stat(name)
                && trusted_entry(&stat, self.uid, FileType::RegularFile)
            {
                requests.insert(name.to_owned(), FileIdentity::from(&stat));
            }
        }
        Ok(requests)
    }
}

fn trusted_directory(fd: &OwnedFd, uid: u32) -> Result<()> {
    let stat = fs::fstat(fd)?;
    ensure!(
        stat.st_nlink > 0 && stat.st_uid == uid && stat.st_mode & 0o022 == 0,
        "ask-password directory ownership or permissions are unsafe"
    );
    Ok(())
}

fn open_dir(parent: &OwnedFd, name: &str, uid: u32, create: bool) -> Result<OwnedFd> {
    if create {
        match fs::mkdirat(parent, name, Mode::from_bits_truncate(0o755)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let fd = fs::openat(parent, name, DIR_FLAGS, Mode::empty())?;
    trusted_directory(&fd, uid)?;
    Ok(fd)
}

fn trusted_entry(stat: &Stat, uid: u32, kind: FileType) -> bool {
    FileType::from_raw_mode(stat.st_mode) == kind
        && stat.st_uid == uid
        && stat.st_mode & 0o022 == 0
        && stat.st_nlink == 1
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    modified: (i64, u64),
    changed: (i64, u64),
}

impl From<&Stat> for FileIdentity {
    fn from(stat: &Stat) -> Self {
        Self {
            dev: stat.st_dev,
            ino: stat.st_ino,
            modified: (stat.st_mtime, stat.st_mtime_nsec),
            changed: (stat.st_ctime, stat.st_ctime_nsec),
        }
    }
}

struct Ask {
    socket: PathBuf,
    pid: Pid,
    not_after: Option<u64>,
    message: String,
    id: Option<String>,
    silent: bool,
}

impl Ask {
    fn parse(text: &str) -> Result<Self> {
        ensure!(!text.contains('\0'), "invalid ask-password request");
        let mut fields = HashMap::new();
        let mut in_ask = false;
        let mut saw_ask = false;
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            if line.starts_with('[') {
                ensure!(line.ends_with(']'), "unclosed Ask section header");
                in_ask = line == "[Ask]";
                ensure!(!in_ask || !saw_ask, "duplicate Ask section");
                saw_ask |= in_ask;
            } else if in_ask {
                let (name, value) = line.split_once('=').context("invalid Ask assignment")?;
                let name = name.trim();
                ensure!(!name.is_empty(), "empty key in Ask section");
                if matches!(
                    name,
                    "Socket"
                        | "PID"
                        | "NotAfter"
                        | "Message"
                        | "Echo"
                        | "Silent"
                        | "AcceptCached"
                        | "Icon"
                        | "Id"
                ) {
                    ensure!(
                        fields.insert(name, value.trim()).is_none(),
                        "duplicate Ask key"
                    );
                }
            }
        }
        let boolean = |key| -> Result<bool> {
            match fields
                .get(key)
                .copied()
                .map(str::to_ascii_lowercase)
                .as_deref()
            {
                None | Some("0" | "no" | "n" | "false" | "off") => Ok(false),
                Some("1" | "yes" | "y" | "true" | "on") => Ok(true),
                _ => bail!("invalid boolean in Ask section"),
            }
        };
        boolean("Echo")?;
        boolean("AcceptCached")?;
        let silent = boolean("Silent")?;
        let positive_pid = fields
            .get("PID")
            .context("missing Ask PID")?
            .parse::<i32>()?;
        ensure!(positive_pid > 0, "invalid Ask PID");
        let pid = Pid::from_raw(positive_pid).context("invalid Ask PID")?;
        let socket = PathBuf::from(fields.get("Socket").context("missing Ask socket")?);
        let not_after = fields
            .get("NotAfter")
            .map(|value| value.parse::<u64>())
            .transpose()?
            .filter(|&value| value != 0);
        let message = fields
            .get("Message")
            .filter(|text| !text.is_empty())
            .copied()
            .unwrap_or("Password:")
            .to_owned();
        let id = fields
            .get("Id")
            .filter(|text| !text.is_empty())
            .map(|text| (*text).to_owned());
        Ok(Self {
            socket,
            pid,
            not_after,
            message,
            id,
            silent,
        })
    }
}

struct Query {
    directory: Arc<Directory>,
    name: OsString,
    identity: FileIdentity,
    socket_name: OsString,
    socket_identity: FileIdentity,
    pid: AsyncFd<OwnedFd>,
    socket: UnixDatagram,
    ask: Ask,
}

impl Query {
    fn open(directory: Arc<Directory>, name: OsString, identity: FileIdentity) -> Result<Self> {
        let file = fs::openat(
            &directory.fd,
            &name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
        )?;
        let stat = fs::fstat(&file)?;
        ensure!(
            trusted_entry(&stat, directory.uid, FileType::RegularFile)
                && FileIdentity::from(&stat) == identity,
            "ask-password request changed"
        );
        let mut text = String::new();
        File::from(file)
            .take(MAX_ASK_FILE as u64 + 1)
            .read_to_string(&mut text)?;
        ensure!(
            text.len() <= MAX_ASK_FILE,
            "ask-password request is too large"
        );
        let ask = Ask::parse(&text)?;
        ensure!(
            ask.not_after
                .is_none_or(|value| !monotonic_remaining(value).is_zero()),
            "ask-password request expired",
        );

        let socket_name = ask
            .socket
            .file_name()
            .context("missing socket filename")?
            .to_owned();
        ensure!(
            ask.socket.as_os_str() == directory.path.join(&socket_name).as_os_str(),
            "ask-password socket is outside the watched directory",
        );
        let socket_fd = fs::openat(
            &directory.fd,
            &socket_name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let stat = fs::fstat(&socket_fd)?;
        ensure!(
            trusted_entry(&stat, directory.uid, FileType::Socket) && stat.st_mode & 0o077 == 0,
            "ask-password socket ownership or permissions are unsafe",
        );
        let socket_identity = FileIdentity::from(&stat);
        let socket = UnixDatagram::unbound()?;
        socket.set_nonblocking(true)?;
        // Connect through the pinned O_PATH descriptor so no symlink or
        // path replacement can divert a password.
        socket.connect(format!("/proc/self/fd/{}", socket_fd.as_raw_fd()))?;
        let pid = pidfd_open(ask.pid, PidfdFlags::empty())?;
        // The registered pidfd is exclusively owned and stays open until Query drops.
        let pid = unsafe { AsyncFd::register_with_interest(pid, Interest::READABLE)? };
        let query = Self {
            directory,
            name,
            identity,
            socket_name,
            socket_identity,
            pid,
            socket,
            ask,
        };
        ensure!(query.live(), "ask-password query is no longer live");
        Ok(query)
    }

    fn live(&self) -> bool {
        let mut pid = [PollFd::new(self.pid.get_ref(), PollFlags::IN)];
        poll(&mut pid, Some(&rustix::event::Timespec::default())).is_ok_and(|n| n == 0)
            && self
                .ask
                .not_after
                .is_none_or(|value| !monotonic_remaining(value).is_zero())
            && self.directory.stat(&self.name).is_ok_and(|stat| {
                trusted_entry(&stat, self.directory.uid, FileType::RegularFile)
                    && FileIdentity::from(&stat) == self.identity
            })
            && self.directory.stat(&self.socket_name).is_ok_and(|stat| {
                trusted_entry(&stat, self.directory.uid, FileType::Socket)
                    && stat.st_mode & 0o077 == 0
                    && FileIdentity::from(&stat) == self.socket_identity
            })
            && trusted_directory(&self.directory.fd, self.directory.uid).is_ok()
            && requester_owned_by(self.ask.pid, self.directory.uid)
    }

    async fn invalidated(&self) {
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            if !self.live() {
                return;
            }
        }
    }

    async fn wait_for_deadline(&self) {
        let Some(value) = self.ask.not_after else {
            return std::future::pending().await;
        };
        loop {
            let remaining = monotonic_remaining(value);
            if remaining.is_zero() {
                return;
            }
            tokio::time::sleep(remaining).await;
        }
    }

    async fn run(self, system: bool) {
        let source = if system {
            Source::Sysagent
        } else {
            Source::AskPassword
        };
        let mut submission = Submission::new(Kind::Secret, source, self.ask.message.clone());
        let client_origin = origin::inspect(Some(self.ask.pid.as_raw_nonzero().get()));
        submission.context = ContextHint {
            ask_password: Some(AskPasswordHint {
                pid: self.ask.pid.as_raw_nonzero().get(),
                exe: client_origin.exe,
                unit: client_origin.unit,
                id: self.ask.id.clone(),
                silent: self.ask.silent,
            }),
            ..ContextHint::default()
        };
        submission.not_after_monotonic_usec = self.ask.not_after;
        if submission.validate().is_err() || !self.live() {
            return;
        }
        let submit = async {
            if system {
                sysagent::forward(submission).await
            } else {
                decision(client::submit(submission).await)
            }
        };
        let outcome = tokio::select! {
            biased;
            _ = self.pid.readable() => return,
            _ = self.wait_for_deadline() => return,
            _ = self.invalidated() => return,
            outcome = submit => outcome,
        };
        let Some(outcome) = outcome else {
            return;
        };
        if !self.live() {
            return;
        }
        let packet = match outcome {
            Decision::Answer(secret) if secret.bytes().len() <= MAX_SYSTEMD_PASSWORD_SECRET => {
                let mut bytes = Zeroizing::new(Vec::with_capacity(secret.bytes().len() + 1));
                bytes.push(b'+');
                bytes.extend_from_slice(secret.bytes());
                bytes
            }
            Decision::Answer(_) => return,
            Decision::Deny => Zeroizing::new(vec![b'-']),
        };
        loop {
            match self.socket.send(&packet) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                _ => break,
            }
        }
    }
}

fn requester_owned_by(pid: Pid, uid: u32) -> bool {
    let pid = pid.as_raw_nonzero();
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    parse_proc_uid(&status, uid)
}

fn parse_proc_uid(status: &str, uid: u32) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .is_some_and(|line| {
            let mut ids = line.split_whitespace();
            [ids.next(), ids.next()]
                .into_iter()
                .all(|id| id.and_then(|id| id.parse().ok()) == Some(uid))
        })
}

pub enum Decision {
    Answer(Secret),
    Deny,
}

pub fn decision(outcome: Result<(Status, Option<Secret>)>) -> Option<Decision> {
    match outcome {
        Ok((Status::Answered, Some(secret))) => Some(Decision::Answer(secret)),
        Ok((Status::Denied, _)) => Some(Decision::Deny),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Ask, Decision, decision, parse_proc_uid, trusted_directory, trusted_entry};
    use crate::protocol::{Secret, Status};
    use rustix::fs::{self, FileType, Mode, OFlags};
    use rustix::process::geteuid;
    use std::os::unix::fs::PermissionsExt;
    use zeroize::Zeroizing;

    #[test]
    fn ask_parser_accepts_valid_metadata_and_defaults() {
        let parsed = Ask::parse(
            "# comment\n[Other]\nPID=999\n[Ask]\nPID=42\nSocket=/run/systemd/ask-password/sck.1\nNotAfter=0\nEcho=no\nSilent=YES\nAcceptCached=off\nId=cryptsetup:/dev/vda2\nIcon=drive-harddisk\nFutureKey=ignored\n",
        )
        .unwrap();
        assert_eq!(parsed.pid.as_raw_nonzero().get(), 42);
        assert_eq!(
            parsed.socket.to_str(),
            Some("/run/systemd/ask-password/sck.1")
        );
        assert_eq!(parsed.not_after, None);
        assert_eq!(parsed.message, "Password:");
        assert_eq!(parsed.id.as_deref(), Some("cryptsetup:/dev/vda2"));
        assert!(parsed.silent);

        let with_deadline = Ask::parse(
            "[Ask]\nPID=7\nSocket=/run/systemd/ask-password/sck.2\nNotAfter=123456\nMessage=Unlock root\n",
        )
        .unwrap();
        assert_eq!(with_deadline.not_after, Some(123456));
        assert_eq!(with_deadline.message, "Unlock root");
        assert_eq!(with_deadline.id, None);
        assert!(!with_deadline.silent);
    }

    #[test]
    fn ask_parser_rejects_malformed_and_duplicate_metadata() {
        let cases = [
            "PID=1\nSocket=/run/systemd/ask-password/sck.1\n",
            "[Ask]\nPID=1\nSocket=/run/systemd/ask-password/sck.1\n[Ask]\n",
            "[Ask]\nPID=0\nSocket=/run/systemd/ask-password/sck.1\n",
            "[Ask]\nPID=-1\nSocket=/run/systemd/ask-password/sck.1\n",
            "[Ask]\nPID=1\n",
            "[Ask]\nSocket=/run/systemd/ask-password/sck.1\n",
            "[Ask]\nPID=1\nPID=2\nSocket=/run/systemd/ask-password/sck.1\n",
            "[Ask]\nPID=1\nSocket=/run/systemd/ask-password/sck.1\nSilent=maybe\n",
            "[Ask]\nPID=1\nSocket=/run/systemd/ask-password/sck.1\nNotAfter=-5\n",
            "[Ask]\nPID=1\nSocket=/run/systemd/ask-password/sck.1\nBadLine\n",
            "[Ask\nPID=1\nSocket=/run/systemd/ask-password/sck.1\n",
            "[Other\n[Ask]\nPID=1\nSocket=/run/systemd/ask-password/sck.1\n",
            "[Ask]\n=value\nPID=1\nSocket=/run/systemd/ask-password/sck.1\n",
            "[Ask]\nPID=1\nSocket=/run/systemd/ask-password/sck.1\0\n",
        ];
        for text in cases {
            assert!(Ask::parse(text).is_err(), "expected failure for: {text:?}");
        }
    }

    #[test]
    fn proc_uid_check_requires_matching_real_and_effective_uid() {
        assert!(parse_proc_uid("Name:\ttest\nUid:\t0\t0\t0\t0\n", 0));
        assert!(parse_proc_uid("Uid:\t1000\t1000\t1000\t1000\n", 1000));
        assert!(!parse_proc_uid("Uid:\t1000\t0\t0\t0\n", 0));
        assert!(!parse_proc_uid("Uid:\t0\t1000\t0\t0\n", 0));
        assert!(!parse_proc_uid("Name:\ttest\n", 0));
    }

    #[test]
    fn decision_only_cancels_on_explicit_denial() {
        let secret = Secret::new(Zeroizing::new(b"dummy".to_vec())).unwrap();
        assert!(matches!(
            decision(Ok((Status::Answered, Some(secret)))),
            Some(Decision::Answer(_))
        ));
        assert!(matches!(
            decision(Ok((Status::Denied, None))),
            Some(Decision::Deny)
        ));
        assert!(decision(Ok((Status::Expired, None))).is_none());
        assert!(decision(Ok((Status::Cancelled, None))).is_none());
        assert!(decision(Ok((Status::Answered, None))).is_none());
        assert!(decision(Err(anyhow::anyhow!("uped offline"))).is_none());
    }

    #[test]
    fn directory_and_entry_trust_checks_reject_writable_and_linked_paths() {
        let uid = geteuid().as_raw();
        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let dir_fd = fs::open(
            temp.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        assert!(trusted_directory(&dir_fd, uid).is_ok());

        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(trusted_directory(&dir_fd, uid).is_err());
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();

        let file_path = temp.path().join("ask.ok");
        std::fs::write(&file_path, "test").unwrap();
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let stat = fs::statat(&dir_fd, "ask.ok", fs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
        assert!(trusted_entry(&stat, uid, FileType::RegularFile));
        assert!(!trusted_entry(&stat, uid, FileType::Socket));

        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o664)).unwrap();
        let stat = fs::statat(&dir_fd, "ask.ok", fs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
        assert!(!trusted_entry(&stat, uid, FileType::RegularFile));

        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::hard_link(&file_path, temp.path().join("ask.hardlink")).unwrap();
        let stat = fs::statat(&dir_fd, "ask.ok", fs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
        assert!(!trusted_entry(&stat, uid, FileType::RegularFile));

        let removable = temp.path().join("ephemeral");
        std::fs::create_dir(&removable).unwrap();
        std::fs::set_permissions(&removable, std::fs::Permissions::from_mode(0o755)).unwrap();
        let removable_fd = fs::open(
            &removable,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        assert!(trusted_directory(&removable_fd, uid).is_ok());
        std::fs::remove_dir(&removable).unwrap();
        assert!(trusted_directory(&removable_fd, uid).is_err());
    }
}
