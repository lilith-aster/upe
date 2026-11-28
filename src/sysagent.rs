use crate::ask_password::{Decision, decision};
use crate::client;
use crate::protocol::{
    COMMAND_FRAME, FrameReader, IO_TIMEOUT, Reply, Secret, Source, Status, Submission, encode, send,
};
use anyhow::{Context, Result, ensure};
use rustix::fd::OwnedFd;
use rustix::fs::{self, Mode, OFlags};
use rustix::process::{getegid, geteuid, getgid, getuid};
use std::ffi::OsString;
use std::io;
use std::mem::MaybeUninit;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;
use zbus::proxy::{Builder, CacheProperties};
use zbus::zvariant::OwnedObjectPath;
use zbus::{Connection, Proxy};

const LOGIN1: &str = "org.freedesktop.login1";
const SEAT: &str = "seat0";
const SEAT_PATH: &str = "/org/freedesktop/login1/seat/seat0";
const CHECK_INTERVAL: Duration = Duration::from_millis(500);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[derive(PartialEq, Eq)]
struct ActiveSession {
    id: String,
    path: OwnedObjectPath,
    uid: u32,
}

async fn login_proxy<'a>(
    bus: &Connection,
    path: impl Into<zbus::zvariant::ObjectPath<'a>>,
    interface: &'static str,
) -> zbus::Result<Proxy<'a>> {
    Builder::new(bus)
        .destination(LOGIN1)?
        .path(path.into())?
        .interface(interface)?
        .cache_properties(CacheProperties::No)
        .build()
        .await
}

async fn active_session(bus: &Connection) -> Result<Option<ActiveSession>> {
    let seat = login_proxy(
        bus,
        zbus::zvariant::ObjectPath::try_from(SEAT_PATH)?,
        "org.freedesktop.login1.Seat",
    )
    .await?;
    let (id, path): (String, OwnedObjectPath) = seat.get_property("ActiveSession").await?;
    if id.is_empty() {
        return Ok(None);
    }
    let session = login_proxy(bus, path.clone(), "org.freedesktop.login1.Session").await?;
    let (uid, _): (u32, OwnedObjectPath) = session.get_property("User").await?;
    let (seat_id, _): (String, OwnedObjectPath) = session.get_property("Seat").await?;
    let class: String = session.get_property("Class").await?;
    let state: String = session.get_property("State").await?;
    let active = session.get_property::<bool>("Active").await?;
    let remote = session.get_property::<bool>("Remote").await?;
    if !eligible_user_session(uid, &seat_id, &class, &state, active, remote) {
        return Ok(None);
    }
    let current: (String, OwnedObjectPath) = seat.get_property("ActiveSession").await?;
    if current.0 != id || current.1 != path {
        return Ok(None);
    }
    Ok(Some(ActiveSession { id, path, uid }))
}

fn eligible_user_session(
    uid: u32,
    seat: &str,
    class: &str,
    state: &str,
    active: bool,
    remote: bool,
) -> bool {
    uid != 0
        && uid != u32::MAX
        && seat == SEAT
        && matches!(
            class,
            "user" | "user-early" | "user-light" | "user-early-light"
        )
        && state == "active"
        && active
        && !remote
}

async fn selected_session(bus: &Connection) -> Result<Option<ActiveSession>> {
    tokio::time::timeout(IO_TIMEOUT, active_session(bus))
        .await
        .context("logind query timed out")?
}

enum SessionChange {
    Switched,
    BusError,
}

async fn session_changed(bus: &Connection, expected: &ActiveSession) -> SessionChange {
    loop {
        tokio::time::sleep(CHECK_INTERVAL).await;
        match selected_session(bus).await {
            Ok(Some(current)) if current == *expected => continue,
            Ok(_) => return SessionChange::Switched,
            Err(_) => return SessionChange::BusError,
        }
    }
}

pub async fn forward(submission: Submission) -> Option<Decision> {
    let mut bus: Option<Connection> = None;
    let mut backoff = CHECK_INTERVAL;
    loop {
        if bus.is_none() {
            match tokio::time::timeout(IO_TIMEOUT, Connection::system()).await {
                Ok(Ok(connection)) => bus = Some(connection),
                _ => {
                    tokio::time::sleep(CHECK_INTERVAL).await;
                    continue;
                }
            }
        }
        let Some(conn) = bus.as_ref() else {
            continue;
        };
        let session = match selected_session(conn).await {
            Ok(Some(session)) => session,
            Ok(None) => {
                backoff = CHECK_INTERVAL;
                tokio::time::sleep(CHECK_INTERVAL).await;
                continue;
            }
            Err(_) => {
                // Reconnect on D-Bus transport, timeout, or broker restart errors.
                bus = None;
                backoff = CHECK_INTERVAL;
                tokio::time::sleep(CHECK_INTERVAL).await;
                continue;
            }
        };
        enum Outcome {
            Session(SessionChange),
            Worker(Result<(Status, Option<Secret>)>),
        }
        let outcome = tokio::select! {
            biased;
            change = session_changed(conn, &session) => Outcome::Session(change),
            result = invoke_worker(&session, &submission) => Outcome::Worker(result),
        };
        match outcome {
            Outcome::Session(SessionChange::Switched) => {
                // Seat session switched while waiting; immediately try the new session.
                backoff = CHECK_INTERVAL;
            }
            Outcome::Session(SessionChange::BusError) => {
                bus = None;
                backoff = CHECK_INTERVAL;
                tokio::time::sleep(CHECK_INTERVAL).await;
            }
            Outcome::Worker(Ok((status, secret))) => match selected_session(conn).await {
                Ok(Some(current)) if current == session => {
                    // Only deliver a decision when the same session still owns the seat.
                    return decision(Ok((status, secret)));
                }
                Ok(_) => {
                    // Discard answer/denial from a session that lost the seat right as it replied.
                    backoff = CHECK_INTERVAL;
                }
                Err(_) => {
                    // Could not re-verify seat ownership; discard reply and reconnect.
                    bus = None;
                    backoff = CHECK_INTERVAL;
                    tokio::time::sleep(CHECK_INTERVAL).await;
                }
            },
            Outcome::Worker(Err(_)) => {
                // The seat user may not run uped yet. Do not cancel the native
                // system password prompt; back off while watching for seat changes.
                let change = tokio::select! {
                    biased;
                    change = session_changed(conn, &session) => Some(change),
                    _ = tokio::time::sleep(backoff) => None,
                };
                match change {
                    Some(SessionChange::Switched) => backoff = CHECK_INTERVAL,
                    Some(SessionChange::BusError) => {
                        bus = None;
                        backoff = CHECK_INTERVAL;
                    }
                    None => backoff = (backoff * 2).min(MAX_RETRY_BACKOFF),
                }
            }
        }
    }
}

fn primary_gid(uid: u32) -> Result<u32> {
    let mut bytes = vec![0u8; 16384];
    loop {
        let mut passwd = MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        // getpwuid_r writes to these buffers and keeps no pointers after it returns.
        let error = unsafe {
            libc::getpwuid_r(
                uid,
                passwd.as_mut_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                &mut found,
            )
        };
        if error == libc::ERANGE && bytes.len() < 256 * 1024 {
            bytes.resize(bytes.len() * 2, 0);
            continue;
        }
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error).into());
        }
        ensure!(!found.is_null(), "seat user has no passwd entry");
        // A successful lookup with a non-null result initialized passwd.
        let passwd = unsafe { passwd.assume_init() };
        ensure!(
            passwd.pw_gid != 0 && passwd.pw_gid != u32::MAX,
            "seat user's primary GID is unsafe"
        );
        return Ok(passwd.pw_gid);
    }
}

fn trusted_root_dir(fd: &OwnedFd) -> Result<()> {
    let stat = fs::fstat(fd)?;
    ensure!(
        stat.st_uid == 0 && stat.st_mode & 0o022 == 0,
        "system runtime directory ownership or permissions are unsafe"
    );
    Ok(())
}

fn check_user_runtime_dir(parent: &OwnedFd, name: &str, uid: u32) -> Result<()> {
    let stat = fs::statat(parent, name, fs::AtFlags::SYMLINK_NOFOLLOW)
        .context("checking the active user's runtime directory")?;
    ensure!(
        fs::FileType::from_raw_mode(stat.st_mode) == fs::FileType::Directory
            && stat.st_uid == uid
            && stat.st_mode & 0o777 == 0o700,
        "seat user's runtime directory has unsafe ownership or permissions",
    );
    Ok(())
}

fn verified_user_runtime_dir(uid: u32) -> Result<PathBuf> {
    let root = fs::open("/", DIR_FLAGS, Mode::empty())?;
    trusted_root_dir(&root)?;
    let run = fs::openat(&root, "run", DIR_FLAGS, Mode::empty())?;
    trusted_root_dir(&run)?;
    let user_dir = fs::openat(&run, "user", DIR_FLAGS, Mode::empty())?;
    trusted_root_dir(&user_dir)?;
    let uid_name = uid.to_string();
    check_user_runtime_dir(&user_dir, &uid_name, uid)?;
    Ok(PathBuf::from(format!("/run/user/{uid}")))
}

async fn invoke_worker(
    session: &ActiveSession,
    submission: &Submission,
) -> Result<(Status, Option<Secret>)> {
    let uid = session.uid;
    let gid = tokio::task::spawn_blocking(move || primary_gid(uid)).await??;
    let runtime = verified_user_runtime_dir(uid)?;
    let mut child = worker_command(uid, gid, &runtime).spawn()?;
    {
        let mut input = child
            .stdin
            .take()
            .context("opening the worker input pipe")?;
        send(&mut input, submission).await?;
    }
    let stdout = child
        .stdout
        .take()
        .context("opening the worker output pipe")?;
    let outcome = FrameReader::new(stdout).receive(COMMAND_FRAME).await?;
    let status = tokio::time::timeout(IO_TIMEOUT, child.wait()).await??;
    ensure!(status.success(), "systemd password worker failed");
    match outcome {
        Reply::Outcome { status, secret } => Ok((status, secret)),
        _ => anyhow::bail!("unexpected systemd password worker response"),
    }
}

fn worker_command(uid: u32, gid: u32, runtime: &std::path::Path) -> Command {
    let parent = std::process::id() as libc::pid_t;
    // procfs identifies our currently running executable even if it has been
    // renamed or replaced. The child enters exec with the final credentials.
    let mut command = Command::new("/proc/self/exe");
    command
        .arg("sysagent-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .current_dir("/")
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime)
        .kill_on_drop(true);
    // Only syscalls and stack-only error construction are used after fork.
    unsafe {
        command.pre_exec(move || {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) == -1
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) == -1
                || libc::setgroups(0, std::ptr::null()) == -1
                || libc::setresgid(gid, gid, gid) == -1
                || libc::setresuid(uid, uid, uid) == -1
                || libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGKILL as usize,
                    0usize,
                    0usize,
                    0usize,
                ) == -1
            {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            Ok(())
        });
    }
    command
}

fn verify_dropped_privileges(status: &str, uid: u32, gid: u32) -> bool {
    if uid == 0 || gid == 0 {
        return false;
    }
    let field = |prefix: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .map(str::trim)
    };
    let all_eq = |prefix: &str, expected: u32| {
        field(prefix).is_some_and(|values| {
            let mut parsed = values.split_whitespace().map(str::parse::<u32>);
            (0..4).all(|_| parsed.next() == Some(Ok(expected))) && parsed.next().is_none()
        })
    };
    let cap_zero = |prefix: &str| {
        field(prefix).is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|byte| byte == b'0'))
    };
    all_eq("Uid:", uid)
        && all_eq("Gid:", gid)
        && cap_zero("CapEff:")
        && cap_zero("CapPrm:")
        && cap_zero("CapAmb:")
        && field("NoNewPrivs:") == Some("1")
}

pub async fn worker(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    ensure!(args.next().is_none(), "sysagent-worker takes no arguments");
    let uid = geteuid().as_raw();
    let gid = getegid().as_raw();
    let status =
        std::fs::read_to_string("/proc/self/status").context("reading worker privilege status")?;
    ensure!(
        !geteuid().is_root()
            && geteuid() == getuid()
            && getgid().as_raw() != 0
            && getegid() == getgid()
            && rustix::process::getgroups()?.is_empty()
            && verify_dropped_privileges(&status, uid, gid),
        "systemd password worker requires dropped credentials"
    );
    // This is an ordinary executable, so exec resets dumpability even when
    // the parent called setresuid before invoking it.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    let submission: Submission = tokio::time::timeout(
        IO_TIMEOUT,
        FrameReader::new(tokio::io::stdin()).receive(COMMAND_FRAME),
    )
    .await??;
    ensure!(
        submission.source == Source::Sysagent,
        "invalid systemd password worker request"
    );
    let (status, secret) = client::submit(submission).await?;
    let frame = encode(Reply::Outcome { status, secret })?;
    client::stdout_bytes(&frame)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        DIR_FLAGS, check_user_runtime_dir, eligible_user_session, verify_dropped_privileges,
    };
    use rustix::fs::{self, Mode};
    use rustix::process::geteuid;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn only_active_local_interactive_users_receive_system_password_requests() {
        for class in ["user", "user-early", "user-light", "user-early-light"] {
            assert!(eligible_user_session(
                1000, "seat0", class, "active", true, false
            ));
        }
        for class in [
            "",
            "greeter",
            "lock-screen",
            "manager",
            "background",
            "user-incomplete",
        ] {
            assert!(!eligible_user_session(
                1000, "seat0", class, "active", true, false
            ));
        }
        for state in ["", "online", "closing", "lingering"] {
            assert!(!eligible_user_session(
                1000, "seat0", "user", state, true, false
            ));
        }
        for (uid, seat, active, remote) in [
            (0, "seat0", true, false),
            (u32::MAX, "seat0", true, false),
            (1000, "seat1", true, false),
            (1000, "", true, false),
            (1000, "seat0", false, false),
            (1000, "seat0", true, true),
        ] {
            assert!(!eligible_user_session(
                uid, seat, "user", "active", active, remote
            ));
        }
    }

    #[test]
    fn worker_privilege_verification_requires_dropped_ids_caps_and_nnp() {
        let clean = "\
Uid:\t1000\t1000\t1000\t1000\n\
Gid:\t1000\t1000\t1000\t1000\n\
NoNewPrivs:\t1\n\
CapPrm:\t0000000000000000\n\
CapEff:\t0000000000000000\n\
CapAmb:\t0000000000000000\n";
        assert!(verify_dropped_privileges(clean, 1000, 1000));
        assert!(!verify_dropped_privileges(clean, 0, 1000));
        assert!(!verify_dropped_privileges(clean, 1000, 0));

        let bad_cases = [
            // Saved UID still root
            clean.replace("1000\t1000\t1000\t1000", "1000\t1000\t0\t1000"),
            // Effective cap retained
            clean.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000080"),
            // Permitted cap retained
            clean.replace("CapPrm:\t0000000000000000", "CapPrm:\t0000000000000040"),
            // Ambient cap retained
            clean.replace("CapAmb:\t0000000000000000", "CapAmb:\t0000000000000001"),
            // NoNewPrivs not set
            clean.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
        ];
        for status in bad_cases {
            assert!(!verify_dropped_privileges(&status, 1000, 1000));
        }
    }

    #[test]
    fn user_runtime_dir_check_rejects_symlinks_and_loose_modes() {
        let uid = geteuid().as_raw();
        let temp = tempfile::tempdir().unwrap();
        let parent = fs::open(temp.path(), DIR_FLAGS, Mode::empty()).unwrap();
        let good = temp.path().join("good");
        std::fs::create_dir(&good).unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check_user_runtime_dir(&parent, "good", uid).is_ok());

        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_user_runtime_dir(&parent, "good", uid).is_err());

        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&good, temp.path().join("link")).unwrap();
        assert!(check_user_runtime_dir(&parent, "link", uid).is_err());
    }
}
