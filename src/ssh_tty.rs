use crate::{prompt, runtime};
use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use rustix::fd::{AsRawFd, OwnedFd};
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags, fstat, mkdirat, openat, openat2,
    renameat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal, geteuid, pidfd_open, pidfd_send_signal};
use rustix::termios::{Winsize, tcgetsid, tcgetwinsize, ttyname};
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, OsStr};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path};
use uuid::Uuid;

const REGISTRY: &str = "ttys";
const PTS: &str = "/dev/pts";
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Shell {
    Bash,
    Zsh,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Action {
    Check,
    Register,
    Unregister,
}

impl Shell {
    fn program(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
        }
    }
}

pub fn shell_init(shell: Shell) -> Result<()> {
    let exe = std::env::current_exe()?;
    let exe = exe.to_str().context("upe path is not UTF-8")?;
    println!("__upe_bin='{}'", exe.replace(char::from(39), "'\"'\"'"));
    print!(
        "{}",
        match shell {
            Shell::Bash => include_str!("ssh_tty/bash.sh"),
            Shell::Zsh => include_str!("ssh_tty/zsh.sh"),
        }
    );
    Ok(())
}

fn verify_private_dir(fd: &OwnedFd) -> Result<()> {
    let stat = fstat(fd)?;
    ensure!(
        stat.st_uid == geteuid().as_raw() && stat.st_mode & 0o777 == 0o700,
        "the SSH registry requires directories owned by this user with mode 0700"
    );
    Ok(())
}

fn subdirectory(fd: &OwnedFd, name: &str, create: bool) -> Result<OwnedFd, Errno> {
    if create {
        match mkdirat(fd, name, Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(error),
        }
    }
    openat(fd, name, DIRECTORY_FLAGS, Mode::empty())
}

fn open_registry(create: bool) -> Result<Option<OwnedFd>> {
    let runtime = runtime::user_runtime_dir()?;
    ensure!(
        !runtime
            .components()
            .any(|part| part == Component::ParentDir),
        "XDG_RUNTIME_DIR must not contain parent directory traversal"
    );
    let result = (|| {
        let base = openat2(
            CWD,
            &runtime,
            DIRECTORY_FLAGS,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        verify_private_dir(&base)?;
        let upe = subdirectory(&base, "upe", create)?;
        verify_private_dir(&upe)?;
        let registry = subdirectory(&upe, REGISTRY, create)?;
        verify_private_dir(&registry)?;
        Ok::<_, anyhow::Error>(registry)
    })();
    match result {
        Ok(registry) => Ok(Some(registry)),
        Err(error) if !create && error.downcast_ref::<Errno>() == Some(&Errno::NOENT) => Ok(None),
        Err(error) => Err(error).context("opening the SSH terminal registry"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
struct Device {
    rdev: u64,
    fs: u64,
    inode: u64,
}

impl Device {
    fn read(file: &OwnedFd) -> Result<Self> {
        let stat = fstat(file)?;
        ensure!(
            FileType::from_raw_mode(stat.st_mode).is_char_device()
                && stat.st_uid == geteuid().as_raw(),
            "SSH terminal is not a character device owned by this user"
        );
        Ok(Self {
            rdev: stat.st_rdev as u64,
            fs: stat.st_dev as u64,
            inode: stat.st_ino as u64,
        })
    }
}

#[derive(Deserialize, Serialize)]
struct Registration {
    shell: Shell,
    tty: String,
    device: Device,
    ssh_connection: String,
}

fn terminal_number(path: &Path) -> Option<&str> {
    let name = path.strip_prefix(PTS).ok()?.to_str()?;
    (!name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit())).then_some(name)
}

fn open_terminal(digits: &str) -> Result<OwnedFd> {
    let directory = openat2(
        CWD,
        PTS,
        DIRECTORY_FLAGS,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    let dir_stat = fstat(&directory)?;
    let terminal = openat(
        directory,
        digits,
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let stat = fstat(&terminal)?;
    ensure!(
        stat.st_dev == dir_stat.st_dev,
        "SSH terminal is not inside {PTS}"
    );
    Ok(terminal)
}

struct Process {
    group: i32,
    session: i32,
    terminal: u64,
    foreground: i32,
    start: u64,
    caught: u64,
    ignored: u64,
}

impl Process {
    fn read(pid: Pid, shell: Shell) -> Result<Self> {
        let proc = Path::new("/proc").join(pid.as_raw_nonzero().to_string());
        let exe = fs::read_link(proc.join("exe"))?;
        ensure!(
            exe.file_name() == Some(OsStr::new(shell.program())),
            "registered process is not {}",
            shell.program()
        );
        let stat = fs::read_to_string(proc.join("stat"))?;
        let (_, fields) = stat.rsplit_once(')').context("invalid /proc stat")?;
        let fields: Vec<_> = fields.split_ascii_whitespace().take(20).collect();
        ensure!(fields.len() == 20, "invalid /proc stat");
        let terminal = fields[4].parse::<i32>()? as u32;
        // proc encodes tty_nr with the same compact major/minor layout as TIOCGDEV.
        let status = fs::read_to_string(proc.join("status"))?;
        let status_field = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .map(str::trim)
                .context("incomplete /proc status")
        };
        let euid = geteuid().as_raw();
        let mut uids = status_field("Uid:")?.split_ascii_whitespace();
        ensure!(
            [uids.next(), uids.next()]
                .into_iter()
                .all(|id| id.and_then(|id| id.parse::<u32>().ok()) == Some(euid)),
            "SSH shell belongs to another user"
        );
        Ok(Self {
            group: fields[2].parse()?,
            session: fields[3].parse()?,
            terminal: u64::from(terminal),
            foreground: fields[5].parse()?,
            start: fields[19].parse()?,
            caught: u64::from_str_radix(status_field("SigCgt:")?, 16)?,
            ignored: u64::from_str_radix(status_field("SigIgn:")?, 16)?,
        })
    }

    fn catches(&self, signal: i32) -> bool {
        self.caught & (1 << (signal - 1)) != 0
    }

    fn ignores(&self, signal: i32) -> bool {
        self.ignored & (1 << (signal - 1)) != 0
    }
}

fn registration_name(pid: Pid, start: u64) -> String {
    format!("{}-{start}", pid.as_raw_nonzero())
}

fn registration_process(name: &CStr) -> Option<(Pid, u64)> {
    let (pid, start) = name.to_str().ok()?.split_once('-')?;
    let pid = Pid::from_raw(pid.parse().ok()?)?;
    let start = start.parse().ok()?;
    (registration_name(pid, start).as_bytes() == name.to_bytes()).then_some((pid, start))
}

pub fn shell_tty(action: Action, shell: Shell, pid: i32) -> Result<()> {
    let pid = Pid::from_raw(pid).context("invalid shell PID")?;
    ensure!(
        rustix::process::getppid() == Some(pid),
        "SSH terminal setup must run from the interactive shell"
    );
    let _pidfd = pidfd_open(pid, PidfdFlags::empty())?;
    let terminal = prompt::controlling_tty()?;
    let status = Process::read(pid, shell)?;
    let session = tcgetsid(&terminal)?.as_raw_nonzero().get();
    ensure!(
        status.session == session,
        "shell does not own this terminal session"
    );
    let name = registration_name(pid, status.start);
    match action {
        Action::Unregister => {
            if let Some(registry) = open_registry(false)? {
                match unlinkat(registry, name, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Action::Check => match shell {
            Shell::Bash => {
                // Bash 5.3 Readline always catches SIGUSR1 in C, so check SigIgn
                // for both signals and ensure SIGURG is not already caught.
                ensure!(
                    !status.ignores(libc::SIGUSR1)
                        && !status.ignores(libc::SIGURG)
                        && !status.catches(libc::SIGURG),
                    "SSH terminal hook left the existing USR1 or URG handler in place"
                );
            }
            Shell::Zsh => {
                ensure!(
                    !status.catches(libc::SIGUSR1) && !status.ignores(libc::SIGUSR1),
                    "SSH terminal hook left the existing USR1 handler in place"
                );
            }
        },
        Action::Register => {
            ensure!(
                status.catches(libc::SIGUSR1)
                    && (shell != Shell::Bash || status.catches(libc::SIGURG)),
                "SSH shell must install its signal handlers first"
            );
            let ssh_connection =
                std::env::var("SSH_CONNECTION").context("SSH_CONNECTION is missing")?;
            ensure!(
                !ssh_connection.trim().is_empty() && ssh_connection.len() <= 4096,
                "invalid SSH_CONNECTION"
            );
            let tty = [
                terminal.as_raw_fd(),
                std::io::stdin().as_raw_fd(),
                std::io::stderr().as_raw_fd(),
                std::io::stdout().as_raw_fd(),
            ]
            .into_iter()
            // SAFETY: The controlling terminal and standard descriptors stay open here.
            .filter_map(|fd| {
                ttyname(
                    unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) },
                    Vec::new(),
                )
                .ok()
            })
            .filter_map(|path| path.into_string().ok())
            .chain(std::env::var("SSH_TTY").ok())
            .find_map(|path| {
                let number = terminal_number(Path::new(&path))?;
                let device = Device::read(&open_terminal(number).ok()?).ok()?;
                (device.rdev == status.terminal).then_some((path, device))
            })
            .context("could not identify the controlling SSH terminal")?;
            let registry = open_registry(true)?.context("missing SSH terminal registry")?;
            let registration = Registration {
                shell,
                tty: tty.0,
                device: tty.1,
                ssh_connection,
            };
            write_registration(&registry, &name, &registration)?;
        }
    }
    Ok(())
}

fn write_registration(registry: &OwnedFd, name: &str, registration: &Registration) -> Result<()> {
    let temporary = format!(".{}", Uuid::new_v4());
    let fd = openat(
        registry,
        &temporary,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    let result = (|| {
        serde_json::to_writer(File::from(fd), registration)?;
        renameat(registry, &temporary, registry, name)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = unlinkat(registry, &temporary, AtFlags::empty());
    }
    result
}

fn read_registration(registry: &OwnedFd, name: &CStr) -> Result<Registration> {
    let file = openat(
        registry,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let stat = fstat(&file)?;
    ensure!(
        FileType::from_raw_mode(stat.st_mode).is_file()
            && stat.st_uid == geteuid().as_raw()
            && stat.st_mode & 0o777 == 0o600
            && stat.st_nlink == 1,
        "invalid SSH terminal registration"
    );
    let mut bytes = Vec::new();
    File::from(file).take(8192).read_to_end(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn signal_ttys() -> Result<()> {
    let Some(registry) = open_registry(false)? else {
        return Ok(());
    };
    let line = announcement_line();
    for entry in Dir::read_from(&registry)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some((pid, start)) = registration_process(name) else {
            continue;
        };
        if notify_terminal(&registry, name, pid, start, &line).is_err() {
            let _ = unlinkat(&registry, name, AtFlags::empty());
        }
    }
    Ok(())
}

fn notify_terminal(
    registry: &OwnedFd,
    name: &CStr,
    pid: Pid,
    start: u64,
    line: &str,
) -> Result<()> {
    let pidfd = pidfd_open(pid, PidfdFlags::empty())?;
    let record = read_registration(registry, name)?;
    let number = terminal_number(Path::new(&record.tty)).context("invalid SSH terminal path")?;
    let terminal = open_terminal(number)?;
    let device = Device::read(&terminal)?;
    // Readline in Bash 5.3 catches USR1 itself and re-raises it with default
    // disposition when there is no shell trap. Only Bash can check its trap
    // table, so use the harmless URG to ask it to dispatch the prompt.
    let (wake, raw_wake) = match record.shell {
        Shell::Bash => (Signal::URG, libc::SIGURG),
        Shell::Zsh => (Signal::USR1, libc::SIGUSR1),
    };
    let validate = || -> Result<Process> {
        let process = Process::read(pid, record.shell)?;
        ensure!(
            process.start == start && process.terminal == device.rdev && device == record.device,
            "stale SSH terminal registration"
        );
        ensure!(
            process.catches(raw_wake) && process.catches(libc::SIGUSR1),
            "SSH shell no longer catches the notification signal"
        );
        Ok(process)
    };
    validate()?;
    let winsize = tcgetwinsize(&terminal).ok();
    let announcement = format_announcement(line, winsize.as_ref());
    let mut file = File::from(terminal);
    match file.write_all(announcement.as_bytes()) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
        Err(error) => return Err(error.into()),
    }
    let process = validate()?;
    pidfd_send_signal(&pidfd, wake)?;
    if record.shell == Shell::Bash
        && process.group == process.foreground
        && !process.ignores(libc::SIGWINCH)
    {
        let _ = pidfd_send_signal(&pidfd, Signal::WINCH);
    }
    Ok(())
}

fn sanitize_word(word: &str) -> String {
    word.chars()
        .take(160)
        .flat_map(char::escape_default)
        .collect()
}

fn announcement_line() -> String {
    let source = std::env::var("UPE_SOURCE")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "request".into());
    let mut line = format!("upe: {}", sanitize_word(&source));
    for (requester, origin) in [
        ("UPE_REQUESTER_EXE", "UPE_ORIGIN_EXE"),
        ("UPE_REQUESTER_UNIT", "UPE_ORIGIN_UNIT"),
    ] {
        if let Ok(value) = std::env::var(requester).or_else(|_| std::env::var(origin))
            && !value.is_empty()
        {
            line.push(' ');
            line.push_str(&sanitize_word(&value));
        }
    }
    line
}

fn format_announcement(line: &str, winsize: Option<&Winsize>) -> String {
    let columns = winsize.map(|size| size.ws_col).unwrap_or(0);
    let fitted = if columns >= 20 {
        truncate_display(line, usize::from(columns - 1))
    } else {
        line.to_owned()
    };
    let single_row = winsize.is_some_and(|size| size.ws_row == 1);
    if single_row {
        format!("\x1b7\r\n{fitted}\x07\x1b8")
    } else {
        // Index + Reverse Index scrolls one line up front when on the bottom row
        // so DECSC/DECRC returns to the prompt line instead of the notice itself.
        format!("\x1bD\x1bM\x1b7\r\n{fitted}\x07\x1b8")
    }
}

fn truncate_display(text: &str, max_columns: usize) -> String {
    let width = |ch: char| if ch.is_ascii() { 1 } else { 2 };
    if text.chars().map(width).sum::<usize>() <= max_columns {
        return text.to_owned();
    }
    let budget = max_columns.saturating_sub(3);
    let mut out = String::new();
    let mut used = 0;
    for ch in text.chars() {
        let w = width(ch);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push_str("...");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_escapes_control_and_bidi_sequences() {
        let escaped = sanitize_word("/bin/test\x1b[31m\n\u{202e}");
        assert!(!escaped.contains('\x1b'));
        assert!(!escaped.contains('\n'));
        assert!(!escaped.contains('\u{202e}'));
        assert!(escaped.contains("\\u{1b}[31m"));
        assert!(escaped.contains("\\u{202e}"));
    }

    #[test]
    fn announcement_fits_terminal_width_and_uses_scroll_safe_cursor_restore() {
        let long = "upe: sysagent ".to_owned() + &"a".repeat(120);
        let size = Winsize {
            ws_row: 24,
            ws_col: 40,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let formatted = format_announcement(&long, Some(&size));
        assert!(formatted.starts_with("\x1bD\x1bM\x1b7\r\n"));
        assert!(formatted.ends_with("\x07\x1b8"));
        let visible = formatted
            .strip_prefix("\x1bD\x1bM\x1b7\r\n")
            .unwrap()
            .strip_suffix("\x07\x1b8")
            .unwrap();
        assert_eq!(visible.len(), 39);
        assert!(visible.ends_with("..."));
    }

    #[test]
    fn registration_name_round_trips_strictly() {
        let pid = Pid::from_raw(1234).unwrap();
        let valid = std::ffi::CString::new(registration_name(pid, 99)).unwrap();
        assert_eq!(registration_process(&valid), Some((pid, 99)));
        for invalid in [
            b"0-99\0".as_slice(),
            b"1234-099\0",
            b"1234-abc\0",
            b".tmp\0",
        ] {
            let name = CStr::from_bytes_with_nul(invalid).unwrap();
            assert_eq!(registration_process(name), None);
        }
    }
}
