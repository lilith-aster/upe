use crate::client;
use crate::protocol::{
    Frontend, Kind, MAX_SECRET, REPLY_FRAME, Reply, Request, Secret, Snapshot, printable,
};
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{Mode, OFlags, open};
use rustix::process::getpgrp;
use rustix::termios::{
    OptionalActions, QueueSelector, Termios, tcflush, tcgetattr, tcgetpgrp, tcsetattr,
};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::time::timeout;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub fn controlling_tty() -> Result<File> {
    open(
        "/dev/tty",
        OFlags::RDWR | OFlags::NOCTTY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map(File::from)
    .context("upe prompt needs a foreground controlling terminal (use ssh -t)")
}

fn check_foreground(file: &File) -> Result<()> {
    ensure!(
        tcgetpgrp(file).is_ok_and(|group| group == getpgrp()),
        "upe prompt needs a foreground controlling terminal (use ssh -t)"
    );
    Ok(())
}

struct Terminal {
    fd: AsyncFd<File>,
    original: Termios,
    alternate: bool,
}

impl Terminal {
    async fn enter(file: File, alternate: bool) -> Result<Self> {
        check_foreground(&file)?;
        // SAFETY: File owns an open descriptor and its descriptor cannot change.
        let fd = unsafe { AsyncFd::register(file)? };
        let original = tcgetattr(fd.get_ref())?;
        let mut raw = original.clone();
        raw.make_raw();
        tcflush(fd.get_ref(), QueueSelector::IFlush)?;
        tcsetattr(fd.get_ref(), OptionalActions::Now, &raw)?;
        let terminal = Self {
            fd,
            original,
            alternate,
        };
        if terminal.alternate {
            terminal.write(b"\x1b[?1049h").await?;
        }
        Ok(terminal)
    }

    async fn write(&self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            let mut ready = self.fd.writable().await?;
            match ready.try_io(|fd| rustix::io::write(fd.get_ref(), bytes).map_err(Into::into)) {
                Ok(Ok(0)) => bail!("writing to the controlling terminal made no progress"),
                Ok(Ok(count)) => bytes = &bytes[count..],
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(error)) => {
                    return Err(error).context("writing to the controlling terminal");
                }
                Err(_) => {}
            }
        }
        Ok(())
    }

    fn discard_input(&self) -> Result<()> {
        check_foreground(self.fd.get_ref())?;
        Ok(tcflush(self.fd.get_ref(), QueueSelector::IFlush)?)
    }

    async fn read_key(&self, byte: &mut [u8; 1]) -> Result<Key> {
        self.read(byte).await?;
        if byte[0] != 27 {
            return Ok(Key::Byte(byte[0]));
        }
        // Let Escape skip the request without treating a terminal's
        // bracketed-paste wrapper as Escape followed by password input.
        let paste_marker = async {
            for expected in b"[20" {
                self.read(byte).await?;
                if byte[0] != *expected {
                    return Ok(Key::Escape);
                }
            }
            self.read(byte).await?;
            let marker = byte[0];
            self.read(byte).await?;
            Ok(match (marker, byte[0]) {
                (b'0', b'~') => Key::Paste(true),
                (b'1', b'~') => Key::Paste(false),
                _ => Key::Escape,
            })
        };
        timeout(Duration::from_millis(50), paste_marker)
            .await
            .unwrap_or(Ok(Key::Escape))
    }

    async fn read(&self, byte: &mut [u8; 1]) -> Result<()> {
        loop {
            let mut ready = self.fd.readable().await?;
            match ready
                .try_io(|fd| rustix::io::read(fd.get_ref(), &mut byte[..]).map_err(Into::into))
            {
                Ok(Ok(1)) => return Ok(()),
                Ok(Ok(_)) => bail!("controlling terminal disconnected"),
                Ok(Err(error)) if error.kind() != io::ErrorKind::Interrupted => {
                    return Err(error.into());
                }
                _ => {}
            }
        }
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // If the shell changed the foreground group, SIGTTOU must not stop
        // the process while it is flushing secret input and restoring termios.
        // SAFETY: These calls use initialized signal sets on the current thread.
        unsafe {
            let mut set = std::mem::zeroed();
            let mut original = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGTTOU);
            let blocked = libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut original) == 0;
            let _ = tcflush(self.fd.get_ref(), QueueSelector::IFlush);
            let _ = tcsetattr(self.fd.get_ref(), OptionalActions::Now, &self.original);
            let mut remaining = if self.alternate {
                b"\x1b[?1049l".as_slice()
            } else {
                b"\r\n".as_slice()
            };
            while !remaining.is_empty() {
                match rustix::io::write(self.fd.get_ref(), remaining) {
                    Ok(0) => break,
                    Ok(count) => remaining = &remaining[count..],
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(_) => break,
                }
            }
            if blocked {
                libc::pthread_sigmask(libc::SIG_SETMASK, &original, std::ptr::null_mut());
            }
        }
    }
}

pub async fn run(restore_screen: bool) -> Result<()> {
    let file = controlling_tty()?;
    check_foreground(&file)?;
    let alternate = restore_screen && std::env::var_os("TERM").is_some_and(|term| term != "dumb");
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let mut quit = signal(SignalKind::quit())?;
    let mut stop = signal(SignalKind::from_raw(libc::SIGTSTP))?;
    let mut background_output = signal(SignalKind::from_raw(libc::SIGTTOU))?;
    let mut background_input = signal(SignalKind::from_raw(libc::SIGTTIN))?;

    tokio::select! {
        biased;
        _ = interrupt.recv() => Ok(()),
        _ = terminate.recv() => Ok(()),
        _ = hangup.recv() => Ok(()),
        _ = quit.recv() => Ok(()),
        _ = stop.recv() => Ok(()),
        _ = background_output.recv() => Ok(()),
        _ = background_input.recv() => Ok(()),
        result = run_prompt(file, alternate) => result,
    }
}

async fn run_prompt(file: File, alternate: bool) -> Result<()> {
    let mut reader = client::subscribe().await?;
    let Reply::Snapshot { snapshot } = client::reply(&mut reader).await? else {
        bail!("unexpected subscription reply from uped");
    };
    if snapshot.pending.is_empty() {
        return Ok(());
    }

    let (sender, receiver) = watch::channel(snapshot);
    let reader = tokio::spawn(async move {
        while let Ok(Reply::Snapshot { snapshot }) = reader.receive(REPLY_FRAME).await {
            if sender.send(snapshot).is_err() {
                break;
            }
        }
    });
    struct AbortReader(tokio::task::JoinHandle<()>);
    impl Drop for AbortReader {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _reader = AbortReader(reader);
    interact(Terminal::enter(file, alternate).await?, receiver).await
}

async fn interact(terminal: Terminal, mut updates: watch::Receiver<Arc<Snapshot>>) -> Result<()> {
    let mut skipped = HashSet::<Uuid>::new();
    let mut previous_error = None;
    loop {
        let request = updates
            .borrow_and_update()
            .pending
            .iter()
            .find(|request| !skipped.contains(&request.id))
            .cloned();
        let Some(request) = request else {
            return Ok(());
        };
        terminal.discard_input()?;
        let notice = previous_error.take().filter(|(id, _)| *id == request.id);
        show(
            &terminal,
            &request,
            notice.as_ref().map(|(_, text): &(_, String)| text.as_str()),
        )
        .await?;

        let Some(decision) = input(&terminal, &request, &mut updates).await? else {
            continue;
        };
        let id = request.id.to_string();
        let command = match decision {
            Decision::Answer(secret) => Frontend::PromptAnswer { id, secret },
            Decision::Deny => Frontend::PromptDeny { id },
            Decision::Skip => {
                skipped.insert(request.id);
                continue;
            }
        };

        if let Err(error) = client::change(command).await
            && client::snapshot()
                .await?
                .pending
                .iter()
                .any(|item| item.id == request.id)
        {
            previous_error = Some((request.id, error.to_string()));
            continue;
        }
        skipped.insert(request.id);
    }
}

async fn show(terminal: &Terminal, request: &Request, notice: Option<&str>) -> Result<()> {
    let submission = &request.submission;
    let (exe, unit) = request.requester();
    let mut out = String::new();
    if terminal.alternate {
        out.push_str("\x1b[H\x1b[2J");
    }
    let _ = writeln!(
        out,
        "\r\nupe: {} [{}]\r",
        submission.source.as_str(),
        request.short_id()
    );
    for detail in exe.into_iter().chain(unit) {
        let _ = writeln!(out, "  {}\r", printable(detail));
    }
    if let Some(hint) = &submission.context.ask_password {
        let _ = writeln!(out, "  requester PID {}\r", hint.pid);
        if let Some(id) = &hint.id {
            let _ = writeln!(out, "  {}\r", printable(id));
        }
    }
    for detail in [
        submission.context.polkit_action.as_deref(),
        submission.context.keyinfo.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if !detail.is_empty() {
            let _ = writeln!(out, "  {}\r", printable(detail));
        }
    }
    for detail in [
        &submission.title,
        &submission.description,
        &submission.error,
        &submission.prompt,
    ] {
        if !detail.is_empty() {
            let _ = writeln!(out, "  {}\r", printable(detail));
        }
    }
    if let Some(notice) = notice {
        let _ = writeln!(out, "  {}\r", printable(notice));
    }
    let enter = if submission.kind == Kind::Secret {
        "enter password"
    } else {
        "approve"
    };
    let _ = writeln!(out, "Enter to {enter}, n to deny, Esc or Ctrl-C to skip\r");
    terminal.write(out.as_bytes()).await
}

enum Key {
    Byte(u8),
    Escape,
    Paste(bool),
}

enum Decision {
    Answer(Option<Secret>),
    Deny,
    Skip,
}

async fn input(
    terminal: &Terminal,
    request: &Request,
    updates: &mut watch::Receiver<Arc<Snapshot>>,
) -> Result<Option<Decision>> {
    let mut draft = Zeroizing::new(Vec::with_capacity(MAX_SECRET));
    let mut reading_secret = false;
    let mut pasting = false;
    let mut overflow = false;
    let mut byte = Zeroizing::new([0_u8; 1]);
    loop {
        let key = {
            let read = terminal.read_key(&mut byte);
            tokio::pin!(read);
            loop {
                tokio::select! {
                    biased;
                    changed = updates.changed() => {
                        changed.context("uped disconnected")?;
                        if !updates.borrow_and_update().pending.iter().any(|item| item.id == request.id) {
                            return Ok(None);
                        }
                    }
                    result = &mut read => break result?,
                }
            }
        };
        byte.zeroize();
        match key {
            Key::Paste(active) => pasting = active,
            Key::Escape if !pasting => return Ok(Some(Decision::Skip)),
            Key::Byte(3) => return Ok(Some(Decision::Skip)),
            Key::Byte(b'n' | b'N') if !reading_secret && !pasting => {
                return Ok(Some(Decision::Deny));
            }
            Key::Byte(b'\r' | b'\n') if !pasting => {
                if reading_secret {
                    if overflow {
                        overflow = false;
                        draft.zeroize();
                        terminal
                            .write(b"\r\nPassword too long. Re-enter password: ")
                            .await?;
                        continue;
                    }
                    return Ok(Some(Decision::Answer(Some(Secret::new(draft)?))));
                }
                if request.submission.kind != Kind::Secret {
                    return Ok(Some(Decision::Answer(None)));
                }
                reading_secret = true;
                terminal.write(b"Password: ").await?;
            }
            Key::Byte(8 | 127) if reading_secret && !pasting => {
                while let Some(last) = draft.last_mut() {
                    let continuation = *last & 0xc0 == 0x80;
                    last.zeroize();
                    draft.pop();
                    if !continuation {
                        break;
                    }
                }
            }
            Key::Byte(21) if reading_secret && !pasting => {
                overflow = false;
                draft.zeroize();
            }
            Key::Byte(key @ (32..=126 | 128..=255)) if reading_secret => {
                if draft.len() < MAX_SECRET && !overflow {
                    draft.push(key);
                } else {
                    overflow = true;
                }
            }
            _ => {}
        }
    }
}
