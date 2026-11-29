use crate::config::{Hook, Mode, Serve};
use crate::pinentry::{MAX_LINE, escape, escaped_byte, push_escaped};
use crate::protocol::{Kind, MAX_SECRET, Request, Secret};
use anyhow::{Context, Result, bail, ensure};
use rustix::io::Errno;
use rustix::process::{
    Pid, PidfdFlags, Signal, WaitId, WaitIdOptions, kill_process_group, pidfd_open, waitid,
};
use std::borrow::Cow;
use std::io::{ErrorKind, Write};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest, unix::AsyncFd};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::watch;
use zeroize::{Zeroize, Zeroizing};

const TERMINATION_GRACE: Duration = Duration::from_millis(250);

pub enum Decision {
    Answer(Option<Secret>),
    Deny,
}

pub struct Job {
    request: Arc<Request>,
    mode: Mode,
    group: Group,
    cancelled: watch::Receiver<()>,
}

impl Job {
    pub fn start(
        serve: &Serve,
        request: Arc<Request>,
        cancelled: watch::Receiver<()>,
    ) -> Result<Self> {
        let mut command = Command::new(&serve.command[0]);
        command.args(&serve.command[1..]).envs(&serve.env);
        set_request_env(&mut command, &request);
        command.stdin(Stdio::piped()).stdout(
            if serve.mode == Mode::Pinentry || request.submission.kind == Kind::Secret {
                Stdio::piped()
            } else {
                Stdio::null()
            },
        );
        Ok(Self {
            request,
            mode: serve.mode,
            group: Group::spawn(command)?,
            cancelled,
        })
    }

    pub async fn run(mut self, decide: impl FnOnce(Decision)) {
        let decision = tokio::select! {
            biased;
            _ = self.cancelled.changed() => None,
            result = interact(&mut self.group, self.mode, &self.request) => result.ok(),
        };
        if let Some(decision) = decision {
            decide(decision);
        }
        self.group.cleanup().await;
    }
}

pub async fn run_hook(hook: &Hook, request: &Request, mut shutdown: watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    let mut command = Command::new(&hook.on_request[0]);
    command
        .args(&hook.on_request[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    set_request_env(&mut command, request);
    let Ok(mut group) = Group::spawn(command) else {
        log_hook("could not start");
        return;
    };
    tokio::select! {
        biased;
        _ = shutdown.wait_for(|ending| *ending) => {},
        result = tokio::time::timeout(Duration::from_secs(hook.timeout_secs), group.exit_code()) => {
            match result {
                Ok(Ok(Some(0))) => {}
                Ok(_) => log_hook("failed"),
                Err(_) => log_hook("timed out"),
            }
        }
    }
    group.cleanup().await;
}

pub fn log_hook(message: &str) {
    let _ = writeln!(std::io::stderr(), "upe: request hook {message}");
}

fn set_request_env(command: &mut Command, request: &Request) {
    let submission = &request.submission;
    command
        .env("UPE_ID", request.id.to_string())
        .env("UPE_KIND", submission.kind.as_str())
        .env("UPE_SOURCE", submission.source.as_str());
    for (name, value) in [
        ("UPE_PROMPT", Some(submission.prompt.as_str())),
        ("UPE_DESC", Some(submission.description.as_str())),
        ("UPE_ORIGIN_EXE", request.origin.exe.as_deref()),
        ("UPE_ORIGIN_UNIT", request.origin.unit.as_deref()),
        (
            "UPE_POLKIT_ACTION",
            submission.context.polkit_action.as_deref(),
        ),
    ] {
        let value = value.unwrap_or("");
        if value.contains('\0') {
            command.env(name, value.replace('\0', "\u{fffd}"));
        } else {
            command.env(name, value);
        }
    }
}

struct Group {
    child: Child,
    leader: Option<Pid>,
}

impl Group {
    fn spawn(mut command: Command) -> Result<Self> {
        command
            .stderr(Stdio::null())
            .process_group(0)
            .kill_on_drop(true);
        let child = command.spawn()?;
        let leader = child
            .id()
            .and_then(|id| Pid::from_raw(id as i32))
            .context("command has no PID")?;
        Ok(Self {
            child,
            leader: Some(leader),
        })
    }

    async fn exit_code(&self) -> Result<Option<i32>> {
        let leader = self.leader.context("command has no process group")?;
        // Observe an exit without reaping the leader until after group cleanup.
        // Its PID remains reserved even when it exits before its descendants.
        let pidfd = pidfd_open(leader, PidfdFlags::empty()).ok().and_then(|fd| {
            // SAFETY: The OwnedFd remains open inside AsyncFd and exposes a stable fd.
            unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE).ok() }
        });
        loop {
            match waitid(
                WaitId::Pid(leader),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
            ) {
                Ok(Some(status)) => return Ok(status.exit_status()),
                Ok(None) => {}
                Err(Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
            if let Some(fd) = &pidfd {
                let mut ready = fd.readable().await?;
                ready.clear_ready();
            } else {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }

    async fn cleanup(&mut self) {
        if let Some(leader) = self.leader {
            if kill_process_group(leader, Signal::TERM) != Err(Errno::SRCH) {
                tokio::time::sleep(TERMINATION_GRACE).await;
                let _ = kill_process_group(leader, Signal::KILL);
            }
            self.leader = None;
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), self.child.wait()).await;
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if let Some(leader) = self.leader {
            let _ = kill_process_group(leader, Signal::KILL);
        }
    }
}

async fn interact(group: &mut Group, mode: Mode, request: &Request) -> Result<Decision> {
    match mode {
        Mode::Exec => exec(group, request).await,
        Mode::Pinentry => {
            let output = group.child.stdin.take().context("pinentry stdin missing")?;
            let input = group
                .child
                .stdout
                .take()
                .context("pinentry stdout missing")?;
            Assuan::new(input, output).ask(request).await
        }
    }
}

async fn exec(group: &mut Group, request: &Request) -> Result<Decision> {
    let mut input = group.child.stdin.take().context("exec stdin missing")?;
    let mut output = group.child.stdout.take();
    let mut payload = serde_json::to_vec(request)?;
    payload.push(b'\n');
    let write_payload = async move {
        match input.write_all(&payload).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::BrokenPipe => Ok(()),
            Err(error) => Err(error.into()),
        }
    };
    let read_answer = async {
        if let Some(ref mut output) = output {
            read_exec_secret(output).await.map(Some)
        } else {
            Ok(None)
        }
    };
    let io = async { tokio::try_join!(write_payload, read_answer).map(|(_, answer)| answer) };
    let wait = group.exit_code();
    tokio::pin!(wait, io);
    let (code, answer) = tokio::select! {
        biased;
        code = &mut wait => {
            let code = code?.context("exec terminated without an exit code")?;
            let answer = if code == 0 { io.await? } else { None };
            (code, answer)
        }
        answer = &mut io => {
            let answer = answer?;
            let code = wait.await?.context("exec terminated without an exit code")?;
            (code, answer)
        }
    };
    if code != 0 {
        return Ok(Decision::Deny);
    }
    let secret = answer.map(Secret::new).transpose()?;
    Ok(Decision::Answer(secret))
}

async fn read_exec_secret(reader: &mut ChildStdout) -> Result<Zeroizing<Vec<u8>>> {
    // Leave space for a single LF or CRLF and a byte to detect overflow.
    let mut secret = Zeroizing::new(Vec::with_capacity(MAX_SECRET + 3));
    let mut buffer = Zeroizing::new([0; 1024]);
    loop {
        let remaining = (MAX_SECRET + 3 - secret.len()).min(buffer.len());
        ensure!(remaining > 0, "exec output exceeds the maximum secret size");
        let count = reader.read(&mut buffer[..remaining]).await?;
        if count == 0 {
            break;
        }
        secret.extend_from_slice(&buffer[..count]);
        buffer[..count].zeroize();
    }
    if secret.last() == Some(&b'\n') {
        secret.pop();
        if secret.last() == Some(&b'\r') {
            secret.pop();
        }
    }
    Ok(secret)
}

struct Assuan {
    input: ChildStdout,
    output: ChildStdin,
    buffer: Zeroizing<[u8; MAX_LINE]>,
    start: usize,
    end: usize,
}

impl Assuan {
    fn new(input: ChildStdout, output: ChildStdin) -> Self {
        Self {
            input,
            output,
            buffer: Zeroizing::new([0; MAX_LINE]),
            start: 0,
            end: 0,
        }
    }

    async fn ask(mut self, request: &Request) -> Result<Decision> {
        ensure!(
            self.response(None).await?.is_none(),
            "pinentry refused startup"
        );
        let submission = &request.submission;
        // Confirmation and message dialogs can render only SETDESC as the body.
        let description = if submission.kind == Kind::Secret || submission.prompt.is_empty() {
            Cow::Borrowed(submission.description.as_str())
        } else if submission.description.is_empty() || submission.prompt == submission.description {
            Cow::Borrowed(submission.prompt.as_str())
        } else {
            Cow::Owned(format!(
                "{}\n\n{}",
                submission.prompt, submission.description
            ))
        };
        let prompt = if submission.kind == Kind::Secret {
            submission.prompt.as_str()
        } else {
            ""
        };
        for (command, value) in [
            ("SETTITLE", submission.title.as_str()),
            ("SETDESC", description.as_ref()),
            ("SETPROMPT", prompt),
            ("SETERROR", submission.error.as_str()),
        ] {
            if !value.is_empty() {
                self.set_metadata(command, value).await?;
            }
        }
        let mut secret = Zeroizing::new(Vec::with_capacity(MAX_SECRET));
        let (command, data) = match submission.kind {
            Kind::Secret => (b"GETPIN\n".as_slice(), Some(&mut *secret)),
            Kind::Confirm => (b"CONFIRM\n".as_slice(), None),
            Kind::Message => (b"MESSAGE\n".as_slice(), None),
        };
        self.output.write_all(command).await?;
        let response = self.response(data).await?;
        let _ = self.output.write_all(b"BYE\n").await;
        match response {
            None if submission.kind == Kind::Secret => {
                Ok(Decision::Answer(Some(Secret::new(secret)?)))
            }
            None => Ok(Decision::Answer(None)),
            // Low 16 bits encode the libgpg-error code, independent of its source.
            Some(99 | 114 | 198) => Ok(Decision::Deny),
            Some(_) => bail!("pinentry returned an unexpected error"),
        }
    }

    async fn set_metadata(&mut self, command: &str, value: &str) -> Result<()> {
        let escaped_len: usize = value
            .bytes()
            .map(|byte| escape(byte).map_or(1, <[u8]>::len))
            .sum();
        let line_len = command.len() + 1 + escaped_len + 1;
        ensure!(
            line_len <= MAX_LINE,
            "pinentry metadata exceeds maximum line size"
        );
        let mut line = Vec::with_capacity(line_len);
        line.extend_from_slice(command.as_bytes());
        line.push(b' ');
        push_escaped(&mut line, value.as_bytes());
        line.push(b'\n');
        self.output.write_all(&line).await?;
        ensure!(
            self.response(None).await?.is_none(),
            "pinentry rejected metadata"
        );
        Ok(())
    }

    async fn response(&mut self, mut secret: Option<&mut Vec<u8>>) -> Result<Option<u32>> {
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE));
        loop {
            self.read_line(&mut line).await?;
            let text = line.strip_suffix(b"\n").unwrap_or(&line);
            let text = text.strip_suffix(b"\r").unwrap_or(text);
            if text == b"OK" || text.starts_with(b"OK ") {
                return Ok(None);
            }
            if let Some(error) = text.strip_prefix(b"ERR ") {
                let code = error.split(|&byte| byte == b' ').next().unwrap_or_default();
                let code = std::str::from_utf8(code)?.parse::<u32>()? & 0xffff;
                return Ok(Some(code));
            }
            if let Some(data) = text.strip_prefix(b"D ") {
                let output = secret.as_deref_mut().context("unexpected Assuan data")?;
                decode_data(data, output)?;
            } else {
                ensure!(
                    text.is_empty() || text.starts_with(b"#") || text.starts_with(b"S "),
                    "unexpected Assuan response"
                );
            }
            line.zeroize();
        }
    }

    async fn read_line(&mut self, line: &mut Vec<u8>) -> Result<()> {
        loop {
            if self.start == self.end {
                self.start = 0;
                self.end = self.input.read(&mut self.buffer[..]).await?;
                ensure!(self.end != 0, "pinentry closed its response stream");
            }
            let available = &self.buffer[self.start..self.end];
            let newline = available.iter().position(|&byte| byte == b'\n');
            let count = newline.map_or(available.len(), |index| index + 1);
            ensure!(
                line.len() + count <= MAX_LINE,
                "Assuan response exceeds maximum line size"
            );
            let next = self.start + count;
            line.extend_from_slice(&self.buffer[self.start..next]);
            self.buffer[self.start..next].zeroize();
            self.start = next;
            if newline.is_some() {
                return Ok(());
            }
        }
    }
}

fn decode_data(mut input: &[u8], secret: &mut Vec<u8>) -> Result<()> {
    while let Some((&first, rest)) = input.split_first() {
        ensure!(
            secret.len() < MAX_SECRET,
            "pinentry output exceeds the maximum secret size"
        );
        if first == b'%' {
            let (decoded, rest) = escaped_byte(input).context("invalid Assuan escape")?;
            secret.push(decoded);
            input = rest;
        } else {
            secret.push(first);
            input = rest;
        }
    }
    Ok(())
}
