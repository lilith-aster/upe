use crate::config::{Hook, Mode, Serve};
use crate::pinentry::{MAX_LINE, escape, escaped_byte, push_escaped};
use crate::protocol::{EXEC_APPROVE, EXEC_DENY, Kind, MAX_SECRET, Request, Secret};
use anyhow::{Context, Result, bail, ensure};
use rustix::io::{Errno, FdFlags, fcntl_setfd};
use rustix::process::{
    Pid, PidfdFlags, Signal, WaitId, WaitIdOptions, getpid, getppid, kill_process_group,
    pidfd_open, set_parent_process_death_signal, waitid,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{ErrorKind, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest, unix::AsyncFd};
use tokio::net::UnixStream;
use tokio::process::{ChildStdin, ChildStdout};
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot, watch};
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

const TERMINATION_GRACE: Duration = Duration::from_millis(250);
const LAUNCH_WORKERS: usize = 4;
const LAUNCH_QUEUE: usize = 32;
const LOG_QUEUE: usize = 32;
pub const LAUNCH_CHILD: &str = "upe-internal-launch";
const STARTUP_FD: &str = "_UPE_INTERNAL_STARTUP_FD";
const HELPER_READY: u8 = 1;
const EXEC_FAILED: u8 = 2;

pub enum Decision {
    Answer(Option<Secret>),
    Deny,
}

struct Launch {
    command: Command,
    hook_slot: Option<Arc<OwnedSemaphorePermit>>,
    response: oneshot::Sender<Result<Group>>,
}

#[derive(Clone)]
pub struct Launcher(mpsc::Sender<Launch>);

impl Launcher {
    pub fn start() -> Result<Self> {
        let (sender, receiver) = mpsc::channel::<Launch>(LAUNCH_QUEUE);
        let receiver = Arc::new(Mutex::new(receiver));
        let runtime = Handle::current();
        for _ in 0..LAUNCH_WORKERS {
            let queue = receiver.clone();
            let runtime = runtime.clone();
            thread::Builder::new()
                .name("upe-launch".to_owned())
                .spawn(move || {
                    loop {
                        let job = queue
                            .lock()
                            .expect("launch queue lock poisoned")
                            .blocking_recv();
                        let Some(job) = job else { break };
                        if job.response.is_closed() {
                            continue;
                        }
                        let result = Group::spawn(job.command, job.hook_slot);
                        if let Err(Ok(mut group)) = job.response.send(result) {
                            // The requester, hook deadline, or daemon stopped during startup.
                            // Finish cleanup even though the receiving task has returned.
                            runtime.spawn(async move { group.cleanup().await });
                        }
                    }
                })?;
        }
        Ok(Self(sender))
    }

    async fn spawn(
        &self,
        command: Command,
        hook_slot: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Result<Group> {
        let (response, receiver) = oneshot::channel();
        self.0
            .send(Launch {
                command,
                hook_slot,
                response,
            })
            .await
            .map_err(|_| anyhow::anyhow!("command launcher stopped"))?;
        receiver.await.context("command launcher stopped")?
    }
}

#[derive(Clone)]
pub struct HookLog(std::sync::mpsc::SyncSender<&'static str>);

impl HookLog {
    pub fn start() -> Result<Self> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(LOG_QUEUE);
        let stderr = rustix::io::fcntl_dupfd_cloexec(std::io::stderr().as_fd(), 3)
            .ok()
            .map(std::fs::File::from);
        thread::Builder::new()
            .name("upe-hook-log".to_owned())
            .spawn(move || {
                if let Some(mut stderr) = stderr {
                    for message in receiver {
                        let _ = writeln!(stderr, "upe: request hook {message}");
                    }
                }
            })?;
        Ok(Self(sender))
    }

    pub fn write(&self, message: &'static str) {
        // A slow or closed sink cannot stall requests or shutdown.
        let _ = self.0.try_send(message);
    }
}

#[derive(Serialize, Deserialize)]
struct ExecSpec {
    argv: Vec<String>,
    environment: Vec<(OsString, OsString)>,
}

struct Startup {
    control: UnixStream,
    spec: ExecSpec,
}

impl Startup {
    fn prepare(
        argv: &[String],
        extra_env: &BTreeMap<String, String>,
        request: &Request,
    ) -> Result<(Command, Self)> {
        let (parent, child) = StdUnixStream::pair()?;
        parent.set_nonblocking(true)?;
        let control = UnixStream::from_std(parent)?;
        let mut helper = Command::new("/proc/self/exe");
        helper
            .env_clear()
            .env(STARTUP_FD, child.as_raw_fd().to_string());
        #[cfg(not(test))]
        helper.arg0(LAUNCH_CHILD);
        #[cfg(test)]
        helper.args([
            "--ignored",
            "--exact",
            "serve::tests::launch_helper_entry",
            "--nocapture",
        ]);
        // SAFETY: The closure keeps the descriptor open and only changes its flags.
        unsafe {
            helper.pre_exec(move || {
                fcntl_setfd(&child, FdFlags::empty())?;
                Ok(())
            });
        }

        let mut environment: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
        environment.extend(
            extra_env
                .iter()
                .map(|(key, value)| (key.into(), value.into())),
        );
        set_request_env(&mut environment, request);
        let spec = ExecSpec {
            argv: argv.to_vec(),
            environment: environment.into_iter().collect(),
        };
        Ok((helper, Self { control, spec }))
    }

    async fn wait_ready(&mut self) -> Result<()> {
        ensure!(
            self.control.read_u8().await? == HELPER_READY,
            "startup helper failed"
        );
        Ok(())
    }

    // Sending the configured command also authorizes it to run. Do this only after
    // the receiving task owns a Group and can kill it during startup or shutdown.
    async fn authorize(mut self) -> Result<()> {
        self.wait_ready().await?;
        let payload = Zeroizing::new(serde_json::to_vec(&self.spec)?);
        self.control.write_all(&payload).await?;
        self.control.shutdown().await?;
        ensure!(
            self.control.read(&mut [0]).await? == 0,
            "configured command failed to start"
        );
        Ok(())
    }
}

pub fn launch_child() -> ExitCode {
    let control = || -> Result<StdUnixStream> {
        let fd = std::env::var(STARTUP_FD)?.parse::<RawFd>()?;
        // SAFETY: fcntl validates this raw descriptor before Rust takes ownership.
        ensure!(
            fd > 2 && unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0,
            "invalid startup socket"
        );
        // SAFETY: The validated descriptor belongs to this new process.
        Ok(unsafe { StdUnixStream::from_raw_fd(fd) })
    };
    let Ok(mut control) = control() else {
        return ExitCode::FAILURE;
    };
    let mut exec = || -> Result<()> {
        fcntl_setfd(&control, FdFlags::CLOEXEC)?;
        control.write_all(&[HELPER_READY])?;
        let spec: ExecSpec = serde_json::from_reader(std::io::BufReader::new(&control))?;
        let (program, arguments) = spec.argv.split_first().context("missing command")?;
        Err(Command::new(program)
            .args(arguments)
            .env_clear()
            .envs(spec.environment)
            .exec()
            .into())
    };
    // Successful exec closes the control descriptor without returning. Anything
    // else signals a startup error rather than an explicit denial.
    let _ = exec();
    let _ = control.write_all(&[EXEC_FAILED]);
    ExitCode::FAILURE
}

pub struct Job {
    pub request: Arc<Request>,
    pub serve: Arc<Serve>,
    pub cancelled: watch::Receiver<()>,
}

impl Job {
    pub async fn run(mut self, launcher: Launcher, decide: impl FnOnce(Decision)) {
        let mode = self.serve.mode;
        let Ok((mut command, startup)) =
            Startup::prepare(&self.serve.command, &self.serve.env, &self.request)
        else {
            return;
        };
        // Both modes answer on stdout: Assuan replies, or the exec verdict.
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut group = tokio::select! {
            biased;
            _ = self.cancelled.changed() => return,
            result = launcher.spawn(command, None) => {
                let Ok(group) = result else { return };
                group
            }
        };
        let decision = tokio::select! {
            biased;
            _ = self.cancelled.changed() => None,
            result = async {
                startup.authorize().await?;
                interact(&mut group, mode, &self.request).await
            } => result.ok().flatten(),
        };
        if let Some(decision) = decision {
            decide(decision);
        }
        group.cleanup().await;
    }
}

pub struct HookJob {
    pub hook: Arc<Hook>,
    pub request: Arc<Request>,
    pub dispatched: Instant,
    pub shutdown: watch::Receiver<bool>,
    pub slot: OwnedSemaphorePermit,
}

impl HookJob {
    pub async fn run(mut self, launcher: Launcher, log: HookLog) {
        let Ok((mut command, startup)) =
            Startup::prepare(&self.hook.on_request, &BTreeMap::new(), &self.request)
        else {
            log.write("could not start");
            return;
        };
        command.stdin(Stdio::null()).stdout(Stdio::null());

        let remaining =
            Duration::from_secs(self.hook.timeout_secs).saturating_sub(self.dispatched.elapsed());
        if remaining.is_zero() {
            log.write("timed out");
            return;
        }

        let mut group = None;
        let run = async {
            let Ok(child) = launcher.spawn(command, Some(Arc::new(self.slot))).await else {
                return Some("could not start");
            };
            group = Some(child);
            if startup.authorize().await.is_err() {
                return Some("could not start");
            }
            match group
                .as_ref()
                .expect("hook group assigned")
                .exit_code()
                .await
            {
                Ok(Some(0)) => None,
                _ => Some("failed"),
            }
        };
        let problem = tokio::select! {
            biased;
            _ = self.shutdown.wait_for(|ending| *ending) => None,
            result = tokio::time::timeout(remaining, run) => result.unwrap_or(Some("timed out")),
        };
        if let Some(problem) = problem {
            log.write(problem);
        }
        if let Some(mut group) = group {
            group.cleanup().await;
        }
    }
}

fn set_request_env(environment: &mut BTreeMap<OsString, OsString>, request: &Request) {
    let submission = &request.submission;
    let (requester_exe, requester_unit) = request.requester();
    environment.insert("UPE_ID".into(), request.id.to_string().into());
    environment.insert("UPE_KIND".into(), submission.kind.as_str().into());
    environment.insert("UPE_SOURCE".into(), submission.source.as_str().into());
    for (name, value) in [
        ("UPE_PROMPT", Some(submission.prompt.as_str())),
        ("UPE_DESC", Some(submission.description.as_str())),
        ("UPE_ORIGIN_EXE", request.origin.exe.as_deref()),
        ("UPE_ORIGIN_UNIT", request.origin.unit.as_deref()),
        ("UPE_REQUESTER_EXE", requester_exe),
        ("UPE_REQUESTER_UNIT", requester_unit),
        (
            "UPE_POLKIT_ACTION",
            submission.context.polkit_action.as_deref(),
        ),
    ] {
        environment.insert(
            name.into(),
            value.unwrap_or("").replace('\0', "\u{fffd}").into(),
        );
    }
}

struct Group {
    child: Option<Child>,
    leader: Pid,
    hook_slot: Option<Arc<OwnedSemaphorePermit>>,
}

impl Group {
    fn spawn(mut command: Command, hook_slot: Option<Arc<OwnedSemaphorePermit>>) -> Result<Self> {
        command.stderr(Stdio::null()).process_group(0);
        let parent = getpid();
        // SAFETY: Both calls in the child make Linux syscalls and take no process locks.
        unsafe {
            command.pre_exec(move || {
                set_parent_process_death_signal(Some(Signal::KILL))?;
                if getppid() != Some(parent) {
                    return Err(Errno::SRCH.into());
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        let leader = Pid::from_raw(child.id() as i32).context("command has no PID")?;
        Ok(Self {
            child: Some(child),
            leader,
            hook_slot,
        })
    }

    fn stdin(&mut self) -> Result<ChildStdin> {
        let input = self
            .child
            .as_mut()
            .and_then(|child| child.stdin.take())
            .context("command stdin missing")?;
        Ok(ChildStdin::from_std(input)?)
    }

    fn stdout(&mut self) -> Result<Option<ChildStdout>> {
        self.child
            .as_mut()
            .and_then(|child| child.stdout.take())
            .map(ChildStdout::from_std)
            .transpose()
            .map_err(Into::into)
    }

    async fn exit_code(&self) -> Result<Option<i32>> {
        let leader = self.leader;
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
        if kill_process_group(self.leader, Signal::TERM) != Err(Errno::SRCH) {
            tokio::time::sleep(TERMINATION_GRACE).await;
            let _ = kill_process_group(self.leader, Signal::KILL);
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), self.exit_code()).await;
        self.reap();
    }

    fn reap(&mut self) {
        if let Some(mut child) = self.child.take()
            && matches!(child.try_wait(), Ok(None))
        {
            let slot = self.hook_slot.take();
            let _ = thread::Builder::new()
                .name("upe-reap".to_owned())
                .spawn(move || {
                    let _slot = slot;
                    let _ = child.wait();
                });
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = kill_process_group(self.leader, Signal::KILL);
            self.reap();
        }
    }
}

/// `Ok(None)` means the serve stepped aside without deciding, leaving the
/// request to the other channels.
async fn interact(group: &mut Group, mode: Mode, request: &Request) -> Result<Option<Decision>> {
    match mode {
        Mode::Exec => exec(group, request).await,
        Mode::Pinentry => {
            let output = group.stdin()?;
            let input = group.stdout()?.context("pinentry stdout missing")?;
            Assuan::new(input, output).ask(request).await.map(Some)
        }
    }
}

async fn exec(group: &mut Group, request: &Request) -> Result<Option<Decision>> {
    let mut input = group.stdin()?;
    let mut output = group.stdout()?.context("exec stdout missing")?;
    let mut payload = serde_json::to_vec(request)?;
    payload.push(b'\n');
    let write_payload = async move {
        match input.write_all(&payload).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::BrokenPipe => Ok(()),
            Err(error) => Err(error.into()),
        }
    };
    let read_answer = read_exec_output(&mut output);
    let io = async { tokio::try_join!(write_payload, read_answer).map(|(_, answer)| answer) };
    let wait = group.exit_code();
    tokio::pin!(wait, io);
    // A nonzero exit or a signal is not a decision: crashes and startup
    // failures (such as a missing display) leave the request to other channels.
    let answer = tokio::select! {
        biased;
        code = &mut wait => {
            let code = code?.context("exec terminated without an exit code")?;
            if code != 0 {
                return Ok(None);
            }
            io.await?
        }
        answer = &mut io => {
            let answer = answer?;
            let code = wait.await?.context("exec terminated without an exit code")?;
            if code != 0 {
                return Ok(None);
            }
            answer
        }
    };
    Ok(exec_decision(request.submission.kind, &answer))
}

/// Reads an exec verdict: `deny`, or `approve` followed for secrets by the
/// secret on the next line. Anything else decides nothing.
fn exec_decision(kind: Kind, output: &[u8]) -> Option<Decision> {
    let (verdict, rest) = match output.iter().position(|&byte| byte == b'\n') {
        Some(end) => (&output[..end], &output[end + 1..]),
        None => (output, &output[output.len()..]),
    };
    let verdict = verdict.strip_suffix(b"\r").unwrap_or(verdict);
    if verdict == EXEC_DENY.as_bytes() {
        return rest.is_empty().then_some(Decision::Deny);
    }
    if verdict != EXEC_APPROVE.as_bytes() {
        return None;
    }
    if kind != Kind::Secret {
        return rest.is_empty().then_some(Decision::Answer(None));
    }
    let mut secret = rest;
    if let Some(stripped) = secret.strip_suffix(b"\n") {
        secret = stripped.strip_suffix(b"\r").unwrap_or(stripped);
    }
    let secret = Secret::new(Zeroizing::new(secret.to_vec())).ok()?;
    Some(Decision::Answer(Some(secret)))
}

async fn read_exec_output(reader: &mut ChildStdout) -> Result<Zeroizing<Vec<u8>>> {
    // The verdict line, the secret, a line ending and a byte to detect overflow.
    let limit = EXEC_APPROVE.len() + 2 + MAX_SECRET + 3;
    let mut output = Zeroizing::new(Vec::with_capacity(limit));
    let mut buffer = Zeroizing::new([0; 1024]);
    loop {
        let remaining = (limit - output.len()).min(buffer.len());
        ensure!(remaining > 0, "exec output exceeds the maximum secret size");
        let count = reader.read(&mut buffer[..remaining]).await?;
        if count == 0 {
            break;
        }
        output.extend_from_slice(&buffer[..count]);
        buffer[..count].zeroize();
    }
    Ok(output)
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::process::test_kill_process;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use tokio::time::timeout;

    fn answered_secret(output: &[u8]) -> Option<Vec<u8>> {
        match exec_decision(Kind::Secret, output)? {
            Decision::Answer(Some(secret)) => Some(secret.bytes().to_vec()),
            _ => None,
        }
    }

    #[test]
    fn exec_verdicts_must_be_explicit() {
        assert_eq!(answered_secret(b"approve\ndummy\n").unwrap(), b"dummy");
        assert_eq!(answered_secret(b"approve\r\nline\r\n").unwrap(), b"line");
        assert_eq!(
            answered_secret(b"approve\ntrailing\n\n").unwrap(),
            b"trailing\n"
        );
        // The verdict is the first line, so a secret may itself read "deny".
        assert_eq!(answered_secret(b"approve\ndeny\n").unwrap(), b"deny");
        assert!(matches!(
            exec_decision(Kind::Secret, b"deny\n"),
            Some(Decision::Deny)
        ));
        assert!(matches!(
            exec_decision(Kind::Confirm, b"approve\n"),
            Some(Decision::Answer(None))
        ));
        assert!(matches!(
            exec_decision(Kind::Message, b"approve"),
            Some(Decision::Answer(None))
        ));
        for (kind, output) in [
            (Kind::Confirm, &b""[..]),
            (Kind::Secret, b""),
            (Kind::Secret, b"dummy\n"),
            (Kind::Confirm, b"yes\n"),
            (Kind::Confirm, b"approve\nextra\n"),
            (Kind::Secret, b"deny\nextra\n"),
            (Kind::Secret, b"approve\nnul\0byte\n"),
        ] {
            assert!(
                exec_decision(kind, output).is_none(),
                "{:?} decided {kind:?}",
                String::from_utf8_lossy(output)
            );
        }
    }

    #[test]
    #[ignore = "runs in the gated child of the launcher test"]
    fn launch_helper_entry() {
        let _ = launch_child();
        std::process::exit(1);
    }

    #[tokio::test]
    async fn shutdown_during_worker_handoff_cannot_start_the_configured_group() {
        use crate::protocol::{Source, Status, Submission};

        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("descendant-pid");
        let argv = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            r#"sh -c 'trap "" TERM; printf "%s\n" "$$" > "$1"; exec sleep 60' sh "$1" & wait"#
                .to_owned(),
            "sh".to_owned(),
            marker.to_string_lossy().into_owned(),
        ];
        let request = Request {
            id: uuid::Uuid::new_v4(),
            origin: crate::origin::inspect(None),
            submission: Submission::new(Kind::Confirm, Source::Cli, "shutdown fixture".to_owned()),
            created_ms: 0,
            deadline_ms: 0,
            state: Status::Pending,
        };
        let (mut helper, mut startup) =
            Startup::prepare(&argv, &BTreeMap::new(), &request).unwrap();
        helper.stdin(Stdio::null()).stdout(Stdio::null());

        let (sender, mut queue) = mpsc::channel(1);
        let handoff = tokio::spawn(async move { Launcher(sender).spawn(helper, None).await });
        let launch = queue.recv().await.unwrap();
        let group = Group::spawn(launch.command, launch.hook_slot).unwrap();
        let pid = group.leader;
        let process = std::fs::read_link(format!("/proc/{}/exe", pid.as_raw_nonzero())).unwrap();
        assert_eq!(
            process,
            std::env::current_exe().unwrap(),
            "configured program execed before group handoff"
        );
        timeout(Duration::from_secs(3), startup.wait_ready())
            .await
            .expect("worker's helper did not reach the gate")
            .expect("helper exited before reporting its gate");
        assert!(!marker.exists(), "configured code ran before group handoff");

        // Shut down the receiving job while the worker still owns the process.
        handoff.abort();
        assert!(matches!(handoff.await, Err(error) if error.is_cancelled()));
        drop(startup);
        let Err(Ok(group)) = launch.response.send(Ok(group)) else {
            panic!("shutdown left the receiver open");
        };
        // The runtime can close before it polls a late cleanup task.
        drop(group);

        timeout(Duration::from_secs(3), async {
            while test_kill_process(pid) != Err(Errno::SRCH) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("shutdown left the worker's helper process running");
        assert!(!marker.exists(), "configured code ran while shutting down");
    }

    #[tokio::test]
    async fn launch_does_not_block_the_reactor_and_cancellation_cleans_up_a_late_child() {
        let launcher = Launcher::start().unwrap();
        let (parent, child) = UnixStream::pair().unwrap();
        child
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut command = Command::new("sleep");
        command.arg("60");
        // SAFETY: The closure only exchanges fixed bytes through an open socket.
        unsafe {
            command.pre_exec(move || {
                let pid = getpid().as_raw_nonzero().get().to_ne_bytes();
                if libc::write(child.as_raw_fd(), pid.as_ptr().cast(), pid.len())
                    != pid.len() as isize
                {
                    return Err(std::io::Error::last_os_error());
                }
                let mut release = 0_u8;
                if libc::read(child.as_raw_fd(), (&mut release as *mut u8).cast(), 1) != 1 {
                    return Err(Errno::TIMEDOUT.into());
                }
                Ok(())
            });
        }
        parent.set_nonblocking(true).unwrap();
        let mut socket = tokio::net::UnixStream::from_std(parent).unwrap();
        let worker = launcher.clone();
        let task = tokio::spawn(async move { worker.spawn(command, None).await });
        let mut bytes = [0; 4];
        timeout(Duration::from_secs(3), socket.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        let pid = Pid::from_raw(i32::from_ne_bytes(bytes)).unwrap();
        assert!(!task.is_finished(), "the reactor waited for startup");

        task.abort();
        assert!(matches!(task.await, Err(error) if error.is_cancelled()));
        socket.write_all(&[1]).await.unwrap();
        timeout(Duration::from_secs(3), async {
            while test_kill_process(pid) != Err(Errno::SRCH) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled launch left its child running");
    }
}
