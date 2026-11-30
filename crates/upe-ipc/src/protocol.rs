use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_SECRET: usize = 8192;
// systemd reads one prefix byte plus at most LINE_MAX password bytes.
pub const MAX_SYSTEMD_PASSWORD_SECRET: usize = 2048;
// Linux-PAM leaves room for a newline and the C terminator in its 512-byte buffer.
const MAX_POLKIT_SECRET: usize = 510;
pub const MAX_TIMEOUT_SECS: u64 = 86_400;
pub const DEFAULT_TIMEOUT_SECS: u64 = 1800;
pub const COMMAND_FRAME: usize = 128 * 1024;
pub const REPLY_FRAME: usize = 5 * 1024 * 1024;
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);
const VERSION: u16 = 1;
/// First stdout line with which an `exec` serve that exits 0 approves; for
/// secret requests the secret follows on the next line.
pub const EXEC_APPROVE: &str = "approve";
/// Sole stdout line with which an `exec` serve that exits 0 denies. Any other
/// outcome, including a nonzero exit or a signal, leaves the request pending.
pub const EXEC_DENY: &str = "deny";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Secret,
    Confirm,
    Message,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    Cli,
    Pinentry,
    Askpass,
    AskPassword,
    Sysagent,
    Polkit,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Pinentry => "pinentry",
            Self::Askpass => "askpass",
            Self::AskPassword => "ask-password",
            Self::Sysagent => "sysagent",
            Self::Polkit => "polkit",
        }
    }
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Confirm => "confirm",
            Self::Message => "message",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Pending,
    Answered,
    Denied,
    Cancelled,
    Expired,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Channel {
    Cli,
    Tui,
    Prompt,
    Serve,
    Cache,
    Gui,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ContextHint {
    pub gpg_tty: Option<String>,
    pub ssh_connection: Option<String>,
    pub display: Option<String>,
    pub wayland_display: Option<String>,
    pub keyinfo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub polkit_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_password: Option<AskPasswordHint>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub polkit_details: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_external_password_cache: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pinentry_repeat: bool,
}

impl ContextHint {
    pub fn from_env() -> Self {
        Self {
            gpg_tty: std::env::var("GPG_TTY").ok(),
            ssh_connection: std::env::var("SSH_CONNECTION").ok(),
            display: std::env::var("DISPLAY").ok(),
            wayland_display: std::env::var("WAYLAND_DISPLAY").ok(),
            keyinfo: None,
            polkit_action: None,
            ask_password: None,
            polkit_details: BTreeMap::new(),
            allow_external_password_cache: false,
            pinentry_repeat: false,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AskPasswordHint {
    pub pid: i32,
    pub exe: Option<String>,
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub silent: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Submission {
    pub kind: Kind,
    pub source: Source,
    pub prompt: String,
    pub description: String,
    pub title: String,
    pub error: String,
    pub timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_monotonic_usec: Option<u64>,
    pub context: ContextHint,
}

impl Submission {
    pub fn new(kind: Kind, source: Source, prompt: String) -> Self {
        Self {
            kind,
            source,
            prompt,
            description: String::new(),
            title: String::new(),
            error: String::new(),
            timeout_secs: None,
            not_after_monotonic_usec: None,
            context: ContextHint::from_env(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let context = &self.context;
        for field in [
            Some(&self.prompt),
            Some(&self.description),
            Some(&self.title),
            Some(&self.error),
            context.gpg_tty.as_ref(),
            context.ssh_connection.as_ref(),
            context.display.as_ref(),
            context.wayland_display.as_ref(),
            context.keyinfo.as_ref(),
            context.polkit_action.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            ensure!(field.len() <= 4096, "request text exceeds 4096 bytes");
        }
        ensure!(
            context.polkit_details.len() <= 64
                && context
                    .polkit_details
                    .iter()
                    .all(|(key, value)| key.len() <= 4096 && value.len() <= 4096)
                && context
                    .polkit_details
                    .iter()
                    .map(|(key, value)| key.len() + value.len())
                    .sum::<usize>()
                    <= 8192,
            "polkit details exceed request limits"
        );
        ensure!(
            self.timeout_secs.is_none_or(|secs| secs > 0),
            "request timeout must be positive"
        );
        if let Some(hint) = &context.ask_password {
            ensure!(hint.pid > 0, "invalid ask-password requester PID");
            for field in [hint.exe.as_ref(), hint.unit.as_ref(), hint.id.as_ref()]
                .into_iter()
                .flatten()
            {
                ensure!(field.len() <= 4096, "request text exceeds 4096 bytes");
            }
        }
        if self.not_after_monotonic_usec.is_some() || context.ask_password.is_some() {
            ensure!(
                matches!(self.source, Source::AskPassword | Source::Sysagent),
                "ask-password metadata requires an ask-password source"
            );
        }
        if context.allow_external_password_cache || context.pinentry_repeat {
            ensure!(
                self.source == Source::Pinentry,
                "pinentry cache metadata requires a pinentry source"
            );
        }
        Ok(())
    }
}

pub fn monotonic_remaining(deadline_usec: u64) -> Duration {
    use rustix::time::{ClockId, clock_gettime};
    let clock = clock_gettime(ClockId::Monotonic);
    let now_usec = (clock.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000)
        .saturating_add(clock.tv_nsec.max(0) as u64 / 1_000);
    Duration::from_micros(deadline_usec.saturating_sub(now_usec))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Origin {
    pub pid: Option<i32>,
    pub exe: Option<String>,
    pub cgroup: Option<String>,
    pub unit: Option<String>,
    pub parent_exe: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Request {
    pub id: Uuid,
    #[serde(flatten)]
    pub submission: Submission,
    pub origin: Origin,
    pub created_ms: u64,
    pub deadline_ms: u64,
    pub state: Status,
}

impl Request {
    pub fn requester(&self) -> (Option<&str>, Option<&str>) {
        (self.requester_exe(), self.requester_unit())
    }

    pub fn short_id(&self) -> String {
        short_id(self.id)
    }

    pub fn requester_unit(&self) -> Option<&str> {
        if let Some(hint) = &self.submission.context.ask_password {
            hint.unit.as_deref()
        } else {
            self.origin.unit.as_deref()
        }
    }

    pub fn requester_exe(&self) -> Option<&str> {
        if let Some(hint) = &self.submission.context.ask_password {
            hint.exe.as_deref()
        } else {
            self.origin.exe.as_deref()
        }
    }
}

pub fn short_id(id: Uuid) -> String {
    id.simple().to_string()[..8].to_owned()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct History {
    pub id: Uuid,
    pub kind: Kind,
    pub source: Source,
    pub status: Status,
    pub channel: Option<Channel>,
    pub finished_ms: u64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub pending: Vec<Request>,
    pub history: Vec<History>,
    #[serde(default)]
    pub online_frontends: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Frontend {
    Snapshot,
    // Keep accepting the old object shape, including the ignored ssh_connection field.
    Subscribe {},
    Answer { id: String, secret: Option<Secret> },
    Deny { id: String },
    TuiAnswer { id: String, secret: Option<Secret> },
    TuiDeny { id: String },
    PromptAnswer { id: String, secret: Option<Secret> },
    PromptDeny { id: String },
    GuiAnswer { id: String, secret: Option<Secret> },
    GuiDeny { id: String },
    CacheClear,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Ack,
    Error {
        message: String,
    },
    Snapshot {
        snapshot: Arc<Snapshot>,
    },
    Outcome {
        status: Status,
        secret: Option<Secret>,
    },
}

pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_SECRET,
            "secret exceeds {MAX_SECRET} bytes"
        );
        ensure!(!bytes.contains(&0), "secret contains a NUL byte");
        Ok(Self(bytes))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn validate_polkit_response(&self) -> Result<()> {
        ensure!(
            self.bytes().len() <= MAX_POLKIT_SECRET,
            "polkit response exceeds {MAX_POLKIT_SECRET} bytes"
        );
        ensure!(
            !self.bytes().contains(&b'\n'),
            "polkit requires a single-line response"
        );
        Ok(())
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.bytes().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Bytes;

        impl<'de> de::Visitor<'de> for Bytes {
            type Value = Secret;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(out, "an array of up to {MAX_SECRET} secret bytes")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Secret, A::Error> {
                let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SECRET));
                while let Some(byte) = seq.next_element::<u8>()? {
                    if bytes.len() == MAX_SECRET || byte == 0 {
                        return Err(de::Error::custom("invalid secret length or NUL byte"));
                    }
                    bytes.push(byte);
                }
                Ok(Secret(bytes))
            }
        }

        // JSON arrays avoid putting the secret in serde_json's string escape scratch buffer.
        deserializer.deserialize_seq(Bytes)
    }
}

#[derive(Serialize, Deserialize)]
struct Wire<T> {
    version: u16,
    body: T,
}

pub struct FrameReader<R> {
    input: R,
    buffer: Zeroizing<[u8; 4096]>,
    start: usize,
    end: usize,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            buffer: Zeroizing::new([0; 4096]),
            start: 0,
            end: 0,
        }
    }

    pub async fn receive<T: de::DeserializeOwned>(&mut self, limit: usize) -> Result<T> {
        let mut frame = FrameBuffer::default();
        loop {
            if self.start == self.end {
                self.end = self.input.read(&mut self.buffer[..]).await?;
                self.start = 0;
                ensure!(self.end != 0, "IPC connection closed");
            }
            let available = &self.buffer[self.start..self.end];
            let newline = available.iter().position(|&b| b == b'\n');
            let count = newline.unwrap_or(available.len());
            ensure!(frame.0.len() + count <= limit, "IPC frame too large");
            frame.write_all(&available[..count])?;
            let next = self.start + count + usize::from(newline.is_some());
            self.buffer[self.start..next].zeroize();
            self.start = next;
            if newline.is_some() {
                break;
            }
        }
        // Do not propagate JSON parser errors that may include supplied data.
        let wire: Wire<T> =
            serde_json::from_slice(&frame.0).map_err(|_| anyhow::anyhow!("invalid IPC frame"))?;
        ensure!(wire.version == VERSION, "unsupported IPC version");
        Ok(wire.body)
    }

    pub async fn wait_for_peer(&mut self) -> Result<()> {
        if self.start != self.end || self.input.read(&mut self.buffer[..1]).await? != 0 {
            bail!("unexpected IPC data");
        }
        Ok(())
    }
}

#[derive(Default)]
struct FrameBuffer(Zeroizing<Vec<u8>>);

impl Write for FrameBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let needed = self.0.len() + bytes.len();
        if needed > self.0.capacity() {
            let capacity = needed.max(self.0.capacity().saturating_mul(2)).max(1024);
            let mut next = Zeroizing::new(Vec::with_capacity(capacity));
            next.extend_from_slice(&self.0);
            self.0 = next;
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn encode<T: Serialize>(body: T) -> Result<Zeroizing<Vec<u8>>> {
    let mut frame = FrameBuffer::default();
    serde_json::to_writer(
        &mut frame,
        &Wire {
            version: VERSION,
            body,
        },
    )?;
    frame.write_all(b"\n")?;
    Ok(frame.0)
}

pub async fn send<W: AsyncWrite + Unpin, T: Serialize>(output: &mut W, body: T) -> Result<()> {
    let frame = encode(body)?;
    tokio::time::timeout(IO_TIMEOUT, output.write_all(&frame))
        .await
        .context("IPC write timed out")??;
    Ok(())
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn printable(text: &str) -> String {
    text.chars()
        .filter_map(|ch| match ch {
            '\n' | '\t' => Some(' '),
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => None,
            ch if ch.is_control() => None,
            ch => Some(ch),
        })
        .collect()
}
