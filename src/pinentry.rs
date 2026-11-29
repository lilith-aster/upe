use crate::client;
use crate::protocol::{ContextHint, Kind, Source, Status, Submission};
use anyhow::Result;
use std::ffi::OsString;
use std::io::{BufRead, Read};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_LINE: usize = 1000;
const OK: &[u8] = b"OK\n";
const CANCELLED: &[u8] = b"ERR 83886179 Operation cancelled <Pinentry>\n";
const NOT_CONFIRMED: &[u8] = b"ERR 83886194 Not confirmed <Pinentry>\n";
const UNKNOWN: &[u8] = b"ERR 83886355 Unknown IPC command <Pinentry>\n";
const UNKNOWN_OPTION: &[u8] = b"ERR 83886254 Unknown option <Pinentry>\n";
const PARAMETER: &[u8] = b"ERR 83886360 IPC parameter error <Pinentry>\n";
const BAD_PASSPHRASE: &[u8] = b"ERR 83886091 Bad passphrase <Pinentry>\n";

#[derive(Default)]
struct Prompt {
    title: String,
    prompt: String,
    description: String,
    error: String,
    keyinfo: Option<String>,
    repeat: String,
    repeat_error: String,
}

struct Session {
    context: ContextHint,
    ttytype: Option<String>,
    default_prompt: Option<String>,
    timeout_secs: Option<u64>,
    allow_external_password_cache: bool,
    prompt: Prompt,
}

impl Session {
    fn request(&self, kind: Kind) -> Submission {
        let mut submission = Submission::new(kind, Source::Pinentry, String::new());
        submission.prompt = if self.prompt.prompt.is_empty() {
            match kind {
                Kind::Secret => self.default_prompt.as_deref().unwrap_or("PIN:"),
                Kind::Confirm => "Confirm request",
                Kind::Message => "Acknowledge message",
            }
            .to_owned()
        } else {
            self.prompt.prompt.clone()
        };
        submission.title.clone_from(&self.prompt.title);
        submission.description.clone_from(&self.prompt.description);
        submission.error.clone_from(&self.prompt.error);
        submission.timeout_secs = self.timeout_secs;
        submission.context.clone_from(&self.context);
        submission.context.keyinfo.clone_from(&self.prompt.keyinfo);
        if kind == Kind::Secret {
            submission.context.allow_external_password_cache = self.allow_external_password_cache;
        }
        submission
    }

    fn option(&mut self, option: &str) -> &'static [u8] {
        let (key, value) = option.split_once('=').unwrap_or((option, ""));
        match key {
            "ttyname" => self.context.gpg_tty = Some(value.to_owned()),
            "display" => self.context.display = Some(value.to_owned()),
            "ttytype" => self.ttytype = Some(value.to_owned()),
            "default-prompt" => self.default_prompt = Some(unescape(value)),
            "allow-external-password-cache" => match option.split_once('=') {
                None => self.allow_external_password_cache = true,
                Some((_, "1" | "true" | "yes")) => self.allow_external_password_cache = true,
                Some((_, "0" | "false" | "no")) => self.allow_external_password_cache = false,
                Some(_) => return PARAMETER,
            },
            "grab" | "no-grab" | "lc-ctype" | "lc-messages" | "owner" | "default-ok"
            | "default-cancel" | "default-yes" | "default-no" | "default-notok"
            | "default-pwmngr" | "default-cf-visi" | "default-tt-visi" | "default-tt-hide"
            | "default-capshint" | "invisible-char" | "touch-file" => {}
            _ => return UNKNOWN_OPTION,
        }
        OK
    }

    fn info(&self, key: &str) -> Result<&'static [u8]> {
        let value = match key {
            "version" => env!("CARGO_PKG_VERSION").to_owned(),
            "pid" => std::process::id().to_string(),
            "flavor" => "upe".to_owned(),
            "ttyinfo" => format!(
                "{} {} {} - {}/{} -",
                self.context.gpg_tty.as_deref().unwrap_or("-"),
                self.ttytype.as_deref().unwrap_or("-"),
                self.context.display.as_deref().unwrap_or("-"),
                rustix::process::geteuid().as_raw(),
                rustix::process::getegid().as_raw(),
            ),
            _ => return Ok(PARAMETER),
        };
        write_data(value.as_bytes())?;
        Ok(OK)
    }

    async fn getpin(&mut self) -> Result<&'static [u8]> {
        let mut request = self.request(Kind::Secret);
        self.prompt.error.clear();
        let repeat = std::mem::take(&mut self.prompt.repeat);
        if !repeat.is_empty() {
            request.context.pinentry_repeat = true;
        }
        let timeout = self.timeout_secs.map(|seconds| {
            Instant::now() + Duration::from_secs(seconds.min(crate::protocol::MAX_TIMEOUT_SECS))
        });

        loop {
            let Ok((Status::Answered, Some(secret))) = client::submit(request.clone()).await else {
                return Ok(CANCELLED);
            };
            if !repeat.is_empty() {
                let mut second = request.clone();
                second.prompt = repeat.clone();
                second.error.clear();
                if !set_remaining_timeout(&mut second, timeout) {
                    return Ok(CANCELLED);
                }
                let Ok((Status::Answered, Some(confirmation))) = client::submit(second).await
                else {
                    return Ok(CANCELLED);
                };
                if confirmation.bytes() != secret.bytes() {
                    request.error = if self.prompt.repeat_error.is_empty() {
                        "Passphrases do not match. Try again.".to_owned()
                    } else {
                        self.prompt.repeat_error.clone()
                    };
                    if !set_remaining_timeout(&mut request, timeout) {
                        return Ok(BAD_PASSPHRASE);
                    }
                    continue;
                }
                client::stdout_bytes(b"S PIN_REPEATED\n")?;
            }
            write_data(secret.bytes())?;
            return Ok(OK);
        }
    }

    async fn confirm(&mut self, kind: Kind) -> &'static [u8] {
        let request = self.request(kind);
        self.prompt.error.clear();
        match client::submit(request).await {
            Ok((Status::Answered, None)) => OK,
            Ok((Status::Denied, _)) if kind == Kind::Confirm => NOT_CONFIRMED,
            _ => CANCELLED,
        }
    }
}

fn set_remaining_timeout(request: &mut Submission, deadline: Option<Instant>) -> bool {
    let Some(deadline) = deadline else {
        return true;
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return false;
    }
    request.timeout_secs = Some(remaining.as_millis().div_ceil(1000).max(1) as u64);
    true
}

pub async fn run(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let mut session = Session {
        context: ContextHint::from_env(),
        ttytype: None,
        default_prompt: None,
        timeout_secs: None,
        allow_external_password_cache: false,
        prompt: Prompt::default(),
    };
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--version") => {
                client::stdout_bytes(
                    concat!("upe-pinentry ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
                )?;
                return Ok(());
            }
            Some("--display") => {
                session.context.display = args.next().map(|s| s.to_string_lossy().into_owned())
            }
            Some("--ttyname") => {
                session.context.gpg_tty = args.next().map(|s| s.to_string_lossy().into_owned())
            }
            _ => {}
        }
    }
    client::stdout_bytes(b"OK upe pinentry ready\n")?;

    let input = std::io::stdin();
    let mut input = input.lock();
    let mut line = Vec::with_capacity(MAX_LINE + 1);
    loop {
        line.clear();
        if input
            .by_ref()
            .take((MAX_LINE + 1) as u64)
            .read_until(b'\n', &mut line)?
            == 0
        {
            break;
        }
        if line.len() > MAX_LINE || line.last() != Some(&b'\n') {
            client::stdout_bytes(PARAMETER)?;
            break;
        }
        let line = line.strip_suffix(b"\n").unwrap_or(&line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let line = String::from_utf8_lossy(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (command, arg) = line.split_once([' ', '\t']).unwrap_or((&line, ""));
        let arg = arg.trim_start_matches([' ', '\t']);
        let result = match command {
            "BYE" => {
                client::stdout_bytes(b"OK closing connection\n")?;
                break;
            }
            "RESET" => {
                session.prompt = Prompt::default();
                OK
            }
            "OPTION" => session.option(arg),
            "GETINFO" => session.info(arg)?,
            "SETDESC" => {
                session.prompt.description = unescape(arg);
                OK
            }
            "SETPROMPT" => {
                session.prompt.prompt = unescape(arg);
                OK
            }
            "SETERROR" => {
                session.prompt.error = unescape(arg);
                OK
            }
            "SETTITLE" => {
                session.prompt.title = unescape(arg);
                OK
            }
            "SETKEYINFO" => {
                session.prompt.keyinfo = (!matches!(arg, "" | "--clear")).then(|| unescape(arg));
                OK
            }
            "SETTIMEOUT" => match arg.parse::<u64>() {
                Ok(seconds) => {
                    session.timeout_secs = (seconds > 0).then_some(seconds);
                    OK
                }
                Err(_) => PARAMETER,
            },
            "SETREPEAT" => {
                session.prompt.repeat = unescape(arg);
                OK
            }
            "SETREPEATERROR" => {
                session.prompt.repeat_error = unescape(arg);
                OK
            }
            "GETPIN" => session.getpin().await?,
            "CONFIRM" if arg.split_whitespace().any(|flag| flag == "--one-button") => {
                session.confirm(Kind::Message).await
            }
            "CONFIRM" => session.confirm(Kind::Confirm).await,
            "MESSAGE" => session.confirm(Kind::Message).await,
            "NOP" | "CAN" | "CANCEL" | "SETOK" | "SETNOTOK" | "SETCANCEL" | "SETQUALITYBAR"
            | "SETQUALITYBAR_TT" | "SETREPEATOK" | "CLEARPASSPHRASE" => OK,
            _ => UNKNOWN,
        };
        client::stdout_bytes(result)?;
    }
    Ok(())
}

pub fn escaped_byte(input: &[u8]) -> Option<(u8, &[u8])> {
    let [b'%', hi, lo, tail @ ..] = input else {
        return None;
    };
    let hi = (*hi as char).to_digit(16)? as u8;
    let lo = (*lo as char).to_digit(16)? as u8;
    Some((hi * 16 + lo, tail))
}

pub fn escape(byte: u8) -> Option<&'static [u8]> {
    match byte {
        b'%' => Some(b"%25"),
        b'\r' => Some(b"%0D"),
        b'\n' => Some(b"%0A"),
        _ => None,
    }
}

pub fn push_escaped(output: &mut Vec<u8>, input: &[u8]) {
    for &byte in input {
        if let Some(escaped) = escape(byte) {
            output.extend_from_slice(escaped);
        } else {
            output.push(byte);
        }
    }
}

fn unescape(arg: &str) -> String {
    let mut input = arg.as_bytes();
    let mut output = Vec::with_capacity(input.len());
    while let Some((&first, rest)) = input.split_first() {
        if let Some((decoded, tail)) = escaped_byte(input) {
            output.push(decoded);
            input = tail;
        } else {
            output.push(first);
            input = rest;
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn write_data(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE));
    for chunk in bytes.chunks(300) {
        line.extend_from_slice(b"D ");
        push_escaped(&mut line, chunk);
        line.push(b'\n');
        client::stdout_bytes(&line)?;
        line.zeroize();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_external_password_cache_option_survives_reset_and_only_applies_to_secrets() {
        let mut session = Session {
            context: ContextHint::default(),
            ttytype: None,
            default_prompt: None,
            timeout_secs: None,
            allow_external_password_cache: false,
            prompt: Prompt::default(),
        };
        assert!(
            !session
                .request(Kind::Secret)
                .context
                .allow_external_password_cache
        );

        assert_eq!(
            session.option("allow-external-password-cache=invalid"),
            PARAMETER
        );
        assert!(!session.allow_external_password_cache);

        assert_eq!(session.option("allow-external-password-cache"), OK);
        assert!(
            session
                .request(Kind::Secret)
                .context
                .allow_external_password_cache
        );
        assert!(
            !session
                .request(Kind::Confirm)
                .context
                .allow_external_password_cache
        );

        // RESET clears per-prompt metadata while preserving session OPTIONs.
        session.prompt.keyinfo = Some("n/0123456789abcdef0123456789abcdef01234567".to_owned());
        session.prompt = Prompt::default();
        assert!(
            session
                .request(Kind::Secret)
                .context
                .allow_external_password_cache
        );
        assert!(session.request(Kind::Secret).context.keyinfo.is_none());

        assert_eq!(session.option("allow-external-password-cache=0"), OK);
        assert!(
            !session
                .request(Kind::Secret)
                .context
                .allow_external_password_cache
        );
        assert_eq!(session.option("allow-external-password-cache=1"), OK);
        assert!(
            session
                .request(Kind::Secret)
                .context
                .allow_external_password_cache
        );
    }
}
