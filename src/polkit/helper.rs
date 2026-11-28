use crate::protocol::{IO_TIMEOUT, Secret};
use anyhow::{Context, Result, bail, ensure};
use std::ffi::{CStr, OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;

const HELPER_SOCKET: &str = "/run/polkit/agent-helper.socket";
const HELPER_PATHS: &[&str] = &[
    "/usr/lib/polkit-1/polkit-agent-helper-1",
    "/usr/libexec/polkit-agent-helper-1",
    "/usr/lib/policykit-1/polkit-agent-helper-1",
];
const MAX_LINE: usize = 4096 * 4 + 32;
const MAX_NOTICE: usize = 2048;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Conversation {
    Success,
    Failure,
    Cancelled,
}

pub(super) async fn run<F, Fut>(username: &OsStr, cookie: &str, prompt: F) -> Result<Conversation>
where
    F: FnMut(String, String, String) -> Fut,
    Fut: Future<Output = Result<Option<Secret>>>,
{
    if let Ok(Ok(socket)) =
        tokio::time::timeout(IO_TIMEOUT, UnixStream::connect(HELPER_SOCKET)).await
    {
        return run_socket(socket, 0, username, cookie, prompt).await;
    }

    let path = HELPER_PATHS
        .iter()
        .find(|path| {
            std::fs::metadata(path).is_ok_and(|meta| {
                meta.is_file()
                    && meta.uid() == 0
                    && meta.mode() & 0o4022 == 0o4000
                    && meta.mode() & 0o111 != 0
            })
        })
        .context("no trusted setuid polkit helper found")?;
    run_executable(Path::new(path), username, cookie, prompt).await
}

pub(super) async fn run_socket<F, Fut>(
    socket: UnixStream,
    expected_uid: u32,
    username: &OsStr,
    cookie: &str,
    prompt: F,
) -> Result<Conversation>
where
    F: FnMut(String, String, String) -> Fut,
    Fut: Future<Output = Result<Option<Secret>>>,
{
    ensure!(
        socket.peer_cred()?.uid() == expected_uid,
        "untrusted polkit helper socket"
    );
    let (input, mut output) = socket.into_split();
    write_line(&mut output, username.as_encoded_bytes()).await?;
    write_line(&mut output, cookie.as_bytes()).await?;
    converse(input, output, prompt).await
}

pub(super) async fn run_executable<F, Fut>(
    path: &Path,
    username: &OsStr,
    cookie: &str,
    prompt: F,
) -> Result<Conversation>
where
    F: FnMut(String, String, String) -> Fut,
    Fut: Future<Output = Result<Option<Secret>>>,
{
    let mut command = Command::new(path);
    command
        .arg(username)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for name in ["LANG", "LANGUAGE", "LC_ALL", "LC_MESSAGES"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let mut child = command
        .spawn()
        .context("could not start the polkit helper")?;
    let mut output = child.stdin.take().context("missing polkit helper stdin")?;
    let input = child
        .stdout
        .take()
        .context("missing polkit helper stdout")?;
    write_line(&mut output, cookie.as_bytes()).await?;
    let result = converse(input, output, prompt).await?;
    if result == Conversation::Success {
        let status = tokio::time::timeout(IO_TIMEOUT, child.wait())
            .await
            .context("polkit helper exit timed out")??;
        ensure!(status.success(), "polkit helper exited unsuccessfully");
    }
    Ok(result)
}

async fn write_line(output: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    output.write_all(bytes).await?;
    output.write_all(b"\n").await?;
    output.flush().await
}

async fn converse<F, Fut>(
    input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    mut prompt: F,
) -> Result<Conversation>
where
    F: FnMut(String, String, String) -> Fut,
    Fut: Future<Output = Result<Option<Secret>>>,
{
    let mut input = BufReader::new(input);
    let mut line = Vec::new();
    let mut notices = String::new();
    let mut errors = String::new();
    loop {
        line.clear();
        (&mut input)
            .take(MAX_LINE as u64)
            .read_until(b'\n', &mut line)
            .await?;
        ensure!(line.pop() == Some(b'\n'), "incomplete polkit helper line");
        match line.as_slice() {
            b"SUCCESS" => return Ok(Conversation::Success),
            b"FAILURE" => return Ok(Conversation::Failure),
            _ => {}
        }
        let Some(separator) = line.iter().position(|byte| *byte == b' ') else {
            bail!("unexpected polkit helper response");
        };
        let message = unescape(&line[separator + 1..])?;
        match &line[..separator] {
            b"PAM_PROMPT_ECHO_OFF" | b"PAM_PROMPT_ECHO_ON" => {
                let Some(secret) = prompt(
                    message,
                    std::mem::take(&mut notices),
                    std::mem::take(&mut errors),
                )
                .await?
                else {
                    return Ok(Conversation::Cancelled);
                };
                secret.validate_polkit_response()?;
                write_line(&mut output, secret.bytes()).await?;
            }
            b"PAM_TEXT_INFO" => append_notice(&mut notices, &message),
            b"PAM_ERROR_MSG" => append_notice(&mut errors, &message),
            _ => bail!("unexpected polkit helper response"),
        }
    }
}

fn append_notice(out: &mut String, message: &str) {
    if message.is_empty() {
        return;
    }
    if !out.is_empty() && out.len() < MAX_NOTICE {
        out.push('\n');
    }
    let length = (MAX_NOTICE - out.len()).min(message.len());
    out.push_str(&message[..char_boundary(message, length)]);
}

// The helper uses GLib's g_strescape, including octal escapes for UTF-8 bytes.
fn unescape(mut input: &[u8]) -> Result<String> {
    let mut text = Vec::with_capacity(4096.min(input.len()));
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        let value = if byte == b'\\' {
            let (&escaped, rest) = input
                .split_first()
                .context("incomplete polkit helper escape")?;
            input = rest;
            match escaped {
                b'b' => 8,
                b'f' => 12,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'v' => 11,
                b'"' | b'\\' => escaped,
                b'0'..=b'3' => {
                    let [a @ b'0'..=b'7', b @ b'0'..=b'7', rest @ ..] = input else {
                        bail!("invalid polkit helper octal escape");
                    };
                    input = rest;
                    (escaped - b'0') * 64 + (a - b'0') * 8 + (b - b'0')
                }
                _ => bail!("invalid polkit helper escape"),
            }
        } else {
            byte
        };
        ensure!(value != 0, "invalid NUL in polkit helper message");
        text.push(value);
    }
    let mut text = String::from_utf8_lossy(&text).into_owned();
    text.truncate(char_boundary(&text, 4096));
    Ok(text)
}

pub(super) fn char_boundary(text: &str, max: usize) -> usize {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

pub(super) fn username(uid: u32) -> Result<Option<OsString>> {
    let mut buffer = vec![0; 16_384];
    loop {
        let mut passwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut entry = std::ptr::null_mut();
        // getpwuid_r writes the record into `passwd` and stores its strings in `buffer`.
        let error = unsafe {
            libc::getpwuid_r(
                uid,
                passwd.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut entry,
            )
        };
        match error {
            0 if entry.is_null() => return Ok(None),
            0 => {
                // A successful lookup with a non-null result initialized the record and its name.
                let name_ptr = unsafe { (*entry).pw_name };
                ensure!(!name_ptr.is_null(), "missing PAM username");
                let name = unsafe { CStr::from_ptr(name_ptr) }.to_bytes();
                ensure!(
                    !name.is_empty()
                        && !name.starts_with(b"-")
                        && !name.contains(&b'\n')
                        && !name.contains(&b'\r')
                        && name.len() <= 256,
                    "unsupported PAM username"
                );
                return Ok(Some(OsString::from_vec(name.to_vec())));
            }
            libc::ERANGE if buffer.len() < 1_048_576 => buffer.resize(buffer.len() * 2, 0),
            error => {
                return Err(io::Error::from_raw_os_error(error))
                    .context("polkit user lookup failed");
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn conversation_relays_multiple_prompts_and_waits_for_success() {
        let (client, mut helper) = tokio::io::duplex(1024);
        let (input, output) = tokio::io::split(client);
        let mock = async {
            helper
                .write_all(b"PAM_TEXT_INFO Test notice\nPAM_PROMPT_ECHO_OFF Cl\\303\\251\\nsecr\\303\\250te\n")
                .await
                .unwrap();
            let mut reply = [0; 7];
            helper.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"sample\n");
            helper
                .write_all(b"PAM_ERROR_MSG Test error\nPAM_PROMPT_ECHO_ON Code:\n")
                .await
                .unwrap();
            let mut reply = [0; 5];
            helper.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"1234\n");
            helper.write_all(b"SUCCESS\n").await.unwrap();
        };
        let mut count = 0;
        let task = converse(input, output, |prompt, notice, error| {
            let response: &[u8] = match count {
                0 => {
                    assert_eq!(
                        (prompt.as_str(), notice.as_str(), error.as_str()),
                        ("Clé\nsecrète", "Test notice", "")
                    );
                    b"sample"
                }
                1 => {
                    assert_eq!(
                        (prompt.as_str(), notice.as_str(), error.as_str()),
                        ("Code:", "", "Test error")
                    );
                    b"1234"
                }
                _ => panic!("unexpected prompt"),
            };
            count += 1;
            std::future::ready(Ok(Some(
                Secret::new(Zeroizing::new(response.to_vec())).unwrap(),
            )))
        });
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(task, mock)
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap(), Conversation::Success);
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn conversation_never_writes_a_multiline_or_oversized_secret() {
        for reply in [b"line\nline".to_vec(), vec![b'a'; 511]] {
            let mut output = Vec::new();
            assert!(
                converse(
                    &b"PAM_PROMPT_ECHO_OFF Password:\nSUCCESS\n"[..],
                    &mut output,
                    |_, _, _| {
                        std::future::ready(Ok(Some(
                            Secret::new(Zeroizing::new(reply.clone())).unwrap(),
                        )))
                    }
                )
                .await
                .is_err()
            );
            assert!(output.is_empty());
        }
    }

    #[tokio::test]
    async fn conversation_treats_failure_and_truncated_success_as_unsuccessful() {
        let prompt = |_, _, _| std::future::ready(Ok(None));
        assert_eq!(
            converse(&b"FAILURE\n"[..], tokio::io::sink(), prompt)
                .await
                .unwrap(),
            Conversation::Failure
        );
        for input in [&b"SUCCESS BAD\n"[..], &b"SUCCESS"[..]] {
            assert!(converse(input, tokio::io::sink(), prompt).await.is_err());
        }
    }

    #[tokio::test]
    async fn socket_transport_validates_peer_uid_and_exchanges_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("helper.socket");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let uid = rustix::process::getuid().as_raw();

        // Untrusted peer UID must be rejected before writing anything.
        let wrong_uid = if uid == 0 { 1 } else { 0 };
        let client = UnixStream::connect(&path).await.unwrap();
        let (_server, _) = listener.accept().await.unwrap();
        let err = run_socket(
            client,
            wrong_uid,
            OsStr::new("alice"),
            "cookie-1",
            |_, _, _| std::future::ready(Ok(None)),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("untrusted polkit helper socket"));

        // Matching peer UID exchanges username, cookie, prompt, secret, and SUCCESS.
        let client = UnixStream::connect(&path).await.unwrap();
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut user = String::new();
            let mut cookie = String::new();
            reader.read_line(&mut user).await.unwrap();
            reader.read_line(&mut cookie).await.unwrap();
            assert_eq!(user, "alice\n");
            assert_eq!(cookie, "cookie-1\n");
            write_half
                .write_all(b"PAM_PROMPT_ECHO_OFF Password:\n")
                .await
                .unwrap();
            let mut reply = String::new();
            reader.read_line(&mut reply).await.unwrap();
            assert_eq!(reply, "dummy-secret\n");
            write_half.write_all(b"SUCCESS\n").await.unwrap();
        });
        let result = run_socket(
            client,
            uid,
            OsStr::new("alice"),
            "cookie-1",
            |prompt, _, _| {
                assert_eq!(prompt, "Password:");
                std::future::ready(Ok(Some(
                    Secret::new(Zeroizing::new(b"dummy-secret".to_vec())).unwrap(),
                )))
            },
        )
        .await
        .unwrap();
        server_task.await.unwrap();
        assert_eq!(result, Conversation::Success);
    }

    #[tokio::test]
    async fn executable_transport_clears_env_checks_exit_status_and_handles_cancel() {
        use std::os::unix::fs::PermissionsExt;

        // Verify the parent test runner actually has these environment variables set so the
        // helper script's emptiness assertions genuinely validate `env_clear()`.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert!(std::env::var_os("CARGO_PKG_NAME").is_some());

        let dir = tempfile::tempdir().unwrap();
        let helper = dir.path().join("mock-helper.sh");
        std::fs::write(
            &helper,
            r#"#!/bin/sh
set -eu
[ "$1" = "alice" ] || exit 11
[ -z "${CARGO_MANIFEST_DIR:-}" ] || exit 12
[ -z "${CARGO_PKG_NAME:-}" ] || exit 14
IFS= read -r cookie
[ "$cookie" = "cookie-ok" ] || [ "$cookie" = "cookie-bad-exit" ] || exit 13
printf 'PAM_PROMPT_ECHO_OFF Helper password:\n'
IFS= read -r pass || exit 0
[ "$pass" = "dummy-pass" ] || { printf 'FAILURE\n'; exit 1; }
printf 'SUCCESS\n'
if [ "$cookie" = "cookie-bad-exit" ]; then
    exit 2
fi
"#,
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let result = run_executable(&helper, OsStr::new("alice"), "cookie-ok", |prompt, _, _| {
            assert_eq!(prompt, "Helper password:");
            std::future::ready(Ok(Some(
                Secret::new(Zeroizing::new(b"dummy-pass".to_vec())).unwrap(),
            )))
        })
        .await
        .unwrap();
        assert_eq!(result, Conversation::Success);

        // Helper reporting SUCCESS but exiting non-zero must fail.
        let err = run_executable(
            &helper,
            OsStr::new("alice"),
            "cookie-bad-exit",
            |_, _, _| {
                std::future::ready(Ok(Some(
                    Secret::new(Zeroizing::new(b"dummy-pass".to_vec())).unwrap(),
                )))
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("exited unsuccessfully"));

        // Cancelled prompt returns Cancelled cleanly.
        let cancelled = run_executable(&helper, OsStr::new("alice"), "cookie-ok", |_, _, _| {
            std::future::ready(Ok(None))
        })
        .await
        .unwrap();
        assert_eq!(cancelled, Conversation::Cancelled);
    }
}
