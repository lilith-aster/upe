use crate::cli::ensure_answered;
use crate::client;
use crate::protocol::{Kind, Source, Submission};
use anyhow::{Context, Result};
use std::ffi::OsString;

pub async fn run(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let prompt = args.next().context("askpass requires a prompt")?;
    let kind = match std::env::var("SSH_ASKPASS_PROMPT").as_deref() {
        Ok("confirm") => Kind::Confirm,
        Ok("none") => Kind::Message,
        _ => Kind::Secret,
    };
    let request = Submission::new(kind, Source::Askpass, prompt.to_string_lossy().into_owned());
    let (status, secret) = client::submit(request).await?;
    ensure_answered(status)?;
    if kind == Kind::Secret {
        let secret = secret.context("uped returned no secret")?;
        client::stdout_bytes(secret.bytes())?;
        client::stdout_bytes(b"\n")?;
    }
    Ok(())
}
