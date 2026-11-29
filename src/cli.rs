use crate::protocol::{Frontend, Kind, Source, Status, Submission, now_ms, printable};
use crate::{client, prompt, ssh_tty};
use anyhow::{Result, bail, ensure};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(version, about = "Submit and answer authentication prompts")]
pub struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// List pending prompts.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Answer with a secret from stdin, or approve with --yes.
    Answer {
        id: String,
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Deny a pending prompt.
    Deny { id: String },
    /// Show daemon state.
    State {
        #[arg(long)]
        json: bool,
    },
    /// Submit a prompt and wait for the answer.
    Ask(Ask),
    /// Manage the password cache.
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
    /// Answer pending prompts in the foreground controlling terminal.
    Prompt {
        /// Restore the previous screen when the shell resumes.
        #[arg(long)]
        tty: bool,
    },
    /// Print the hook for an interactive SSH shell.
    ShellInit { shell: ssh_tty::Shell },
    /// Notify the registered SSH shells of a request.
    SignalTtys,
    #[command(hide = true)]
    #[command(name = "_shell-tty")]
    ShellTty {
        action: ssh_tty::Action,
        shell: ssh_tty::Shell,
        pid: i32,
    },
}

#[derive(Subcommand)]
enum CacheCommand {
    /// Clear all cached secrets.
    Clear,
}

#[derive(Args)]
struct Ask {
    #[arg(long, value_enum, default_value_t = Kind::Secret)]
    kind: Kind,
    #[arg(long, value_name = "SECONDS")]
    timeout: Option<u64>,
    #[arg(long, default_value = "")]
    title: String,
    #[arg(long, default_value = "")]
    description: String,
    prompt: String,
}

#[derive(Parser)]
#[command(name = "uped", version, about = "Run the upe user daemon")]
pub struct DaemonArgs {
    #[arg(long, env = "UPE_MAX_PENDING_SECS")]
    pub max_pending_secs: Option<u64>,
}

pub async fn run(cli: Cli) -> Result<()> {
    match cli.command.unwrap_or(Command::Prompt { tty: false }) {
        Command::Prompt { tty } => prompt::run(tty).await?,
        Command::ShellInit { shell } => ssh_tty::shell_init(shell)?,
        Command::SignalTtys => ssh_tty::signal_ttys()?,
        Command::ShellTty { action, shell, pid } => ssh_tty::shell_tty(action, shell, pid)?,
        Command::List { json } => {
            let snapshot = client::snapshot().await?;
            if json {
                println!("{}", serde_json::to_string(&snapshot.pending)?);
            } else {
                for item in &snapshot.pending {
                    println!(
                        "{}\t{:?}\t{:?}\t{}s\t{}",
                        item.short_id(),
                        item.submission.source,
                        item.submission.kind,
                        item.deadline_ms.saturating_sub(now_ms()).div_ceil(1000),
                        printable(&item.submission.prompt),
                    );
                }
            }
        }
        Command::State { json } => {
            let snapshot = client::snapshot().await?;
            if json {
                println!("{}", serde_json::to_string(&snapshot)?);
            } else {
                println!("pending {}", snapshot.pending.len());
                println!("online frontends {}", snapshot.online_frontends);
            }
        }
        Command::Answer { id, yes } => {
            let secret = if yes {
                None
            } else {
                Some(client::stdin_secret()?)
            };
            client::change(Frontend::Answer { id, secret }).await?;
        }
        Command::Deny { id } => client::change(Frontend::Deny { id }).await?,
        Command::Ask(args) => {
            let mut request = Submission::new(args.kind, Source::Cli, args.prompt);
            request.title = args.title;
            request.description = args.description;
            request.timeout_secs = args.timeout;
            let (status, secret) = client::submit(request).await?;
            ensure_answered(status)?;
            if args.kind == Kind::Secret {
                let secret = secret.ok_or_else(|| anyhow::anyhow!("uped returned no secret"))?;
                client::stdout_bytes(secret.bytes())?;
                client::stdout_bytes(b"\n")?;
            } else {
                ensure!(secret.is_none(), "unexpected secret from uped");
            }
        }
        Command::Cache {
            command: CacheCommand::Clear,
        } => client::change(Frontend::CacheClear).await?,
    }
    Ok(())
}

pub fn ensure_answered(status: Status) -> Result<()> {
    match status {
        Status::Answered => Ok(()),
        Status::Denied => bail!("request denied"),
        Status::Expired => bail!("request expired"),
        Status::Pending | Status::Cancelled => bail!("request cancelled"),
    }
}
