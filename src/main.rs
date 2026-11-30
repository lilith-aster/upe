mod ask_password;
mod askpass;
mod audit;
mod cache;
mod cli;
mod config;
mod daemon;
mod origin;
mod pinentry;
mod polkit;
mod prompt;
mod runtime;
mod serve;
mod ssh_tty;
mod sysagent;
mod tui;

use anyhow::Result;
use clap::Parser;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::ExitCode;
use upe_ipc::{client, protocol};

enum Applet {
    Daemon,
    Tui,
    Pinentry,
    Askpass,
    AskPassword,
    Sysagent,
    SysagentWorker,
    PolkitAgent,
}

impl Applet {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "uped" | "daemon" => Some(Self::Daemon),
            "upe-tui" | "tui" => Some(Self::Tui),
            "upe-pinentry" | "pinentry" => Some(Self::Pinentry),
            "upe-askpass" | "askpass" => Some(Self::Askpass),
            "upe-ask-password-agent" | "ask-password-agent" => Some(Self::AskPassword),
            "upe-sysagent" | "sysagent" => Some(Self::Sysagent),
            "sysagent-worker" => Some(Self::SysagentWorker),
            "upe-polkit-agent" | "polkit-agent" => Some(Self::PolkitAgent),
            _ => None,
        }
    }
}

fn main() -> ExitCode {
    if std::env::args_os().next().as_deref() == Some(OsStr::new(serve::LAUNCH_CHILD)) {
        return serve::launch_child();
    }
    run_app()
}

#[tokio::main(flavor = "current_thread")]
async fn run_app() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("upe: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let mut args = std::env::args_os();
    let program = args.next().unwrap_or_else(|| OsString::from("upe"));
    let name = Path::new(&program)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("upe");
    let mut args = args.peekable();
    let applet = Applet::from_name(name).or_else(|| {
        let applet = Applet::from_name(args.peek()?.to_str()?)?;
        args.next();
        Some(applet)
    });

    match applet {
        Some(Applet::Daemon) => {
            let args =
                cli::DaemonArgs::parse_from(std::iter::once(OsString::from("uped")).chain(args));
            daemon::run(args.max_pending_secs).await
        }
        Some(Applet::Askpass) => askpass::run(args).await,
        Some(Applet::AskPassword) => ask_password::run(args, false).await,
        Some(Applet::Sysagent) => ask_password::run(args, true).await,
        Some(Applet::SysagentWorker) => sysagent::worker(args).await,
        Some(Applet::Pinentry) => pinentry::run(args).await,
        Some(Applet::PolkitAgent) => {
            polkit::Args::parse_from(
                std::iter::once(OsString::from("upe-polkit-agent")).chain(args),
            );
            polkit::run().await
        }
        Some(Applet::Tui) => {
            tui::Args::parse_from(std::iter::once(OsString::from("upe-tui")).chain(args));
            tui::run().await
        }
        None => cli::run(cli::Cli::parse_from(std::iter::once(program).chain(args))).await,
    }
}
