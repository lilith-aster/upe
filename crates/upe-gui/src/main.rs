//! upe-gui: GTK 4 frontend for uped. Built as its own executable so the
//! multicall `upe` binary does not link GTK.

mod bridge;
mod card;
mod i18n;
mod list;
mod model;
mod popup;
mod secret;
mod style;

use clap::{Parser, Subcommand};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "upe-gui",
    version,
    about = "Answer upe authentication prompts on the desktop"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Show pending requests and history (the default).
    List,
    /// Show one approval dialog for the request JSON on stdin; for `exec` serves.
    Popup,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    i18n::init();
    match cli.command.unwrap_or(Command::List) {
        Command::List => list::run(),
        Command::Popup => popup::run(),
    }
}
