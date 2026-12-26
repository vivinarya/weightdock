//! Entry point for `model-audit-cli`.

mod cli;
mod commands;
mod menu;
mod render;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        let _ = colored::control::set_virtual_terminal(true);
    }

    let parsed = cli::Cli::parse();
    commands::execute(parsed)
}
