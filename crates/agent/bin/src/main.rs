// SPDX-License-Identifier: Apache-2.0
//! `velarx-agent run POLICY -- COMMAND...`, `velarx-agent verify RECEIPT`.
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use velarx_agent::{broker, receipt, run};

#[derive(Parser)]
#[command(
    name = "velarx-agent",
    about = "Run an AI agent in a velarx sandbox, with its secrets and its network rules outside",
    version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("VELARX_GIT_COMMIT"), ")")
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a command in a sandbox and write a signed receipt
    Run {
        /// The store of velarx (its --root)
        #[arg(long)]
        root: Option<PathBuf>,
        /// The state of velarx (its --runroot)
        #[arg(long)]
        runroot: Option<PathBuf>,
        /// What the sandbox may do (a TOML file)
        policy: PathBuf,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Check the signature of a receipt and print what it says
    Verify { receipt: PathBuf },
    /// The process that holds the secrets (`run` starts it)
    #[command(hide = true)]
    Serve { socket: PathBuf },
}

fn main() {
    let done = match Cli::parse().command {
        Command::Run {
            root,
            runroot,
            policy,
            command,
        } => run::run(&run::Options {
            policy,
            command,
            root,
            runroot,
        }),
        Command::Verify { receipt } => receipt::verify(&receipt).map(|text| {
            println!("{text}");
            0
        }),
        Command::Serve { socket } => broker::serve(&socket).map(|()| 0),
    };
    match done {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("velarx-agent: {e}");
            std::process::exit(125)
        }
    }
}
