// SPDX-License-Identifier: Apache-2.0
//! Runs inside the sandbox, before the agent: common tools speak TCP, the way
//! out is a unix socket. Listens on 127.0.0.1:8080, forwards to that socket and
//! runs the command. Nothing is trusted to it: an agent that kills it only
//! loses its own way out.
use rustix::process::{kill_process, wait, Pid, Signal, WaitOptions};
use std::io::{copy, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{exit, Command};
use std::sync::mpsc::{channel, Receiver};
use std::thread;
use tokio::signal::unix::{signal, SignalKind};

const SOCKET: &str = "/run/velarx-agent/api.sock";

fn forward(tcp: TcpStream) -> std::io::Result<()> {
    let unix = UnixStream::connect(SOCKET)?;
    let (mut from_tcp, mut to_unix) = (tcp.try_clone()?, unix.try_clone()?);
    // (thread::spawn panics at the task limit, and that ends the sandbox)
    let up = thread::Builder::new().stack_size(64 << 10).spawn(move || {
        let _ = copy(&mut from_tcp, &mut to_unix);
        let _ = to_unix.shutdown(Shutdown::Write);
    })?;
    let (mut from_unix, mut to_tcp) = (unix, tcp);
    let _ = copy(&mut from_unix, &mut to_tcp);
    let _ = to_tcp.flush();
    let _ = to_tcp.shutdown(Shutdown::Both);
    let _ = up.join();
    Ok(())
}

/// Take what asks the agent to end, and pass it on to the process that `agent`
/// gives: the kernel does not end the first process of a sandbox for it.
fn pass_on(agent: Receiver<Pid>) -> std::io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?;
    let (mut terminate, mut interrupt) = {
        let _in = runtime.enter();
        (
            signal(SignalKind::terminate())?,
            signal(SignalKind::interrupt())?,
        )
    };
    thread::spawn(move || {
        let Ok(agent) = agent.recv() else { return };
        runtime.block_on(async {
            loop {
                let signal = tokio::select! {
                    _ = terminate.recv() => Signal::TERM,
                    _ = interrupt.recv() => Signal::INT,
                };
                let _ = kill_process(agent, signal);
            }
        })
    });
    Ok(())
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let Some((program, rest)) = args.split_first() else {
        eprintln!("velarx-agent-relay: no command");
        exit(125);
    };
    match TcpListener::bind("127.0.0.1:8080") {
        Ok(listener) => {
            thread::spawn(move || {
                for conn in listener.incoming().flatten() {
                    let _ = thread::Builder::new()
                        .stack_size(64 << 10)
                        .spawn(move || forward(conn));
                }
            });
        }
        Err(e) => eprintln!("velarx-agent-relay: no way out: {e}"),
    }
    // (before there is an agent: no signal is lost)
    let (started, agent) = channel();
    if let Err(e) = pass_on(agent) {
        eprintln!("velarx-agent-relay: no signal is passed on: {e}");
    }
    let child = match Command::new(program).args(rest).spawn() {
        Ok(child) => Pid::from_child(&child),
        Err(e) => {
            eprintln!("velarx-agent-relay: {}: {e}", program.to_string_lossy());
            exit(127);
        }
    };
    let _ = started.send(child);
    // (the first process of the sandbox: those that lost their parent are its own)
    loop {
        match wait(WaitOptions::empty()) {
            Ok(Some((pid, s))) if pid == child => {
                let signal = || 128 + s.terminating_signal().unwrap_or(0);
                exit(s.exit_status().unwrap_or_else(signal));
            }
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => {
                eprintln!("velarx-agent-relay: {e}");
                exit(125);
            }
        }
    }
}
