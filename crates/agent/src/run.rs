// SPDX-License-Identifier: Apache-2.0
//! `velarx-agent run`: one agent in one sandbox, from its policy to its receipt.
use crate::{broker, now, place, policy, private_dir, receipt, tree, Res};
use place::Place;
use policy::{Policy, Wall};
use rustix::fs::FlockOperation;
use std::fs::Metadata;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use velarx_sys::flock::flock_retrying;

/// What a run is started with.
pub struct Options {
    pub policy: PathBuf,
    pub command: Vec<String>,
    /// velarx's own options: where its store and its state are.
    pub root: Option<PathBuf>,
    pub runroot: Option<PathBuf>,
}

/// A program of velarx: beside this one, where they are installed together.
fn beside(name: &str) -> Res<PathBuf> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let program = me.with_file_name(name);
    if program.is_file() {
        Ok(program)
    } else {
        Err(format!("{} is missing", program.display()))
    }
}

/// Where the programs of the host are looked up: in no directory an agent, of
/// this run or of another, can write to.
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\
                    :/run/wrappers/bin:/run/current-system/sw/bin";

/// The variables with a file that says which images may be pulled, or how.
const PULL: [&str; 6] = [
    "VELARX_SIGNATURE_POLICY",
    "VELARX_REGISTRIES_CONF",
    "REGISTRY_AUTH_FILE",
    "DOCKER_CONFIG",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// The environment of each program that is started, also by the broker: only
/// what is known to be needed. Others change what the policy says
/// (`VELARX_RUNTIME`, `PODMAN_USERNS`), or load code (`LD_PRELOAD`).
fn environment() -> Vec<(String, String)> {
    let proxies = ["http_proxy", "https_proxy", "all_proxy", "no_proxy"];
    let known = |k: &str| {
        ["HOME", "USER", "LOGNAME", "LANG"].contains(&k)
            || PULL.contains(&k)
            || k.starts_with("XDG_")
            || k.starts_with("DBUS_")
            || proxies.contains(&k.to_ascii_lowercase().as_str())
    };
    std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .filter(|(k, _)| known(k))
        .chain([("PATH".into(), PATH.into())])
        .collect()
}

/// Where gVisor is.
fn runsc(p: &Policy) -> Res<PathBuf> {
    let found = || {
        std::env::split_paths(PATH)
            .map(|dir| dir.join("runsc"))
            .find(|p| p.is_file())
    };
    let runsc = (p.runsc.clone()).or_else(found).ok_or(format!(
        "gVisor's runsc is not in {PATH} (the policy can say where: runsc = PATH)"
    ))?;
    std::path::absolute(runsc).map_err(|e| e.to_string())
}

fn run_dir() -> Res<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR").ok_or("XDG_RUNTIME_DIR is not set")?;
    let dir = Path::new(&base).join("velarx-agent");
    velarx_base::ipc::ensure_private_dir(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

/// What makes common tools take the way out: git asks for the address it was
/// given at the service's address in the sandbox, and pip has its index there.
fn tools(services: &[policy::Service]) -> Vec<(String, String)> {
    let mut out = vec![("VELARX_AGENT_URL".into(), policy::LOCAL.into())];
    for (i, s) in services.iter().enumerate() {
        let key = format!("url.{}.insteadOf", s.local());
        out.push((format!("GIT_CONFIG_KEY_{i}"), key));
        out.push((format!("GIT_CONFIG_VALUE_{i}"), format!("{}/", s.upstream)));
        if s.python_index {
            out.push(("PIP_INDEX_URL".into(), format!("{}simple/", s.local())));
        }
    }
    out.push(("GIT_CONFIG_COUNT".into(), services.len().to_string()));
    // (it would ask the index about pip itself)
    out.push(("PIP_DISABLE_PIP_VERSION_CHECK".into(), "1".into()));
    out
}

/// A connection to the broker, which is started when there is none.
fn broker(dir: &Path, env: &[(String, String)]) -> Res<UnixStream> {
    let socket = dir.join("control.sock");
    // (held until connected: one run starts it, and it does not leave now)
    let lock = velarx_base::ipc::lock_beside(&socket).map_err(|e| e.to_string())?;
    flock_retrying(&lock, FlockOperation::LockExclusive).map_err(|e| e.to_string())?;
    if let Ok(s) = UnixStream::connect(&socket) {
        return Ok(s);
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let started = Command::new("systemd-run")
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .args(["--user", "--quiet", "--collect", "--service-type=notify"])
        .args(["-p", "LimitNOFILE=65536"])
        .args(["-p", "SyslogIdentifier=velarx-agent"])
        .arg(me)
        .arg("serve")
        .arg(&socket)
        .status()
        .map_err(|e| format!("systemd-run: {e}"))?;
    if !started.success() {
        return Err("the broker does not start (journalctl --user -t velarx-agent)".into());
    }
    UnixStream::connect(&socket).map_err(|e| format!("the broker: {e}"))
}

fn velarx_config(dir: &Path, p: &Policy, runsc: Option<&Path>) -> Res<PathBuf> {
    let platform = if p.wall == Wall::GvisorKvm {
        "kvm"
    } else {
        "systrap"
    };
    let mut text = String::new();
    if let Some(runsc) = runsc {
        // No network but the socket; writes go to the layer of the container,
        // where the record finds them.
        text += &format!(
            "[server]\nruntime = \"runsc\"\n[runtimes.runsc]\npath = {runsc:?}\nargs = [\"--ignore-cgroups\", \
             \"--network=none\", \"--host-uds=open\", \"--overlay2=none\", \"--platform={platform}\"]\n"
        );
    }
    if !p.allow_unverified {
        text += "[storage]\nverity_chain = \"require\"\n";
    }
    let file = dir.join("velarx.toml");
    std::fs::write(&file, text).map_err(|e| e.to_string())?;
    Ok(file)
}

/// Refuse a workspace that has one of `guards` in it, under any name, or that is
/// in one: the agent could read a secret there, or change what holds the next run.
fn apart(workspace: &Path, guards: &[PathBuf]) -> Res<Place> {
    let place = Place::of(workspace)?;
    for guard in guards {
        // (also each directory of its name: a link there could be changed)
        let names: Vec<_> = guard.ancestors().map(Place::of).collect::<Res<_>>()?;
        if names.iter().any(|n| n.is_in(&place)) || place.is_in(&names[0]) {
            return Err(format!(
                "the workspace {} has {} in it, or is in it: the agent must not reach that",
                workspace.display(),
                guard.display()
            ));
        }
    }
    Ok(place)
}

/// Refuse a workspace that others can enter: a setuid file the agent makes there
/// would run as this user for them. (The agent can open the workspace itself,
/// but nothing above it.)
fn closed(workspace: &Path) -> Res<()> {
    let (user, group) = (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    );
    let shut = |dir: &Path| {
        // (a group is the user's alone where it has the user's number, as umask
        // takes it; with an ACL these bits are for others too)
        let acl = || rustix::fs::getxattr(dir, "system.posix_acl_access", &mut [0u8; 0]).is_ok();
        let open = |m: Metadata| {
            ![user, 0].contains(&m.uid())
                || m.mode() & 0o001 != 0
                || m.mode() & 0o010 != 0 && (m.gid() != group || group != user || acl())
        };
        dir.metadata().is_ok_and(|m| !open(m))
    };
    let nosuid = rustix::fs::statvfs(workspace)
        .is_ok_and(|s| s.f_flag.contains(rustix::fs::StatVfsMountFlags::NOSUID));
    if nosuid || workspace.ancestors().skip(1).any(shut) {
        return Ok(());
    }
    Err(format!(
        "other users of this machine can enter {}: move it into a directory that is yours only \
         (mode 700)",
        workspace.display()
    ))
}

/// The workspace as a run finds it, if a run may start in it.
fn look(dir: &Path) -> Res<tree::Look> {
    let real = dir
        .canonicalize()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    if real != dir {
        // (an earlier run may have made the link)
        return Err(format!(
            "the workspace {} is really {}: if that is the one you want, name it so",
            dir.display(),
            real.display()
        ));
    }
    let bad = |why: String| Err(format!("the workspace cannot be used: {why}"));
    if let Some(mount) = place::mount_below(dir)? {
        return bad(format!("{} is another mount", mount.display()));
    }
    if let Some(name) = tree::linked(dir) {
        return bad(format!(
            "{name} is a hard link to a file outside of it (replace it by a copy)"
        ));
    }
    let look = tree::look(dir, false, None);
    tree::may_start(&look.tree)?;
    Ok(look)
}

/// Run the command and write the receipt: the exit code of the command.
pub fn run(options: &Options) -> Res<i32> {
    if velarx_base::ids::rootful().map_err(|e| e.to_string())? {
        return Err("not as root: the sandbox is a rootless one".into());
    }
    let command = &options.command;
    let bad = |e: &dyn std::fmt::Display| format!("{}: {e}", options.policy.display());
    let text = std::fs::read_to_string(&options.policy).map_err(|e| bad(&e))?;
    let mut p: Policy = toml::from_str(&text).map_err(|e| bad(&e))?;
    let pinned = ["@sha256:", "@sha512:"].iter().any(|d| p.image.contains(d));
    if !p.allow_tag && !pinned {
        return Err("the image is not named by its digest (or set allow_tag)".into());
    }
    if command.is_empty() {
        return Err("no command".into());
    }
    if p.services.iter().filter(|s| s.python_index).count() > 1 {
        return Err("two services are the Python index".into());
    }
    let mut names: Vec<_> = p.services.iter().map(|s| &s.name).collect();
    names.sort();
    names.dedup();
    if names.len() != p.services.len() {
        return Err("two services have one name".into());
    }

    // (the broker has another current directory: only full paths go to it)
    for path in (p.services.iter_mut())
        .filter_map(|s| s.secret_file.as_mut())
        .chain(p.workspace.as_mut())
    {
        *path = std::path::absolute(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    }

    let velarx_program = beside("velarx")?;
    let relay = beside("velarx-agent-relay")?;
    let env = environment();
    let runsc = match p.wall {
        Wall::Container => None,
        _ => Some(runsc(&p)?),
    };
    let mut place = None;
    if let Some(workspace) = &p.workspace {
        let policy = std::path::absolute(&options.policy).map_err(|e| e.to_string())?;
        let mut guards = vec![policy, velarx_program.clone(), relay.clone(), run_dir()?];
        let keys = receipt::key_dir()?;
        guards.extend([keys.join("key.pem"), keys, receipt::receipts_dir()?]);
        guards.extend(runsc.clone());
        // (the logins of registries, where no variable says where they are)
        guards.extend(std::env::var_os("HOME").map(|h| Path::new(&h).join(".docker")));
        guards.extend([receipt::key_dir()?, run_dir()?].map(|d| d.with_file_name("velarx")));
        for (name, value) in env.iter().filter(|(k, _)| PULL.contains(&k.as_str())) {
            // (one of them is a list, as PATH is)
            let files: Vec<_> = match name.as_str() {
                "SSL_CERT_DIR" => std::env::split_paths(value).collect(),
                _ => vec![value.into()],
            };
            for file in files.iter().filter(|f| !f.as_os_str().is_empty()) {
                guards.push(std::path::absolute(file).map_err(|e| e.to_string())?);
            }
        }
        guards.extend(p.services.iter().filter_map(|s| s.secret_file.clone()));
        let own = velarx_base::dirs::DefaultDirs::current().map_err(|e| e.to_string())?;
        for (dir, own) in [(&options.root, &own.data), (&options.runroot, &own.run)] {
            let dir = dir.as_ref().unwrap_or(own);
            guards.push(std::path::absolute(dir).map_err(|e| e.to_string())?);
        }
        place = Some(apart(workspace, &guards)?);
        closed(workspace)?;
    }

    let id = receipt::random_id()?;
    let dir = run_dir()?.join(&id);
    let inside = dir.join("in");
    private_dir(&inside)?;
    let clean = Clean(dir.clone());
    let calls = dir.join("calls.log");
    let config = velarx_config(&dir, &p, runsc.as_deref())?;
    let program = velarx_program.display().to_string();
    let mut velarx = vec![program, "--config".into(), config.display().to_string()];
    for (option, value) in [("--root", &options.root), ("--runroot", &options.runroot)] {
        if let Some(value) = value {
            let value = std::path::absolute(value).map_err(|e| e.to_string())?;
            velarx.extend([option.into(), value.display().to_string()]);
        }
    }
    let name = format!("agent-{id}");
    let unit = format!("velarx-agent-{id}.scope");
    let remove = velarx
        .iter()
        .cloned()
        .chain(["rm", "-f", "--ignore", "-t", "0", &name].map(String::from));
    let mut control = broker(&run_dir()?, &env)?;
    let ask = broker::Ask {
        socket: inside.join("api.sock"),
        log: calls.clone(),
        services: p.services.clone(),
        remove: remove.collect(),
        env: env.clone(),
        scope: unit.clone(),
        inside: inside.clone(),
        keep: receipt::receipts_dir()?.join(format!("{id}.calls")),
        workspace: p.workspace.clone(),
        place,
        dir: dir.clone(),
    };
    let line = serde_json::to_string(&ask).map_err(|e| e.to_string())?;
    control
        .write_all(format!("{line}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut answers = BufReader::new(control.try_clone().map_err(|e| e.to_string())?);
    let mut hear = |want: &str| {
        let mut said = String::new();
        answers.read_line(&mut said).map_err(|e| e.to_string())?;
        if said.trim_end() != want {
            return Err(format!("the broker: {}", said.trim()));
        }
        Ok(())
    };
    hear("ok")?;
    // (from here on the broker cleans up, also when this process is killed)
    std::mem::forget(clean);

    // (looked at now that no other run can change it)
    let before = p.workspace.as_deref().map(look).transpose()?;

    // The limits hold for gVisor's own processes too: in it, the memory of the
    // agent is memory of the sentry.
    let mut scope = Command::new("systemd-run");
    scope.env_clear().envs(env.iter().map(|(k, v)| (k, v)));
    scope.args([
        "--user",
        "--scope",
        "--quiet",
        "--expand-environment=no",
        "--collect",
        "-p",
        "Delegate=yes",
        "-p",
        "MemorySwapMax=0",
        // (stopped only when its run is gone: nobody waits for it)
        "-p",
        "KillSignal=SIGKILL",
        "--unit",
        &unit,
    ]);
    scope.args(["-p", &format!("MemoryMax={}", p.memory.to_uppercase())]);
    scope.args(["-p", &format!("TasksMax={}", p.pids), "--"]);
    let mut c = scope;
    c.args(&velarx);
    c.args([
        "run",
        "--name",
        &name,
        "--network",
        "none",
        "--cap-drop",
        "all",
        "--interactive",
        // (the proxy is for the pull; its address can have a password in it)
        "--http-proxy=false",
        // (in the layer of the container, where the record finds them)
        "--image-volume=mkdir",
        // This user, outside: the files it makes are the user's, and no user of
        // the image is kept from the workspace.
        "--user",
        "0:0",
    ]);
    // (all of the sandbox stays in the scope that has the limits)
    c.args(["--cgroups=split", "--no-monitor"]);
    c.args([
        "--security-opt",
        "no-new-privileges",
        "--security-opt",
        "label=disable",
    ]);
    for (name, value) in tools(&p.services) {
        c.arg("--env").arg(format!("{name}={value}"));
    }
    c.args(["--entrypoint", "/run/velarx-agent-relay"]);
    c.arg(bind(&inside, "/run/velarx-agent", "ro"));
    c.arg(bind(&relay, "/run/velarx-agent-relay", "ro"));
    if p.allow_unverified {
        c.args(["--security-opt", "verity=off"]);
    }
    if let Some(w) = &p.workspace {
        c.arg(bind(w, "/workspace", "rw"));
        c.args(["--workdir", "/workspace"]);
    }
    let started = now();
    let mut tell = |what: u8| control.write_all(&[what]).map_err(|e| e.to_string());
    tell(broker::STARTS)?;
    let status = c
        .arg(&p.image)
        .args(command)
        .status()
        .map_err(|e| format!("velarx: {e}"))?;
    // (killed itself, and the agent may go on: the broker ends and tidies it)
    let code = (status.code()).ok_or("the sandbox was killed: no receipt")?;
    // (no more calls: the log is complete)
    tell(broker::ENDED)?;
    hear("done")?;
    let after = (p.workspace.as_deref()).map(|dir| tree::look(dir, true, before.as_ref()).tree);

    let info = Command::new(&velarx[0])
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .args(&velarx[1..])
        .args(["container", "inspect", &name])
        .output()
        .map_err(|e| e.to_string())?;
    // (without a receipt the broker keeps the record of the calls)
    let written = receipt::write(&receipt::Facts {
        id: &id,
        policy: &p,
        policy_text: &text,
        command,
        started,
        code,
        inspect: &info.stdout,
        calls: &calls,
        before: before.map(|look| look.tree),
        after: after.as_ref(),
    })?;
    // (the broker may remove all of it now; the workspace is tidy)
    let _ = tell(broker::TIDY);
    eprintln!("velarx-agent: receipt {}", written.display());
    Ok(code)
}

/// The option for a file or a directory of the host, whatever its name has in it.
fn bind(from: &Path, to: &str, how: &str) -> String {
    let from = from.display().to_string().replace('"', "\"\"");
    format!("--mount=type=bind,\"src={from}\",dst={to},{how}")
}

struct Clean(PathBuf);
impl Drop for Clean {
    fn drop(&mut self) {
        let _ = velarx_base::tree::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_workspace_has_nothing_in_it_that_guards_a_run() {
        let dir = tempfile::tempdir().unwrap();
        let (work, other) = (dir.path().join("work"), dir.path().join("other"));
        for d in [&work, &other] {
            std::fs::create_dir(d).unwrap();
            std::fs::write(d.join("secret"), "x").unwrap();
        }
        // (a link that the agent could change, and one that leads to its files)
        std::os::unix::fs::symlink(other.join("secret"), work.join("link")).unwrap();
        std::os::unix::fs::symlink(work.join("secret"), other.join("link")).unwrap();
        assert!(apart(&work, &[other.join("secret")]).is_ok());
        for bad in [work.join("secret"), work.join("link"), other.join("link")] {
            assert!(
                apart(&work, std::slice::from_ref(&bad)).is_err(),
                "{}",
                bad.display()
            );
        }
        assert!(apart(dir.path(), std::slice::from_ref(&other)).is_err());
        assert!(apart(&other.join("sub"), std::slice::from_ref(&other)).is_err());
    }
}
