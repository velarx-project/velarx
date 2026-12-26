// SPDX-License-Identifier: Apache-2.0
//! The one process outside the sandboxes, shared by all of them: it holds the
//! secrets, lets the approved calls through and logs each call. A sandbox is
//! known by the socket it was given, and has nothing to present.
use crate::place::Place;
use crate::policy::Service;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fs::{flock, FlockOperation, OFlags};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use velarx_base::ipc::{accept_failure, AcceptFailure, ACCEPT_WAIT};

type Https = hyper_tls::HttpsConnector<HttpConnector>;
type Failure = Box<dyn std::error::Error + Send + Sync>;
type Body = BoxBody<Bytes, Failure>;

/// Connections of one sandbox at a time.
const CONNECTIONS: usize = 64;
/// The longest path with its query. A longer one is refused, so an approved
/// call is always recorded in full.
const LONGEST: usize = 2048;
/// The largest record of one sandbox. When it is full, no more calls.
const RECORD: usize = 8 << 20;
/// The request headers every service gets.
const HEADERS: [&str; 6] = [
    "accept",
    "content-encoding",
    "git-protocol",
    "content-type",
    "content-length",
    "user-agent",
];

/// What `velarx-agent run` asks for. The sandbox's way out lasts as long as the
/// connection that asked. (A broker that does not know all of what it is
/// asked, as one of another build, refuses.)
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    pub socket: PathBuf,
    pub log: PathBuf,
    pub services: Vec<Service>,
    /// The command that removes the sandbox, and its environment: velarx finds
    /// its store by it. It runs when the one that asked is gone, killed or not:
    /// no sandbox outlives its run.
    pub remove: Vec<String>,
    pub env: Vec<(String, String)>,
    /// The unit that has all of the sandbox in it.
    pub scope: String,
    /// The directory only the sandbox sees: without it none starts.
    pub inside: PathBuf,
    /// Where the record of the calls goes when there is no receipt.
    pub keep: PathBuf,
    /// No file of it keeps a setuid or setgid bit after the run.
    pub workspace: Option<PathBuf>,
    /// Where that really is.
    pub place: Option<Place>,
    /// The directory of the run, removed last.
    pub dir: PathBuf,
}

struct Open {
    service: Service,
    secret: Option<(HeaderName, HeaderValue, Vec<u8>)>,
    headers: Vec<HeaderName>,
}

struct Log {
    file: std::fs::File,
    size: usize,
    calls: u64,
    full: bool,
}

struct Sandbox {
    open: Vec<Open>,
    log: Mutex<Log>,
    client: Client<Https, Body>,
}

/// (not from a FIFO: the broker is there for all runs, and waits for none)
fn read_secret(file: &Path) -> std::io::Result<String> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits() as i32)
        .open(file)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("the secret is not in a file"));
    }
    let mut text = String::new();
    f.take(64 << 10).read_to_string(&mut text)?;
    Ok(text)
}

fn opened(service: Service) -> Result<Open, String> {
    service.check()?;
    let err = |e: &dyn std::fmt::Display| format!("service {}: {e}", service.name);
    let secret = match &service.secret_file {
        None => None,
        Some(file) => {
            let text = read_secret(file).map_err(|e| err(&e))?;
            let text = text.trim();
            if text.is_empty() {
                return Err(err(&"the secret file is empty"));
            }
            let mut value = HeaderValue::from_str(&format!("{}{text}", service.secret_prefix))
                .map_err(|_| err(&"the secret is no header value"))?;
            value.set_sensitive(true);
            let name = HeaderName::try_from(&service.secret_header).map_err(|e| err(&e))?;
            Some((name, value, text.as_bytes().to_vec()))
        }
    };
    let mut headers: Vec<_> = HEADERS.iter().map(|h| HeaderName::from_static(h)).collect();
    for h in &service.headers {
        headers.push(HeaderName::try_from(h).map_err(|e| err(&e))?);
    }
    Ok(Open {
        service,
        secret,
        headers,
    })
}

fn text(status: StatusCode, message: &str) -> Response<Body> {
    let body = Full::new(Bytes::from(format!("velarx-agent: {message}\n")));
    let mut r = Response::new(body.map_err(|e| match e {}).boxed());
    *r.status_mut() = status;
    r
}

impl Log {
    /// The number of a call, once it is recorded.
    fn begin(&mut self, mut line: serde_json::Value) -> Option<u64> {
        if self.full {
            return None;
        }
        self.calls += 1;
        line["call"] = self.calls.into();
        let mut text = format!("{line}\n");
        if self.size + text.len() > RECORD {
            self.full = true;
            text = format!("{}\n", serde_json::json!({"full": true}));
        }
        self.size += text.len();
        // (after a line that is not all there, no other would be readable)
        self.full |= self.file.write_all(text.as_bytes()).is_err();
        (!self.full).then_some(self.calls)
    }

    /// What became of a call. (Not counted: it is one short line for each call.)
    fn end(&mut self, call: u64, what: serde_json::Value) {
        let _ = writeln!(
            self.file,
            "{}",
            serde_json::json!({"end": call, "is": what})
        );
    }
}

/// The answer's body: stopped before the secret if that is in it, and with the
/// addresses of other services as the sandbox reaches them.
struct Guard {
    body: Incoming,
    secret: Option<Vec<u8>>,
    links: Vec<(Vec<u8>, Vec<u8>)>,
    /// The end of what came so far, if the secret or an address could begin there.
    held: Vec<u8>,
    sandbox: Arc<Sandbox>,
    call: u64,
    over: bool,
}

/// How much of the end of `data` is a beginning of `secret`.
fn beginning(data: &[u8], secret: &[u8]) -> usize {
    (1..secret.len().min(data.len() + 1))
        .rev()
        .find(|n| data.ends_with(&secret[..*n]))
        .unwrap_or(0)
}

/// The data with each address of `links` replaced, up to its last `keep` bytes,
/// and what is held of it. (In one pass: an address that was put in is none to
/// replace.)
fn replaced(data: &[u8], links: &[(Vec<u8>, Vec<u8>)], keep: usize) -> (Vec<u8>, Vec<u8>) {
    let (mut out, mut at) = (Vec::with_capacity(data.len()), 0);
    while at < data.len() - keep {
        match links.iter().find(|(from, _)| data[at..].starts_with(from)) {
            Some((from, to)) => {
                out.extend_from_slice(to);
                at += from.len();
            }
            None => {
                out.push(data[at]);
                at += 1;
            }
        }
    }
    (out, data[at..].to_vec())
}

fn holds(data: &[u8], secret: &[u8]) -> bool {
    data.windows(secret.len()).any(|w| w == secret)
}

/// Whether a header has the secret in its value, or in its name (which has no
/// capitals any more).
fn told(headers: &HeaderMap, secret: &[u8]) -> bool {
    let small = secret.to_ascii_lowercase();
    headers.iter().any(|(name, value)| {
        holds(name.as_str().as_bytes(), &small) || holds(value.as_bytes(), secret)
    })
}

/// Whether an answer of a package index is a list of links, and no package.
fn is_document(headers: &HeaderMap) -> bool {
    let kind = headers.get("content-type").and_then(|v| v.to_str().ok());
    kind.is_some_and(|k| {
        ["text/html", "application/json", "application/vnd.pypi."]
            .iter()
            .any(|d| k.to_ascii_lowercase().starts_with(d))
    })
}

impl hyper::body::Body for Guard {
    type Data = Bytes;
    type Error = Failure;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Failure>>> {
        while !self.over {
            let frame = match std::task::ready!(Pin::new(&mut self.body).poll_frame(cx)) {
                Some(Ok(frame)) => frame,
                Some(Err(e)) => {
                    self.over = true;
                    return Poll::Ready(Some(Err(e.into())));
                }
                None => {
                    self.over = true;
                    let (rest, _) = replaced(&self.held, &self.links, 0);
                    self.held.clear();
                    if rest.is_empty() {
                        break;
                    }
                    return Poll::Ready(Some(Ok(Frame::data(rest.into()))));
                }
            };
            // (trailers are dropped)
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let mut all = std::mem::take(&mut self.held);
            all.extend_from_slice(&data);
            if self.secret.as_ref().is_some_and(|s| holds(&all, s)) {
                self.over = true;
                self.sandbox
                    .log()
                    .end(self.call, "stopped: the answer had the secret in it".into());
                return Poll::Ready(Some(Err("the answer had the secret in it".into())));
            }
            let wanted = self.links.iter().map(|(from, _)| from).chain(&self.secret);
            let keep = wanted.map(|w| beginning(&all, w)).max().unwrap_or(0);
            (all, self.held) = replaced(&all, &self.links, keep);
            if !all.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(all.into()))));
            }
        }
        Poll::Ready(None)
    }
}

/// The first `n` bytes, for a record of something refused.
fn short(s: &str, n: usize) -> String {
    match s.get(..n) {
        Some(start) if s.len() > n => format!("{start}... ({} bytes)", s.len()),
        _ => s.into(),
    }
}

impl Sandbox {
    fn log(&self) -> std::sync::MutexGuard<'_, Log> {
        self.log.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn call(self: Arc<Self>, req: Request<Incoming>) -> Response<Body> {
        let approved = self.approve(&req);
        // Recorded before it is sent: a sandbox that hangs up or ends does not
        // take a call out of the record.
        let call = self.log().begin(serde_json::json!({
            "time": crate::now(),
            "method": short(req.method().as_str(), 32),
            "path": short(req.uri().path(), LONGEST),
            "query": req.uri().query().map(|q| short(q, LONGEST)),
            "allowed": approved.is_ok(),
        }));
        let Some(call) = call else {
            return text(
                StatusCode::SERVICE_UNAVAILABLE,
                "the record cannot be written, or is full",
            );
        };
        let answer = match approved {
            Ok((open, uri)) => self.clone().send(req, open, uri, call).await,
            Err(why) => text(StatusCode::FORBIDDEN, why),
        };
        self.log().end(call, answer.status().as_u16().into());
        answer
    }

    /// The service a call is for (its place in the list), and its address there.
    fn approve(&self, req: &Request<Incoming>) -> Result<(usize, String), &'static str> {
        if req.uri().authority().is_some() {
            return Err("not a proxy: call /SERVICE/path");
        }
        let path = req.uri().path();
        let query = req.uri().query();
        if path.len() + query.map_or(0, str::len) > LONGEST {
            return Err("the path is too long");
        }
        let (name, _) = path
            .get(1..)
            .and_then(|p| p.split_once('/'))
            .ok_or("call /SERVICE/path")?;
        let at = self
            .open
            .iter()
            .position(|o| o.service.name == name)
            .ok_or("no such service")?;
        let service = &self.open[at].service;
        let rest = &path[name.len() + 1..];
        if !service.allows(req.method().as_str(), rest, query.is_some()) {
            return Err("this call is not approved");
        }
        let query = query.map(|q| format!("?{q}")).unwrap_or_default();
        Ok((at, format!("{}{rest}{query}", service.upstream)))
    }

    async fn send(
        self: Arc<Self>,
        req: Request<Incoming>,
        at: usize,
        uri: String,
        call: u64,
    ) -> Response<Body> {
        let open = &self.open[at];
        let (head, body) = req.into_parts();
        let mut headers = HeaderMap::new();
        for name in &open.headers {
            for value in head.headers.get_all(name) {
                headers.append(name.clone(), value.clone());
            }
        }
        if let Some((name, value, _)) = &open.secret {
            headers.insert(name.clone(), value.clone());
        }
        // (a compressed answer cannot be searched)
        if open.secret.is_some() || open.service.python_index {
            headers.insert("accept-encoding", HeaderValue::from_static("identity"));
        }
        let mut out = match Request::builder()
            .method(head.method)
            .uri(uri)
            .body(body.map_err(Failure::from).boxed())
        {
            Ok(out) => out,
            Err(_) => return text(StatusCode::BAD_REQUEST, "not a request"),
        };
        *out.headers_mut() = headers;
        // (no redirect is followed: the secret goes to the upstream only)
        let limit = Duration::from_secs(open.service.timeout);
        let answer = match tokio::time::timeout(limit, self.client.request(out)).await {
            Ok(Ok(a)) => a,
            Ok(Err(_)) => return text(StatusCode::BAD_GATEWAY, "the service does not answer"),
            Err(_) => return text(StatusCode::GATEWAY_TIMEOUT, "the service is too slow"),
        };
        let (mut head, body) = answer.into_parts();
        // (the words after the status are the service's: they could be the secret)
        head.extensions.clear();
        for name in [
            "set-cookie",
            "connection",
            "transfer-encoding",
            "keep-alive",
            "upgrade",
            "trailer",
        ] {
            head.headers.remove(name);
        }
        let secret = open.secret.as_ref().map(|(_, _, s)| s.clone());
        let links: Vec<_> = if open.service.python_index && is_document(&head.headers) {
            let link = |o: &Open| {
                let from = format!("{}/", o.service.upstream);
                (from.into_bytes(), o.service.local().into_bytes())
            };
            self.open.iter().map(link).collect()
        } else {
            Vec::new()
        };
        if secret.is_none() && links.is_empty() {
            return Response::from_parts(head, body.map_err(Failure::from).boxed());
        }
        if secret.as_ref().is_some_and(|s| told(&head.headers, s)) {
            return text(StatusCode::BAD_GATEWAY, "the answer had the secret in it");
        }
        if head.headers.contains_key("content-encoding") {
            return text(
                StatusCode::BAD_GATEWAY,
                "the answer is compressed: it cannot be searched",
            );
        }
        if !links.is_empty() {
            // (its length changes)
            head.headers.remove("content-length");
        }
        let guard = Guard {
            body,
            secret,
            links,
            held: Vec::new(),
            sandbox: self.clone(),
            call,
            over: false,
        };
        Response::from_parts(head, guard.boxed())
    }
}

/// Whether to accept again after the error `e`, once there may be room for it.
async fn goes_on(e: &std::io::Error) -> bool {
    match accept_failure(e) {
        AcceptFailure::Retry => true,
        AcceptFailure::Wait => {
            tokio::time::sleep(ACCEPT_WAIT).await;
            true
        }
        AcceptFailure::Broken => false,
    }
}

async fn serve_sandbox(listener: UnixListener, sandbox: Arc<Sandbox>) {
    let mut conns = JoinSet::new();
    loop {
        while conns.len() >= CONNECTIONS {
            conns.join_next().await;
        }
        tokio::select! {
            Some(_) = conns.join_next() => {}
            conn = listener.accept() => match conn {
                Ok((conn, _)) => {
                    let sandbox = sandbox.clone();
                    conns.spawn(async move {
                        let service = hyper::service::service_fn(|req| {
                            let sandbox = sandbox.clone();
                            async move { Ok::<_, std::convert::Infallible>(sandbox.call(req).await) }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(30))
                            .max_buf_size(64 << 10)
                            .serve_connection(TokioIo::new(conn), service)
                            .await;
                    });
                }
                Err(e) if goes_on(&e).await => {}
                Err(_) => return,
            }
        }
    }
}

fn begin(ask: &Ask, client: Client<Https, Body>) -> Result<(UnixListener, Arc<Sandbox>), String> {
    let open = ask
        .services
        .iter()
        .cloned()
        .map(opened)
        .collect::<Result<_, _>>()?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&ask.log)
        .map_err(|e| format!("{}: {e}", ask.log.display()))?;
    let listener = UnixListener::bind(&ask.socket).map_err(|e| format!("the socket: {e}"))?;
    // (the directories above are the user's only; inside, any user of the
    // sandbox may call)
    std::fs::set_permissions(&ask.socket, std::fs::Permissions::from_mode(0o666))
        .map_err(|e| e.to_string())?;
    Ok((
        listener,
        Arc::new(Sandbox {
            open,
            log: Mutex::new(Log {
                file: log,
                size: 0,
                calls: 0,
                full: false,
            }),
            client,
        }),
    ))
}

/// The workspaces in use, by all runs, and whether the run is over and only
/// being removed.
static IN_USE: Mutex<Vec<(Place, bool)>> = Mutex::new(Vec::new());
/// One of them changed, or is free again.
static CHANGED: Notify = Notify::const_new();
/// How long a run waits to hear that the one before it, killed just now, is over.
const NOTICE: Duration = Duration::from_secs(3);

/// A workspace one run has for itself until all of it is removed and tidied:
/// no other run in it, in a part of it or around it. A run that could change
/// what is around another's workspace could put a link in its place.
struct Claim(Place);

impl Claim {
    /// Refused with whether the other run is over.
    fn new(dir: &Place) -> Result<Self, (String, bool)> {
        let mut all = IN_USE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, over)) = all.iter().find(|(o, _)| o.overlaps(dir)) {
            let why = "another run uses the workspace, or a part of it";
            return Err((why.into(), *over));
        }
        all.push((dir.clone(), false));
        Ok(Self(dir.clone()))
    }

    /// Say whether the run is over.
    fn over(&self, over: bool) {
        let mut all = IN_USE.lock().unwrap_or_else(|e| e.into_inner());
        for claim in all.iter_mut().filter(|c| c.0 == self.0) {
            claim.1 = over;
        }
        CHANGED.notify_waiters();
    }

    /// Wait for a run that is being removed, and not for one that goes on.
    async fn wait(dir: Option<&Place>) -> Result<Option<Self>, String> {
        let Some(dir) = dir else { return Ok(None) };
        let notice = tokio::time::sleep(NOTICE);
        tokio::pin!(notice);
        loop {
            // (made before the look: no wake-up is missed)
            let changed = CHANGED.notified();
            match Self::new(dir) {
                Ok(claim) => return Ok(Some(claim)),
                Err((_, true)) => changed.await,
                Err((why, false)) => tokio::select! {
                    _ = changed => {}
                    _ = &mut notice => return Err(why),
                },
            }
        }
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut all = IN_USE.lock().unwrap_or_else(|e| e.into_inner());
        all.retain(|(dir, _)| *dir != self.0);
        CHANGED.notify_waiters();
    }
}

async fn control(conn: UnixStream, client: Client<Https, Body>) -> std::io::Result<()> {
    let mut conn = BufReader::new(conn);
    let mut line = String::new();
    (&mut conn).take(1 << 20).read_line(&mut line).await?;
    let begun = match serde_json::from_str::<Ask>(&line) {
        Ok(ask) => match Claim::wait(ask.place.as_ref()).await {
            // (a secret may be on a file system that hangs)
            Ok(claim) => tokio::task::spawn_blocking(move || {
                begin(&ask, client).map(|(l, s)| (ask, claim, l, s))
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string())),
            Err(e) => Err(e),
        },
        Err(e) => Err(e.to_string()),
    };
    match begun {
        Err(e) => conn.write_all(format!("{e}\n").as_bytes()).await,
        Ok((ask, claim, listener, sandbox)) => {
            let untidy = run_ends(&mut conn, listener, sandbox).await;
            claim.iter().for_each(|c| c.over(true));
            if !end(ask, untidy).await {
                // (its workspace is never given to another run)
                claim.iter().for_each(|c| c.over(false));
                std::future::pending::<()>().await;
            }
            Ok(())
        }
    }
}

/// Remove what is left of a run. `untidy`: it was killed, and its sandbox may
/// run, or be about to start. Whether the sandbox is gone.
async fn end(ask: Ask, untidy: bool) -> bool {
    let said = |what: &str, done: std::io::Result<()>| {
        if let Err(e) = done {
            eprintln!("{}: {what}: {e}", ask.scope);
        }
    };
    let mut kept = true;
    if untidy {
        let (log, keep, inside) = (ask.log.clone(), ask.keep.clone(), ask.inside.clone());
        let copy = blocking(move || match log.metadata()?.len() {
            0 => Ok(()),
            _ => std::fs::copy(log, &keep).map(|_| ()).inspect_err(|_| {
                // (not a part of it that looks like all)
                let _ = std::fs::remove_file(&keep);
            }),
        });
        let copied = copy.await;
        kept = copied.is_ok();
        said(
            &format!("the record stays in {}", ask.log.display()),
            copied,
        );
        let gone = blocking(move || velarx_base::tree::remove_dir_all(&inside));
        said("the way out", gone.await);
        stop(&ask).await;
    }
    let removed = command(&ask.remove, &ask.env).await;
    let failed = removed.is_err();
    said("remove", removed);
    if failed {
        stop(&ask).await;
        if !stopped(&ask).await {
            eprintln!("{}: the sandbox may still run: stop this unit", ask.scope);
            return false;
        }
    }
    let (dir, workspace) = (ask.dir.clone(), ask.workspace.clone());
    let done = blocking(move || {
        if let Some(workspace) = workspace.filter(|_| untidy) {
            crate::tree::tidy(&workspace);
        }
        if kept {
            velarx_base::tree::remove_dir_all(&dir)?;
        }
        Ok(())
    });
    said("clean up", done.await);
    true
}

/// Stop the unit of the sandbox, and wait for that. (It fails when there is none:
/// the sandbox did not start.)
async fn stop(ask: &Ask) {
    let stop = ["systemctl", "--user", "--quiet", "stop", &ask.scope].map(String::from);
    let _ = command(&stop, &ask.env).await;
}

/// Whether systemd says that the unit does not run. (It says so of one that never
/// started; no answer is no such word.)
async fn stopped(ask: &Ask) -> bool {
    let state = tokio::process::Command::new("systemctl")
        .args(["--user", "is-active", &ask.scope])
        .env_clear()
        .envs(ask.env.iter().map(|(k, v)| (k, v)))
        .output()
        .await;
    state.is_ok_and(|o| matches!(o.stdout.trim_ascii(), b"inactive" | b"failed"))
}

async fn blocking(
    work: impl FnOnce() -> std::io::Result<()> + Send + 'static,
) -> std::io::Result<()> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| Err(e.into()))
}

/// Run a command with only the environment `env`: the broker's own is the user
/// manager's, and an agent may write to a directory of that PATH.
async fn command(line: &[String], env: &[(String, String)]) -> std::io::Result<()> {
    let Some((program, args)) = line.split_first() else {
        return Ok(());
    };
    let mut c = tokio::process::Command::new(program);
    c.args(args)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null());
    let status = c.status().await?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(status.to_string()))
    }
}

/// What `velarx-agent run` says, one byte each: the sandbox starts, it ended, and the
/// receipt is written and the workspace tidied.
pub const STARTS: u8 = b's';
pub const ENDED: u8 = b'e';
pub const TIDY: u8 = b't';

/// Serve the calls until the run says it ended or is gone, then say that the
/// record is complete, and wait until the run has read it. Whether a sandbox
/// was started and nobody tidied after it.
async fn run_ends(
    conn: &mut BufReader<UnixStream>,
    listener: UnixListener,
    sandbox: Arc<Sandbox>,
) -> bool {
    if conn.write_all(b"ok\n").await.is_err() {
        return false;
    }
    let mut started = false;
    {
        let serving = serve_sandbox(listener, sandbox);
        tokio::pin!(serving);
        loop {
            tokio::select! {
                _ = &mut serving => return started,
                said = conn.read_u8() => match said {
                    Ok(STARTS) => started = true,
                    Ok(ENDED) => break,
                    _ => return started,
                }
            }
        }
    }
    let _ = conn.write_all(b"done\n").await;
    started && !matches!(conn.read_u8().await, Ok(TIDY))
}

/// How long the broker stays when no run needs it.
const IDLE: Duration = Duration::from_secs(10);

/// Serve the runs that connect to `socket`, and leave when there are none. The
/// one that starts it holds the lock beside the socket until it is connected.
pub fn serve(socket: &Path) -> Result<(), String> {
    let ready = velarx_base::sdnotify::Notifier::take().map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async {
        if UnixStream::connect(socket).await.is_ok() {
            return Err("already running".into());
        }
        let _ = std::fs::remove_file(socket);
        let listener = UnixListener::bind(socket).map_err(|e| e.to_string())?;
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_timer(TokioTimer::new())
            .build(Https::new());
        if let Some(ready) = ready {
            ready.notify("READY=1").map_err(|e| e.to_string())?;
        }
        let mut runs = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = runs.join_next() => {}
                conn = listener.accept() => match conn {
                    Ok((conn, _)) => {
                        runs.spawn(control(conn, client.clone()));
                    }
                    Err(e) if goes_on(&e).await => {}
                    Err(e) => return Err(format!("{}: {e}", socket.display())),
                },
                _ = tokio::time::sleep(IDLE), if runs.is_empty() => {
                    if leaves(socket, &listener).map_err(|e| e.to_string())? {
                        return Ok(());
                    }
                }
            }
        }
    })
}

/// Give the socket up, unless a run is about to connect to it (it has the
/// lock) or has done so.
fn leaves(socket: &Path, listener: &UnixListener) -> std::io::Result<bool> {
    let lock = velarx_base::ipc::lock_beside(socket)?;
    if flock(&lock, FlockOperation::NonBlockingLockExclusive).is_err() {
        return Ok(false);
    }
    let mut waiting = [PollFd::new(listener, PollFlags::IN)];
    if poll(&mut waiting, Some(&Timespec::default()))? > 0 {
        return Ok(false);
    }
    std::fs::remove_file(socket)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_broker_does_not_leave_a_run_that_connects() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = UnixListener::bind(&socket).unwrap();
            let lock = velarx_base::ipc::lock_beside(&socket).unwrap();
            flock(&lock, FlockOperation::LockExclusive).unwrap();
            assert!(!leaves(&socket, &listener).unwrap(), "it has the lock");
            let run = std::os::unix::net::UnixStream::connect(&socket).unwrap();
            drop(lock);
            assert!(!leaves(&socket, &listener).unwrap(), "it is connected");
            listener.accept().await.unwrap();
            drop(run);
            assert!(leaves(&socket, &listener).unwrap());
            assert!(!socket.exists());
        });
    }

    #[test]
    fn only_a_possible_beginning_of_the_secret_is_held_back() {
        assert_eq!(beginning(b"hello", b"tok-1"), 0);
        assert_eq!(beginning(b"hello to", b"tok-1"), 2);
        assert_eq!(beginning(b"tok-", b"tok-1"), 4);
        assert_eq!(beginning(b"aab", b"aaab"), 0);
        assert_eq!(beginning(b"xaa", b"aaab"), 2);
        assert_eq!(beginning(b"", b"x"), 0);
    }

    #[test]
    fn an_address_is_replaced_wherever_it_is() {
        let links = [
            (b"https://f/".to_vec(), b"https://i/f/".to_vec()),
            (b"https://i/".to_vec(), b"https://i/i/".to_vec()),
        ];
        let is = |s: &str, keep, out: &str, held: &str| {
            let want = (out.as_bytes().to_vec(), held.as_bytes().to_vec());
            assert_eq!(replaced(s.as_bytes(), &links, keep), want, "{s}");
        };
        is(
            "https://f/a https://f/b",
            0,
            "https://i/f/a https://i/f/b",
            "",
        );
        is("https://i/a https://f", 9, "https://i/i/a ", "https://f");
        is("https://f/a", 3, "https://i/f/", "a");
    }

    #[test]
    fn a_header_is_searched_for_the_secret() {
        let with = |name: &'static str, value: &'static str| {
            told(
                &HeaderMap::from_iter([(
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                )]),
                b"Tok-1",
            )
        };
        assert!(with("x-a", "a Tok-1"));
        assert!(with("x-tok-1", "a"));
        assert!(!with("x-a", "a"));
    }

    #[test]
    fn only_the_documents_of_an_index_have_links() {
        for (kind, want) in [
            ("text/html; charset=UTF-8", true),
            ("application/vnd.pypi.simple.v1+json", true),
            ("application/octet-stream", false),
            ("application/zip", false),
        ] {
            let headers = HeaderMap::from_iter([(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static(kind),
            )]);
            assert_eq!(is_document(&headers), want, "{kind}");
        }
        assert!(!is_document(&HeaderMap::new()));
    }

    #[test]
    fn workspaces_do_not_overlap() {
        let claim = |dir: &str| Claim::new(&Place::of(Path::new(dir)).unwrap());
        let one = claim("/w/a").unwrap();
        for taken in ["/w/a", "/w/a/b", "/w", "/"] {
            assert!(claim(taken).is_err(), "{taken}");
        }
        let two = claim("/w/ab").unwrap();
        drop(one);
        claim("/w/a/b").unwrap();
        assert!(claim("/w").is_err());
        drop(two);
        claim("/w").unwrap();
    }

    #[test]
    fn a_run_waits_for_one_that_is_over_only() {
        let dir = &Place::of(Path::new("/over")).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let one = Claim::new(dir).unwrap();
            assert!(Claim::wait(Some(dir)).await.is_err(), "it goes on");
            one.over(true);
            let place = dir.clone();
            let next = tokio::spawn(async move { Claim::wait(Some(&place)).await });
            tokio::time::sleep(NOTICE * 10).await;
            assert!(!next.is_finished(), "it is being removed");
            drop(one);
            assert!(next.await.unwrap().is_ok());
        });
    }

    #[test]
    fn a_full_record_takes_no_more_calls() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let mut log = Log {
            file: std::fs::File::create(&path).unwrap(),
            size: RECORD - 100,
            calls: 0,
            full: false,
        };
        assert_eq!(log.begin(serde_json::json!({"path": "/a"})), Some(1));
        assert_eq!(
            log.begin(serde_json::json!({"path": "b".repeat(200)})),
            None
        );
        assert_eq!(log.begin(serde_json::json!({"path": "/c"})), None);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.ends_with("{\"full\":true}\n"));

        // (open for reading only: no write works)
        log.file = std::fs::File::open(&path).unwrap();
        (log.size, log.full) = (0, false);
        assert_eq!(log.begin(serde_json::json!({"path": "/d"})), None);
        assert!(log.full, "a record that cannot be written takes no more");
    }

    #[test]
    fn a_secret_is_read_from_a_file_only() {
        let dir = tempfile::tempdir().unwrap();
        let (file, fifo) = (dir.path().join("file"), dir.path().join("fifo"));
        std::fs::write(&file, "secret").unwrap();
        assert_eq!(read_secret(&file).unwrap(), "secret");
        let mode = rustix::fs::Mode::RWXU;
        rustix::fs::mknodat(rustix::fs::CWD, &fifo, rustix::fs::FileType::Fifo, mode, 0).unwrap();
        assert!(read_secret(&fifo).is_err(), "and no wait for a writer");
    }
}
