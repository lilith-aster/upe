use crate::config::{Config, RouteState};
use crate::logind;
use crate::origin;
use crate::protocol::{
    COMMAND_FRAME, Channel, Frontend, History, IO_TIMEOUT, Kind, MAX_SYSTEMD_PASSWORD_SECRET,
    MAX_TIMEOUT_SECS, Reply, Request, Secret, SessionState, Snapshot, Source, Status, Submission,
    TuiState, now_ms, send,
};
use crate::runtime::{Listeners, peer_pid};
use crate::serve::{self, Decision, Event};
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use uuid::Uuid;

const MAX_PENDING: usize = 32;
const MAX_HISTORY: usize = 100;
// OpenSSH reads at most 1023 bytes from askpass, including the trailing LF.
const MAX_ASKPASS_SECRET: usize = 1022;

struct Pending {
    request: Request,
    deadline: Instant,
    response: oneshot::Sender<Outcome>,
    tui: bool,
    notified: BTreeSet<String>,
    serves: BTreeMap<String, RunningServe>,
}

struct RunningServe {
    token: Uuid,
    _cancel: oneshot::Sender<()>,
}

struct Outcome {
    reply: Reply,
    history: History,
    delivered: Option<oneshot::Sender<bool>>,
}

struct Answer {
    channel: Channel,
    secret: Option<Secret>,
    delivered: Option<oneshot::Sender<bool>>,
}

#[derive(Default)]
struct State {
    pending: BTreeMap<Uuid, Pending>,
    history: VecDeque<History>,
    tui: TuiState,
    away: bool,
    away_until: Option<(Instant, u64)>,
    session: SessionState,
    shutting_down: bool,
}

struct Daemon {
    config: Config,
    state: Mutex<State>,
    snapshots: watch::Sender<Arc<Snapshot>>,
    tui_snapshots: watch::Sender<Arc<Snapshot>>,
    jobs: mpsc::UnboundedSender<serve::Job>,
}

impl Daemon {
    fn new(config: Config, session: SessionState, jobs: mpsc::UnboundedSender<serve::Job>) -> Self {
        let snapshot = Arc::new(Snapshot {
            session,
            ..Snapshot::default()
        });
        Self {
            config,
            state: Mutex::new(State {
                session,
                ..State::default()
            }),
            snapshots: watch::channel(snapshot.clone()).0,
            tui_snapshots: watch::channel(snapshot).0,
            jobs,
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("daemon state lock poisoned")
    }

    fn publish(&self, state: &State) {
        let snapshot = |tui_only: bool| {
            let mut pending: Vec<_> = state
                .pending
                .values()
                .filter(|item| !tui_only || item.tui)
                .map(|item| item.request.clone())
                .collect();
            pending.sort_by_key(|item| item.created_ms);
            Arc::new(Snapshot {
                pending,
                history: state.history.iter().cloned().collect(),
                tui: state.tui,
                away: state.away,
                away_until_ms: state.away_until.map(|(_, wall_time)| wall_time),
                session: state.session,
            })
        };
        self.snapshots.send_replace(snapshot(false));
        self.tui_snapshots.send_replace(snapshot(true));
    }

    fn reroute(&self, state: &mut State) {
        let context = RouteState {
            tui: state.tui,
            session: state.session,
            away: state.away,
        };
        let mut done = Vec::new();
        for (id, pending) in &mut state.pending {
            if pending.deadline <= Instant::now() {
                done.push((*id, Status::Expired, None));
                continue;
            }
            let targets = self.config.targets(&pending.request, context);
            if targets.deny {
                done.push((
                    *id,
                    Status::Denied,
                    Some(Answer {
                        channel: Channel::Route,
                        secret: None,
                        delivered: None,
                    }),
                ));
                continue;
            }
            pending.tui = targets.tui;
            pending
                .serves
                .retain(|name, _| targets.serve.contains(name));
            for name in targets.serve {
                if pending.serves.contains_key(&name) || pending.notified.contains(&name) {
                    continue;
                }
                let serve = self.config.serve[&name].clone();
                let (cancel, cancelled) = oneshot::channel();
                let token = Uuid::new_v4();
                let job = serve::Job {
                    request: pending.request.clone(),
                    name: name.clone(),
                    token,
                    serve,
                    cancelled,
                };
                if self.jobs.send(job).is_ok() {
                    pending.serves.insert(
                        name,
                        RunningServe {
                            token,
                            _cancel: cancel,
                        },
                    );
                }
            }
        }
        for (id, status, answer) in done {
            self.finish(state, id, status, answer);
        }
        self.publish(state);
    }

    fn session_changed(&self, session: SessionState) {
        let mut state = self.state();
        state.session = session;
        self.reroute(&mut state);
    }

    fn shutdown(&self) {
        let mut state = self.state();
        state.shutting_down = true;
        state.pending.clear();
    }

    fn enqueue(
        &self,
        submission: Submission,
        pid: Option<i32>,
    ) -> Result<(Uuid, Instant, Option<u64>, oneshot::Receiver<Outcome>)> {
        submission.validate()?;
        let origin = origin::inspect(pid);
        let mut state = self.state();
        ensure!(!state.shutting_down, "daemon is shutting down");
        ensure!(
            state.pending.len() < MAX_PENDING,
            "too many pending requests"
        );
        let id = loop {
            let id = Uuid::new_v4();
            if !state.pending.contains_key(&id) {
                break id;
            }
        };
        let seconds = submission
            .timeout_secs
            .unwrap_or(self.config.max_pending_secs)
            .min(self.config.max_pending_secs);
        let not_after = submission.not_after_monotonic_usec;
        let duration = not_after
            .map(crate::protocol::monotonic_remaining)
            .unwrap_or(Duration::MAX)
            .min(Duration::from_secs(seconds));
        let deadline = Instant::now() + duration;
        let created_ms = now_ms();
        let (response, receiver) = oneshot::channel();
        let request = Request {
            id,
            origin,
            submission,
            created_ms,
            deadline_ms: created_ms.saturating_add(duration.as_millis() as u64),
            state: Status::Pending,
        };
        state.pending.insert(
            id,
            Pending {
                request,
                deadline,
                response,
                tui: false,
                notified: BTreeSet::new(),
                serves: BTreeMap::new(),
            },
        );
        self.reroute(&mut state);
        Ok((id, deadline, not_after, receiver))
    }

    fn finish(&self, state: &mut State, id: Uuid, status: Status, answer: Option<Answer>) {
        let Some(pending) = state.pending.remove(&id) else {
            return;
        };
        let (channel, secret, delivered) = answer.map_or((None, None, None), |answer| {
            (Some(answer.channel), answer.secret, answer.delivered)
        });
        let outcome = Outcome {
            reply: Reply::Outcome { status, secret },
            history: History {
                id,
                kind: pending.request.submission.kind,
                source: pending.request.submission.source,
                status,
                channel,
                finished_ms: 0,
            },
            delivered,
        };
        if let Err(outcome) = pending.response.send(outcome) {
            self.record(state, outcome.history, false);
        } else {
            self.publish(state);
        }
    }

    fn record(&self, state: &mut State, mut history: History, delivered: bool) {
        if !delivered && matches!(history.status, Status::Answered | Status::Denied) {
            history.status = Status::Cancelled;
            history.channel = None;
        }
        history.finished_ms = now_ms();
        state.history.push_front(history);
        state.history.truncate(MAX_HISTORY);
        self.publish(state);
    }

    async fn resolve(
        &self,
        id: &str,
        deny: bool,
        secret: Option<Secret>,
        channel: Channel,
    ) -> Result<()> {
        let receipt = self.claim(id, deny, secret, channel)?;
        ensure!(
            receipt.await.unwrap_or(false),
            "requester disconnected before reply"
        );
        Ok(())
    }

    fn claim(
        &self,
        id: &str,
        deny: bool,
        secret: Option<Secret>,
        channel: Channel,
    ) -> Result<oneshot::Receiver<bool>> {
        let normalized = id.replace('-', "").to_ascii_lowercase();
        ensure!(
            (4..=32).contains(&normalized.len())
                && normalized.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid request ID"
        );
        let mut state = self.state();
        let mut matches = state.pending.values().filter(|pending| {
            (!matches!(channel, Channel::Tui) || pending.tui)
                && pending
                    .request
                    .id
                    .simple()
                    .to_string()
                    .starts_with(&normalized)
        });
        let pending = matches
            .next()
            .context("no pending request matches that ID")?;
        ensure!(
            matches.next().is_none(),
            "ambiguous request ID, use more digits"
        );
        let id = pending.request.id;
        if pending.deadline <= Instant::now() {
            self.finish(&mut state, id, Status::Expired, None);
            bail!("request expired");
        }
        if !deny {
            validate_answer(&pending.request, secret.as_ref())?;
        }
        let status = if deny {
            Status::Denied
        } else {
            Status::Answered
        };
        let (delivered, receipt) = oneshot::channel();
        self.finish(
            &mut state,
            id,
            status,
            Some(Answer {
                channel,
                secret,
                delivered: Some(delivered),
            }),
        );
        Ok(receipt)
    }

    fn handle_serve_event(&self, id: Uuid, name: &str, token: Uuid, event: Event) {
        let mut state = self.state();
        let Some(pending) = state.pending.get_mut(&id) else {
            return;
        };
        if pending
            .serves
            .get(name)
            .is_none_or(|serve| serve.token != token)
        {
            return;
        }
        if pending.deadline <= Instant::now() {
            self.finish(&mut state, id, Status::Expired, None);
            return;
        }
        let Event::Decision(decision) = event else {
            pending.notified.insert(name.to_owned());
            return;
        };
        let (status, secret) = match decision {
            Decision::Deny => (Status::Denied, None),
            Decision::Answer(secret) => {
                if validate_answer(&pending.request, secret.as_ref()).is_err() {
                    return;
                }
                (Status::Answered, secret)
            }
        };
        self.finish(
            &mut state,
            id,
            status,
            Some(Answer {
                channel: Channel::Serve,
                secret,
                delivered: None,
            }),
        );
    }

    fn set_away(&self, enabled: bool, duration_secs: Option<u64>) -> Result<()> {
        if let Some(seconds) = duration_secs {
            ensure!(
                enabled && (1..=MAX_TIMEOUT_SECS).contains(&seconds),
                "invalid away duration"
            );
        }
        let mut state = self.state();
        state.away = enabled;
        state.away_until = duration_secs.map(|seconds| {
            (
                Instant::now() + Duration::from_secs(seconds),
                now_ms() + seconds * 1000,
            )
        });
        self.reroute(&mut state);
        Ok(())
    }

    fn expire_away(&self) {
        let mut state = self.state();
        if state
            .away_until
            .is_some_and(|(deadline, _)| deadline <= Instant::now())
        {
            state.away = false;
            state.away_until = None;
            self.reroute(&mut state);
        }
    }

    fn attach(&self, remote: bool) -> Attachment<'_> {
        let mut state = self.state();
        state.tui.count += 1;
        state.tui.remote_count += usize::from(remote);
        state.tui.attached = true;
        state.tui.remote = state.tui.remote_count > 0;
        self.reroute(&mut state);
        Attachment {
            daemon: self,
            remote,
        }
    }
}

struct Attachment<'a> {
    daemon: &'a Daemon,
    remote: bool,
}

impl Drop for Attachment<'_> {
    fn drop(&mut self) {
        let mut state = self.daemon.state();
        state.tui.count -= 1;
        state.tui.remote_count -= usize::from(self.remote);
        state.tui.attached = state.tui.count > 0;
        state.tui.remote = state.tui.remote_count > 0;
        self.daemon.reroute(&mut state);
    }
}

fn validate_answer(request: &Request, secret: Option<&Secret>) -> Result<()> {
    ensure!(
        (request.submission.kind == Kind::Secret) == secret.is_some(),
        "incorrect answer type for this request"
    );
    if request.submission.source == Source::Polkit
        && let Some(value) = secret
    {
        value.validate_polkit_response()?;
    }
    if request.submission.source == Source::Askpass
        && let Some(value) = secret
    {
        ensure!(
            value.bytes().len() <= MAX_ASKPASS_SECRET,
            "askpass secret exceeds {MAX_ASKPASS_SECRET} bytes"
        );
        ensure!(
            !value
                .bytes()
                .iter()
                .any(|byte| matches!(byte, b'\r' | b'\n')),
            "askpass requires a single-line secret"
        );
    }
    if matches!(
        request.submission.source,
        Source::AskPassword | Source::Sysagent
    ) && let Some(value) = secret
    {
        ensure!(
            value.bytes().len() <= MAX_SYSTEMD_PASSWORD_SECRET,
            "systemd password exceeds {MAX_SYSTEMD_PASSWORD_SECRET} bytes"
        );
    }
    Ok(())
}

fn error_reply(error: anyhow::Error) -> Reply {
    Reply::Error {
        message: error.to_string(),
    }
}

async fn submit(mut stream: UnixStream, daemon: Arc<Daemon>) -> Result<()> {
    let pid = peer_pid(&stream)?;
    let (reader, mut writer) = stream.split();
    let mut reader = crate::protocol::FrameReader::new(reader);
    let command = tokio::time::timeout(IO_TIMEOUT, reader.receive(COMMAND_FRAME)).await?;
    let (id, deadline, not_after, mut response) =
        match command.and_then(|cmd| daemon.enqueue(cmd, pid)) {
            Ok(pending) => pending,
            Err(error) => return send(&mut writer, error_reply(error)).await,
        };
    let outcome = tokio::select! {
        biased;
        result = &mut response => result?,
        _ = reader.wait_for_peer() => {
            drop(response);
            let expired = Instant::now() >= deadline
                || not_after
                    .is_some_and(|value| crate::protocol::monotonic_remaining(value).is_zero());
            let status = if expired { Status::Expired } else { Status::Cancelled };
            daemon.finish(&mut daemon.state(), id, status, None);
            return Ok(());
        }
        _ = tokio::time::sleep_until(deadline) => {
            daemon.finish(&mut daemon.state(), id, Status::Expired, None);
            response.await?
        }
    };
    let result = send(&mut writer, outcome.reply).await;
    daemon.record(&mut daemon.state(), outcome.history, result.is_ok());
    if let Some(delivered) = outcome.delivered {
        let _ = delivered.send(result.is_ok());
    }
    result
}

async fn handle_frontend(mut stream: UnixStream, daemon: Arc<Daemon>) -> Result<()> {
    let origin = origin::inspect(peer_pid(&stream)?);
    let (reader, mut writer) = stream.split();
    let mut reader = crate::protocol::FrameReader::new(reader);
    let command = match tokio::time::timeout(IO_TIMEOUT, reader.receive(COMMAND_FRAME)).await? {
        Ok(command) => command,
        Err(error) => return send(&mut writer, error_reply(error)).await,
    };
    if !daemon.config.frontend_allowed(origin.cgroup.as_deref()) {
        return send(
            &mut writer,
            Reply::Error {
                message: "frontend cgroup is not allowed".to_owned(),
            },
        )
        .await;
    }
    let reply = match command {
        Frontend::Snapshot => Reply::Snapshot {
            snapshot: daemon.snapshots.borrow().clone(),
        },
        Frontend::Subscribe { ssh_connection } => {
            let remote = origin::is_remote(&origin, ssh_connection.as_deref());
            let _attachment = daemon.attach(remote);
            let mut updates = daemon.tui_snapshots.subscribe();
            loop {
                let snapshot = updates.borrow_and_update().clone();
                send(&mut writer, Reply::Snapshot { snapshot }).await?;
                tokio::select! {
                    _ = reader.wait_for_peer() => return Ok(()),
                    result = updates.changed() => result?,
                }
            }
        }
        Frontend::Answer { id, secret } => {
            // The UI uses the same command socket as the CLI. A separate
            // command variant carries the display channel for history.
            command_reply(daemon.resolve(&id, false, secret, Channel::Cli).await)
        }
        Frontend::Deny { id } => command_reply(daemon.resolve(&id, true, None, Channel::Cli).await),
        Frontend::TuiAnswer { id, secret } => {
            command_reply(daemon.resolve(&id, false, secret, Channel::Tui).await)
        }
        Frontend::TuiDeny { id } => {
            command_reply(daemon.resolve(&id, true, None, Channel::Tui).await)
        }
        Frontend::Away {
            enabled,
            duration_secs,
        } => command_reply(daemon.set_away(enabled, duration_secs)),
    };
    send(&mut writer, reply).await
}

fn command_reply(result: Result<()>) -> Reply {
    result.map_or_else(error_reply, |()| Reply::Ack)
}

pub async fn run(max_pending_secs: Option<u64>) -> Result<()> {
    let config = Config::load(max_pending_secs)?;
    run_with_listeners(Listeners::open()?, config).await
}

#[cfg(test)]
pub(crate) async fn run_in(dir: std::path::PathBuf, max_pending_secs: u64) -> Result<()> {
    let config = Config::for_test(max_pending_secs)?;
    run_with_listeners(Listeners::open_dir(dir)?, config).await
}

async fn run_with_listeners(sockets: Listeners, config: Config) -> Result<()> {
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut desktop = logind::Desktop::default();
    let session = desktop.read().await;
    let (session_updates, mut sessions) = watch::channel(session);
    let desktop = tokio::spawn(desktop.monitor(session_updates));
    let (dispatch, mut queued_jobs) = mpsc::unbounded_channel();
    let daemon = Arc::new(Daemon::new(config, session, dispatch));
    let requests = Arc::new(Semaphore::new(64));
    let frontends = Arc::new(Semaphore::new(64));
    let mut jobs = JoinSet::new();
    let mut timer = tokio::time::interval(Duration::from_millis(250));

    let result = loop {
        tokio::select! {
            result = sockets.request.accept() => {
                let (stream, _) = match result {
                    Ok(connection) => connection,
                    Err(error) => break Err(error.into()),
                };
                if let Ok(permit) = requests.clone().try_acquire_owned() {
                    let daemon = daemon.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = submit(stream, daemon).await;
                    });
                }
            }
            result = sockets.frontend.accept() => {
                let (stream, _) = match result {
                    Ok(connection) => connection,
                    Err(error) => break Err(error.into()),
                };
                if let Ok(permit) = frontends.clone().try_acquire_owned() {
                    let daemon = daemon.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_frontend(stream, daemon).await;
                    });
                }
            }
            Some(job) = queued_jobs.recv() => {
                let daemon = daemon.clone();
                let (id, name, token) = (job.request.id, job.name.clone(), job.token);
                jobs.spawn(async move {
                    job.run(|event| daemon.handle_serve_event(id, &name, token, event)).await;
                });
            }
            _ = jobs.join_next(), if !jobs.is_empty() => {}
            Ok(()) = sessions.changed() => daemon.session_changed(*sessions.borrow_and_update()),
            _ = timer.tick() => daemon.expire_away(),
            _ = term.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
        }
    };
    daemon.shutdown();
    desktop.abort();
    drop(sockets);
    while jobs.join_next().await.is_some() {}
    result
}
