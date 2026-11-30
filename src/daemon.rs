use crate::audit::{AuditEvent, AuditLog};
use crate::cache::{self, CacheStore, RequestCachePlan};
use crate::config::Config;
use crate::origin;
use crate::protocol::{
    COMMAND_FRAME, Channel, Frontend, History, IO_TIMEOUT, Kind, MAX_SYSTEMD_PASSWORD_SECRET,
    Reply, Request, Secret, Snapshot, Source, Status, Submission, now_ms, send,
};
use crate::runtime::{Listeners, peer_pid};
use crate::serve::{self, Decision};
use anyhow::{Context, Result, bail, ensure};
use rustix::process::{DumpableBehavior, set_dumpable_behavior};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use uuid::Uuid;

const MAX_PENDING: usize = 32;
const MAX_HISTORY: usize = 100;
const MAX_HOOKS: usize = 16;
// OpenSSH reads at most 1023 bytes from askpass, including the trailing LF.
const MAX_ASKPASS_SECRET: usize = 1022;

struct Pending {
    request: Arc<Request>,
    deadline: Instant,
    response: oneshot::Sender<Outcome>,
    cancel_serves: watch::Sender<()>,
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

enum Enqueue {
    CacheHit {
        id: Uuid,
        kind: Kind,
        source: Source,
        reply: Reply,
    },
    Pending {
        id: Uuid,
        deadline: Instant,
        not_after: Option<u64>,
        response: oneshot::Receiver<Outcome>,
        track_in_flight: bool,
    },
}

#[derive(Default)]
struct State {
    pending: BTreeMap<Uuid, Pending>,
    history: VecDeque<History>,
    online_frontends: usize,
    shutting_down: bool,
    jobs: JoinSet<()>,
    cache: Option<CacheStore>,
}

struct Daemon {
    config: Config,
    state: Mutex<State>,
    snapshots: watch::Sender<Arc<Snapshot>>,
    launcher: serve::Launcher,
    hook_log: serve::HookLog,
    hook_slots: Arc<Semaphore>,
    hook_shutdown: watch::Sender<bool>,
    cache_timer: watch::Sender<Option<Instant>>,
    audit: Option<AuditLog>,
}

impl Daemon {
    fn new(config: Config) -> Result<Self> {
        Self::new_with_dumpable(config, true)
    }

    fn new_with_dumpable(config: Config, set_dumpable: bool) -> Result<Self> {
        let cache = init_cache(&config, set_dumpable);
        let audit = config
            .audit_log
            .as_deref()
            .map(AuditLog::start)
            .transpose()?;
        Ok(Self {
            config,
            state: Mutex::new(State {
                cache,
                ..State::default()
            }),
            snapshots: watch::channel(Arc::new(Snapshot::default())).0,
            launcher: serve::Launcher::start()?,
            hook_log: serve::HookLog::start()?,
            hook_slots: Arc::new(Semaphore::new(MAX_HOOKS)),
            hook_shutdown: watch::channel(false).0,
            cache_timer: watch::channel(None).0,
            audit,
        })
    }

    fn start_cache_expiry(self: &Arc<Self>) {
        if self.state().cache.is_none() {
            return;
        }
        let daemon = Arc::downgrade(self);
        let mut updates = self.cache_timer.subscribe();
        let mut shutdown = self.hook_shutdown.subscribe();
        self.state().jobs.spawn(async move {
            loop {
                let deadline = *updates.borrow_and_update();
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|ending| *ending) => return,
                    changed = updates.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                    _ = async {
                        if let Some(at) = deadline {
                            tokio::time::sleep_until(at).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        let Some(daemon) = daemon.upgrade() else {
                            return;
                        };
                        let next = {
                            let mut state = daemon.state();
                            state.cache.as_mut().map(|cache| {
                                cache.purge_expired(Instant::now());
                                cache.next_expiry()
                            })
                        };
                        if let Some(expiry) = next {
                            daemon.notify_cache_timer(expiry);
                        }
                    }
                }
            }
        });
    }

    fn notify_cache_timer(&self, expiry: Option<Instant>) {
        self.cache_timer.send_replace(expiry);
    }

    fn emit_audit(&self, event: Option<AuditEvent>) {
        if let (Some(audit), Some(event)) = (&self.audit, event) {
            audit.record(event);
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("daemon state lock poisoned")
    }

    fn publish(&self, state: &State) {
        let mut pending: Vec<_> = state
            .pending
            .values()
            .map(|item| item.request.as_ref().clone())
            .collect();
        pending.sort_by_key(|item| item.created_ms);
        self.snapshots.send_replace(Arc::new(Snapshot {
            pending,
            history: state.history.iter().cloned().collect(),
            online_frontends: state.online_frontends,
        }));
    }

    fn shutdown(&self) -> JoinSet<()> {
        let mut state = self.state();
        state.shutting_down = true;
        self.hook_shutdown.send_replace(true);
        if let Some(cache) = state.cache.as_mut() {
            cache.clear();
        }
        self.notify_cache_timer(None);
        state.pending.clear();
        std::mem::take(&mut state.jobs)
    }

    fn enqueue(self: &Arc<Self>, submission: Submission, pid: Option<i32>) -> Result<Enqueue> {
        submission.validate()?;
        let origin = origin::inspect(pid);
        let mut state = self.state();
        ensure!(!state.shutting_down, "daemon is shutting down");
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
        let request = Arc::new(Request {
            id,
            origin,
            submission,
            created_ms,
            deadline_ms: created_ms.saturating_add(duration.as_millis() as u64),
            state: Status::Pending,
        });

        let mut track_in_flight = false;
        let mut next_expiry = None;
        if state.cache.is_some() {
            match cache::plan_request(&self.config.cache, &request) {
                RequestCachePlan::Bypass => {}
                RequestCachePlan::InvalidateOnly { key } => {
                    if let Some(cache) = state.cache.as_mut() {
                        cache.invalidate(&key);
                        next_expiry = Some(cache.next_expiry());
                    }
                }
                RequestCachePlan::InvalidateAndRetry { ticket } => {
                    if let Some(cache) = state.cache.as_mut() {
                        cache.invalidate(&ticket.key);
                        if deadline > Instant::now() {
                            cache.register_in_flight(id, ticket);
                            track_in_flight = true;
                        }
                        next_expiry = Some(cache.next_expiry());
                    }
                }
                RequestCachePlan::LookupOrStore { ticket } => {
                    if deadline > Instant::now()
                        && let Some(cache) = state.cache.as_mut()
                    {
                        let now = Instant::now();
                        if let Some(secret) = cache.lookup(&ticket.key, now)
                            && validate_answer(&request, Some(&secret)).is_ok()
                        {
                            let expiry = cache.next_expiry();
                            drop(state);
                            self.notify_cache_timer(expiry);
                            return Ok(Enqueue::CacheHit {
                                id,
                                kind: request.submission.kind,
                                source: request.submission.source,
                                reply: Reply::Outcome {
                                    status: Status::Answered,
                                    secret: Some(secret),
                                },
                            });
                        }
                        cache.register_in_flight(id, ticket);
                        track_in_flight = true;
                        next_expiry = Some(cache.next_expiry());
                    }
                }
            }
        }
        if let Some(expiry) = next_expiry {
            self.notify_cache_timer(expiry);
        }

        if state.pending.len() >= MAX_PENDING {
            if track_in_flight && let Some(cache) = state.cache.as_mut() {
                cache.remove_in_flight(&id);
            }
            bail!("too many pending requests");
        }
        let (response, receiver) = oneshot::channel();
        let (cancel_serves, cancelled) = watch::channel(());
        state.pending.insert(
            id,
            Pending {
                request: request.clone(),
                deadline,
                response,
                cancel_serves,
            },
        );
        if deadline <= Instant::now() {
            if track_in_flight && let Some(cache) = state.cache.as_mut() {
                cache.remove_in_flight(&id);
            }
            let audit_event = self.finish(&mut state, id, Status::Expired, None);
            drop(state);
            self.emit_audit(audit_event);
        } else {
            self.dispatch(&mut state, request, cancelled);
            self.publish(&state);
        }
        Ok(Enqueue::Pending {
            id,
            deadline,
            not_after,
            response: receiver,
            track_in_flight,
        })
    }

    fn dispatch(
        self: &Arc<Self>,
        state: &mut State,
        request: Arc<Request>,
        cancelled: watch::Receiver<()>,
    ) {
        while state.jobs.try_join_next().is_some() {}

        for serve in self.config.serve.values() {
            let job = serve::Job {
                request: request.clone(),
                serve: serve.clone(),
                cancelled: cancelled.clone(),
            };
            let launcher = self.launcher.clone();
            let daemon = Arc::downgrade(self);
            let id = request.id;
            state.jobs.spawn(async move {
                job.run(launcher, |decision| {
                    if let Some(daemon) = daemon.upgrade() {
                        daemon.handle_serve_decision(id, decision);
                    }
                })
                .await;
            });
        }

        if let Some(hook) = &self.config.hook {
            let Ok(slot) = self.hook_slots.clone().try_acquire_owned() else {
                self.hook_log.write("skipped because all slots are busy");
                return;
            };
            let job = serve::HookJob {
                hook: hook.clone(),
                request,
                dispatched: Instant::now(),
                shutdown: self.hook_shutdown.subscribe(),
                slot,
            };
            state
                .jobs
                .spawn(job.run(self.launcher.clone(), self.hook_log.clone()));
        }
    }

    fn finish(
        &self,
        state: &mut State,
        id: Uuid,
        status: Status,
        answer: Option<Answer>,
    ) -> Option<AuditEvent> {
        let pending = state.pending.remove(&id)?;
        drop(pending.cancel_serves);
        if status != Status::Answered
            && let Some(cache) = state.cache.as_mut()
        {
            cache.remove_in_flight(&id);
        }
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
            Some(self.record(state, outcome.history, false))
        } else {
            self.publish(state);
            None
        }
    }

    fn record(&self, state: &mut State, mut history: History, delivered: bool) -> AuditEvent {
        if !delivered && matches!(history.status, Status::Answered | Status::Denied) {
            history.status = Status::Cancelled;
            history.channel = None;
        }
        history.finished_ms = now_ms();
        let event = AuditEvent::from(&history);
        state.history.push_front(history);
        state.history.truncate(MAX_HISTORY);
        self.publish(state);
        event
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
            pending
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
            let event = self.finish(&mut state, id, Status::Expired, None);
            drop(state);
            self.emit_audit(event);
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
        let event = self.finish(
            &mut state,
            id,
            status,
            Some(Answer {
                channel,
                secret,
                delivered: Some(delivered),
            }),
        );
        drop(state);
        self.emit_audit(event);
        Ok(receipt)
    }

    fn handle_serve_decision(&self, id: Uuid, decision: Decision) {
        let mut state = self.state();
        let Some(pending) = state.pending.get(&id) else {
            return;
        };
        if pending.deadline <= Instant::now() {
            let event = self.finish(&mut state, id, Status::Expired, None);
            drop(state);
            self.emit_audit(event);
            return;
        }
        let (status, secret) = match decision {
            Decision::Deny => (Status::Denied, None),
            Decision::Answer(secret) => {
                if validate_answer(&pending.request, secret.as_ref()).is_err() {
                    return;
                }
                (Status::Answered, secret)
            }
        };
        let event = self.finish(
            &mut state,
            id,
            status,
            Some(Answer {
                channel: Channel::Serve,
                secret,
                delivered: None,
            }),
        );
        drop(state);
        self.emit_audit(event);
    }

    fn clear_cache(&self) -> Result<()> {
        let next_expiry = {
            let mut state = self.state();
            state.cache.as_mut().map(|cache| {
                cache.clear();
                cache.next_expiry()
            })
        };
        if let Some(expiry) = next_expiry {
            self.notify_cache_timer(expiry);
        }
        Ok(())
    }

    fn attach(&self) -> Attachment<'_> {
        let mut state = self.state();
        state.online_frontends += 1;
        self.publish(&state);
        Attachment { daemon: self }
    }
}

fn init_cache(config: &Config, set_dumpable: bool) -> Option<CacheStore> {
    if config.cache.is_empty() {
        return None;
    }
    if set_dumpable && let Err(error) = set_dumpable_behavior(DumpableBehavior::NotDumpable) {
        eprintln!("upe: password cache disabled: {error}");
        return None;
    }
    match CacheStore::new() {
        Ok(store) => Some(store),
        Err(error) => {
            eprintln!("upe: password cache disabled: {error:#}");
            None
        }
    }
}

struct InFlightGuard {
    daemon: Arc<Daemon>,
    id: Uuid,
    active: bool,
}

impl InFlightGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.active {
            let mut state = self.daemon.state();
            if let Some(cache) = state.cache.as_mut() {
                cache.remove_in_flight(&self.id);
            }
        }
    }
}

struct Attachment<'a> {
    daemon: &'a Daemon,
}

impl Drop for Attachment<'_> {
    fn drop(&mut self) {
        let mut state = self.daemon.state();
        state.online_frontends -= 1;
        self.daemon.publish(&state);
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
    let (id, deadline, not_after, mut response, mut guard) =
        match command.and_then(|cmd| daemon.enqueue(cmd, pid)) {
            Ok(Enqueue::CacheHit {
                id,
                kind,
                source,
                reply,
            }) => {
                let result = send(&mut writer, &reply).await;
                drop(reply);
                let event = {
                    let mut state = daemon.state();
                    daemon.record(
                        &mut state,
                        History {
                            id,
                            kind,
                            source,
                            status: Status::Answered,
                            channel: Some(Channel::Cache),
                            finished_ms: 0,
                        },
                        result.is_ok(),
                    )
                };
                daemon.emit_audit(Some(event));
                return result;
            }
            Ok(Enqueue::Pending {
                id,
                deadline,
                not_after,
                response,
                track_in_flight,
            }) => {
                let guard = track_in_flight.then(|| InFlightGuard {
                    daemon: daemon.clone(),
                    id,
                    active: true,
                });
                (id, deadline, not_after, response, guard)
            }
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
            let event = {
                let mut state = daemon.state();
                daemon.finish(&mut state, id, status, None)
            };
            daemon.emit_audit(event);
            return Ok(());
        }
        _ = tokio::time::sleep_until(deadline) => {
            let event = {
                let mut state = daemon.state();
                daemon.finish(&mut state, id, Status::Expired, None)
            };
            daemon.emit_audit(event);
            response.await?
        }
    };
    let Outcome {
        reply,
        history,
        delivered,
    } = outcome;
    let result = send(&mut writer, &reply).await;
    let mut next_expiry = None;
    let event = {
        let mut state = daemon.state();
        if let Some(guard) = guard.as_mut() {
            guard.disarm();
            if result.is_ok()
                && !state.shutting_down
                && let Reply::Outcome {
                    status: Status::Answered,
                    secret: Some(secret),
                } = &reply
            {
                if let Some(cache) = state.cache.as_mut() {
                    cache.store_delivered(id, secret, Instant::now());
                    next_expiry = Some(cache.next_expiry());
                }
            } else if let Some(cache) = state.cache.as_mut() {
                cache.remove_in_flight(&id);
            }
        }
        daemon.record(&mut state, history, result.is_ok())
    };
    drop(reply);
    if let Some(expiry) = next_expiry {
        daemon.notify_cache_timer(expiry);
    }
    daemon.emit_audit(Some(event));
    if let Some(delivered) = delivered {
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
        Frontend::Subscribe {} => {
            let _attachment = daemon.attach();
            let mut updates = daemon.snapshots.subscribe();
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
        Frontend::PromptAnswer { id, secret } => {
            command_reply(daemon.resolve(&id, false, secret, Channel::Prompt).await)
        }
        Frontend::PromptDeny { id } => {
            command_reply(daemon.resolve(&id, true, None, Channel::Prompt).await)
        }
        Frontend::TuiDeny { id } => {
            command_reply(daemon.resolve(&id, true, None, Channel::Tui).await)
        }
        Frontend::GuiAnswer { id, secret } => {
            command_reply(daemon.resolve(&id, false, secret, Channel::Gui).await)
        }
        Frontend::GuiDeny { id } => {
            command_reply(daemon.resolve(&id, true, None, Channel::Gui).await)
        }
        Frontend::CacheClear => command_reply(daemon.clear_cache()),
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
    let daemon = Arc::new(Daemon::new(config)?);
    daemon.start_cache_expiry();
    let requests = Arc::new(Semaphore::new(64));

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
                let daemon = daemon.clone();
                tokio::spawn(async move {
                    let _ = handle_frontend(stream, daemon).await;
                });
            }
            _ = term.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
        }
    };
    let mut jobs = daemon.shutdown();
    drop(sockets);
    while jobs.join_next().await.is_some() {}
    if daemon.audit.is_some() {
        let daemon_audit = daemon.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(audit) = &daemon_audit.audit {
                audit.shutdown();
            }
        })
        .await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn expiry_timer_actively_wipes_locked_cache_without_lookup() {
        let config = Config::from_str_for_test(
            r#"
[[cache]]
match = { source = "pinentry" }
key = ["source", "gpg.keygrip"]
ttl_secs = 1
max_uses = 5
"#,
            None,
        )
        .unwrap();
        // Avoid toggling process-wide dumpability in the shared unit-test runner;
        // dedicated integration tests verify PR_SET_DUMPABLE=0 on the uped process.
        let daemon = Arc::new(Daemon::new_with_dumpable(config, false).unwrap());
        daemon.start_cache_expiry();

        let mut submission = Submission::new(Kind::Secret, Source::Pinentry, "PIN:".to_owned());
        submission.context.allow_external_password_cache = true;
        submission.context.keyinfo = Some("n/0123456789abcdef0123456789abcdef01234567".to_owned());

        let Enqueue::Pending { id, .. } = daemon.enqueue(submission, None).unwrap() else {
            panic!("expected cache miss");
        };
        let secret = Secret::new(Zeroizing::new(b"timer-wipe-secret".to_vec())).unwrap();
        {
            let mut state = daemon.state();
            let cache = state.cache.as_mut().unwrap();
            cache.store_delivered(id, &secret, Instant::now());
            assert_eq!(cache.len(), 1);
            assert!(cache.arena_contains_nonzero());
            daemon.notify_cache_timer(cache.next_expiry());
        }

        // Wait for the real background timer to wipe the locked arena without any lookup.
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            {
                let state = daemon.state();
                let cache = state.cache.as_ref().unwrap();
                if cache.len() == 0 && !cache.arena_contains_nonzero() {
                    break;
                }
            }
            assert!(
                Instant::now() < until,
                "cache expiry timer did not wipe arena"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let mut jobs = daemon.shutdown();
        while jobs.join_next().await.is_some() {}
    }

    #[tokio::test]
    async fn store_after_clear_retry_or_shutdown_cannot_reinsert() {
        let config = Config::from_str_for_test(
            r#"
[[cache]]
match = { source = "pinentry" }
key = ["source", "gpg.keygrip"]
ttl_secs = 60
max_uses = 5
"#,
            None,
        )
        .unwrap();
        let daemon = Arc::new(Daemon::new_with_dumpable(config, false).unwrap());

        let make_sub = |error: &str| {
            let mut sub = Submission::new(Kind::Secret, Source::Pinentry, "PIN:".to_owned());
            sub.error = error.to_owned();
            sub.context.allow_external_password_cache = true;
            sub.context.keyinfo = Some("n/0123456789abcdef0123456789abcdef01234567".to_owned());
            sub
        };
        let secret = Secret::new(Zeroizing::new(b"stale-secret".to_vec())).unwrap();

        // 1. In-flight request invalidated by clear_cache cannot store later.
        let Enqueue::Pending { id: id1, .. } = daemon.enqueue(make_sub(""), None).unwrap() else {
            panic!();
        };
        daemon.clear_cache().unwrap();
        {
            let mut state = daemon.state();
            let cache = state.cache.as_mut().unwrap();
            cache.store_delivered(id1, &secret, Instant::now());
            assert_eq!(cache.len(), 0);
        }

        // 2. In-flight request invalidated by SETERROR retry cannot reinsert stale answer,
        //    while the retry request itself can store the fresh answer.
        let Enqueue::Pending { id: id2, .. } = daemon.enqueue(make_sub(""), None).unwrap() else {
            panic!();
        };
        let Enqueue::Pending { id: retry_id, .. } =
            daemon.enqueue(make_sub("Bad passphrase"), None).unwrap()
        else {
            panic!();
        };
        {
            let mut state = daemon.state();
            let cache = state.cache.as_mut().unwrap();
            cache.store_delivered(id2, &secret, Instant::now());
            assert_eq!(cache.len(), 0);
            let good = Secret::new(Zeroizing::new(b"fresh-secret".to_vec())).unwrap();
            cache.store_delivered(retry_id, &good, Instant::now());
            assert_eq!(cache.len(), 1);
        }

        // 3. Shutdown clears cache and prevents late store.
        let mut jobs = daemon.shutdown();
        while jobs.join_next().await.is_some() {}
        assert_eq!(daemon.state().cache.as_ref().unwrap().len(), 0);
    }
}
