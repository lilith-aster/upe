use crate::client;
use crate::protocol::{
    Frontend, Kind, MAX_SECRET, REPLY_FRAME, Reply, Request, Secret, Snapshot, now_ms, printable,
    short_id,
};
use anyhow::{Context, Result, bail, ensure};
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures_util::StreamExt;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Text};
use ratatui::widgets::{Block, Clear, List, ListItem, ListState, Paragraph};
use ratatui::{DefaultTerminal, Frame};
use std::io::IsTerminal;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

#[derive(clap::Parser)]
#[command(
    name = "upe-tui",
    version,
    about = "Answer authentication prompts in the terminal"
)]
pub struct Args {}

enum SecretInput {
    Editing { id: Uuid, bytes: Zeroizing<Vec<u8>> },
    Resolved,
}

struct App {
    snapshot: Arc<Snapshot>,
    selection: ListState,
    input: Option<SecretInput>,
    history: bool,
    detail_scroll: u16,
    notice: String,
}

impl App {
    fn new(snapshot: Arc<Snapshot>) -> Self {
        let mut app = Self {
            snapshot,
            selection: ListState::default(),
            input: None,
            history: false,
            detail_scroll: 0,
            notice: String::new(),
        };
        app.select(0);
        app
    }

    fn selected(&self) -> Option<&Request> {
        self.snapshot.pending.get(self.selection.selected()?)
    }

    fn select(&mut self, index: usize) {
        self.selection.select(
            (!self.snapshot.pending.is_empty()).then(|| index.min(self.snapshot.pending.len() - 1)),
        );
    }

    fn update(&mut self, snapshot: Arc<Snapshot>) -> bool {
        let id = self.selected().map(|request| request.id);
        let was_empty = self.snapshot.pending.is_empty();
        let ring = snapshot
            .pending
            .iter()
            .any(|new| !self.snapshot.pending.iter().any(|old| old.id == new.id));
        self.snapshot = snapshot;
        let selected = id.and_then(|id| {
            self.snapshot
                .pending
                .iter()
                .position(|request| request.id == id)
        });
        if was_empty {
            self.select(0);
        } else {
            self.selection.select(selected);
        }
        if selected.is_none() {
            self.detail_scroll = 0;
        }
        if let Some(SecretInput::Editing { id, .. }) = &self.input
            && !self
                .snapshot
                .pending
                .iter()
                .any(|request| request.id == *id)
        {
            // Drop the secret, but consume the remaining keys typed into this
            // editor so they cannot act on another authentication request.
            self.input = Some(SecretInput::Resolved);
            self.notice = "Request was resolved before this input was sent".to_owned();
        }
        ring
    }

    async fn key(&mut self, key: KeyEvent) -> Result<bool> {
        if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
            return Ok(true);
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Ok(false);
        }
        match &self.input {
            Some(SecretInput::Editing { .. }) => {
                self.edit_secret(key).await?;
                return Ok(true);
            }
            Some(SecretInput::Resolved) => {
                if matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
                    self.input = None;
                    self.notice.clear();
                }
                return Ok(true);
            }
            None => {}
        }

        let index = self.selection.selected();
        let command = match key.code {
            KeyCode::Char('q') => return Ok(false),
            KeyCode::Char('h') => {
                self.history = !self.history;
                self.detail_scroll = 0;
                None
            }
            KeyCode::Char('a') => Some(Frontend::Away {
                enabled: !self.snapshot.away,
                duration_secs: None,
            }),
            KeyCode::Up | KeyCode::Char('k') if !self.history => {
                self.select(index.unwrap_or(0).saturating_sub(1));
                self.detail_scroll = 0;
                None
            }
            KeyCode::Down | KeyCode::Char('j') if !self.history => {
                self.select(index.map_or(0, |index| index.saturating_add(1)));
                self.detail_scroll = 0;
                None
            }
            KeyCode::PageUp => {
                self.detail_scroll = self.detail_scroll.saturating_sub(4);
                None
            }
            KeyCode::PageDown => {
                self.detail_scroll = self.detail_scroll.saturating_add(4);
                None
            }
            KeyCode::Enter | KeyCode::Char('y') if !self.history => {
                let Some(request) = self.selected() else {
                    return Ok(true);
                };
                let id = request.id;
                if request.submission.kind == Kind::Secret {
                    if key.code == KeyCode::Enter {
                        self.notice.clear();
                        self.input = Some(SecretInput::Editing {
                            id,
                            bytes: Zeroizing::new(Vec::with_capacity(MAX_SECRET)),
                        });
                    }
                    None
                } else {
                    Some(Frontend::TuiAnswer {
                        id: id.to_string(),
                        secret: None,
                    })
                }
            }
            KeyCode::Char('n' | 'd') if !self.history => {
                self.selected().map(|request| Frontend::TuiDeny {
                    id: request.id.to_string(),
                })
            }
            _ => None,
        };
        if let Some(command) = command {
            self.act(command).await;
        }
        Ok(true)
    }

    async fn edit_secret(&mut self, key: KeyEvent) -> Result<()> {
        let Some(SecretInput::Editing { bytes, .. }) = self.input.as_mut() else {
            return Ok(());
        };
        match key.code {
            KeyCode::Esc => {
                self.input = None;
                self.notice.clear();
            }
            KeyCode::Enter => {
                let Some(SecretInput::Editing { id, bytes }) = self.input.take() else {
                    bail!("missing PIN input");
                };
                let secret = Some(Secret::new(bytes)?);
                self.act(Frontend::TuiAnswer {
                    id: id.to_string(),
                    secret,
                })
                .await;
            }
            KeyCode::Backspace => {
                if let Some(start) = bytes.iter().rposition(|byte| byte & 0xc0 != 0x80) {
                    bytes[start..].zeroize();
                    bytes.truncate(start);
                }
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => bytes.zeroize(),
            KeyCode::Char(ch)
                if !ch.is_control()
                    && !key.modifiers.intersects(
                        KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER,
                    ) =>
            {
                if bytes.len() + ch.len_utf8() <= MAX_SECRET {
                    let mut encoded = Zeroizing::new([0; 4]);
                    bytes.extend_from_slice(ch.encode_utf8(&mut encoded[..]).as_bytes());
                } else {
                    self.notice = format!("Input is limited to {MAX_SECRET} bytes");
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn act(&mut self, command: Frontend) {
        self.notice = client::change(command)
            .await
            .err()
            .map(|error| printable(&error.to_string()))
            .unwrap_or_default();
    }

    fn draw(&mut self, frame: &mut Frame) {
        let area = frame.area();
        if area.width < 36 || area.height < 10 {
            frame.render_widget(Paragraph::new("Enlarge terminal"), area);
            return;
        }
        let [header, main, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Fill(1),
            Constraint::Length(3),
        ])
        .areas(area);
        frame.render_widget(
            Line::from(format!(
                " upe  |  away {}  |  {} TUI ({} remote)  |  desktop {}",
                if self.snapshot.away { "on" } else { "off" },
                self.snapshot.tui.count,
                self.snapshot.tui.remote_count,
                if self.snapshot.session.locked {
                    "locked"
                } else if self.snapshot.session.active {
                    "active"
                } else {
                    "inactive"
                },
            ))
            .bold(),
            header,
        );

        if self.history {
            self.draw_history(frame, main);
        } else {
            self.draw_pending(frame, main);
        }

        let guide = match self.input {
            Some(SecretInput::Editing { .. }) => " Enter send · Esc discard · Ctrl+U clear",
            Some(SecretInput::Resolved) => " Enter/Esc dismiss",
            None if self.history => " PgUp/PgDn scroll · h pending · a away · q quit",
            None => {
                " ↑/↓ select · Enter act · y/n approve/deny · d deny\n PgUp/PgDn details · h history · a away · q quit"
            }
        };
        let footer_text = if self.notice.is_empty() {
            guide.to_owned()
        } else {
            format!("{guide}\n {}", self.notice)
        };
        frame.render_widget(Paragraph::new(footer_text), footer);

        if let Some(SecretInput::Editing { id, bytes }) = &self.input {
            let width = area.width.min(68).saturating_sub(4);
            let overlay = Rect::new(
                area.x + (area.width - width) / 2,
                area.y + (area.height - 5) / 2,
                width,
                5,
            );
            let silent = self
                .snapshot
                .pending
                .iter()
                .find(|request| request.id == *id)
                .and_then(|request| request.submission.context.ask_password.as_ref())
                .is_some_and(|hint| hint.silent);
            let dots = if silent {
                0
            } else {
                bytes.iter().filter(|&&byte| byte & 0xc0 != 0x80).count()
            };
            let visible = dots.min(width.saturating_sub(4) as usize);
            let mask = format!(
                "  {}{}",
                if dots > visible { "…" } else { "" },
                "•".repeat(visible)
            );
            frame.render_widget(Clear, overlay);
            frame.render_widget(
                Paragraph::new(Text::from(vec![
                    Line::from(" Enter the secret for this request."),
                    Line::from(mask),
                ]))
                .block(Block::bordered().title(format!(" Secret · {} ", short_id(*id)))),
                overlay,
            );
        }
    }

    fn draw_pending(&mut self, frame: &mut Frame, area: Rect) {
        let [left, right] =
            Layout::horizontal([Constraint::Percentage(41), Constraint::Percentage(59)])
                .areas(area);
        let now = now_ms();
        let list: Vec<_> = self
            .snapshot
            .pending
            .iter()
            .map(|item| {
                let age = now.saturating_sub(item.created_ms) / 1000;
                let remaining = item.deadline_ms.saturating_sub(now).div_ceil(1000);
                ListItem::new(vec![
                    Line::from(format!(
                        "{}  {:?}/{:?}",
                        item.short_id(),
                        item.submission.source,
                        item.submission.kind
                    )),
                    Line::from(format!("  {age}s waiting · {remaining}s left")),
                ])
            })
            .collect();
        frame.render_stateful_widget(
            List::new(list)
                .block(Block::bordered().title(" Pending "))
                .highlight_style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                .highlight_symbol("› "),
            left,
            &mut self.selection,
        );

        let details = self.selected().map(details).unwrap_or_else(|| {
            if self.snapshot.pending.is_empty() {
                "No pending requests".into()
            } else {
                "Select a pending request".into()
            }
        });
        let block = Block::bordered().title(" Request ");
        let inner = block.inner(right);
        let rows: Vec<_> = details
            .split('\n')
            .flat_map(|line| textwrap::wrap(line, inner.width as usize))
            .map(Line::from)
            .collect();
        let max_scroll = rows.len().saturating_sub(inner.height as usize);
        self.detail_scroll = self.detail_scroll.min(max_scroll as u16);
        frame.render_widget(
            Paragraph::new(Text::from(rows))
                .block(block)
                .scroll((self.detail_scroll, 0)),
            right,
        );
    }

    fn draw_history(&mut self, frame: &mut Frame, area: Rect) {
        let now = now_ms();
        let rows: Vec<_> = self
            .snapshot
            .history
            .iter()
            .map(|item| {
                Line::from(format!(
                    "{}  {:?}/{:?}  {:?}  {}  {}s ago",
                    short_id(item.id),
                    item.source,
                    item.kind,
                    item.status,
                    item.channel
                        .map_or_else(|| "–".to_string(), |channel| format!("{channel:?}")),
                    now.saturating_sub(item.finished_ms) / 1000,
                ))
            })
            .collect();
        let block = Block::bordered().title(" History ");
        let inner = block.inner(area);
        self.detail_scroll = self
            .detail_scroll
            .min(rows.len().saturating_sub(inner.height as usize) as u16);
        let text = if rows.is_empty() {
            Text::from("No completed requests")
        } else {
            Text::from(rows)
        };
        frame.render_widget(
            Paragraph::new(text)
                .block(block)
                .scroll((self.detail_scroll, 0)),
            area,
        );
    }
}

fn details(request: &Request) -> String {
    let submission = &request.submission;
    let origin = &request.origin;
    let mut lines = Vec::new();
    for field in [
        &submission.title,
        &submission.prompt,
        &submission.description,
        &submission.error,
    ] {
        if !field.is_empty() {
            lines.extend(field.split('\n').map(printable));
            lines.push(String::new());
        }
    }
    if let Some(pid) = origin.pid {
        lines.push(format!("PID {pid}"));
    }
    for (label, value) in [
        ("Executable", &origin.exe),
        ("Launcher", &origin.parent_exe),
        ("Unit", &origin.unit),
        ("Cgroup", &origin.cgroup),
        ("Key", &submission.context.keyinfo),
        ("Polkit action", &submission.context.polkit_action),
        ("GPG_TTY", &submission.context.gpg_tty),
        ("SSH_CONNECTION", &submission.context.ssh_connection),
        ("DISPLAY", &submission.context.display),
        ("WAYLAND_DISPLAY", &submission.context.wayland_display),
    ] {
        if let Some(value) = value {
            lines.push(format!("{label}  {}", printable(value)));
        }
    }
    if let Some(hint) = &submission.context.ask_password {
        lines.push(format!("Systemd requester PID {}", hint.pid));
        for (label, value) in [
            ("Systemd requester executable", &hint.exe),
            ("Systemd requester unit", &hint.unit),
            ("Systemd request ID", &hint.id),
        ] {
            if let Some(value) = value {
                lines.push(format!("{label}  {}", printable(value)));
            }
        }
    }
    for (key, value) in &submission.context.polkit_details {
        lines.push(format!("{}  {}", printable(key), printable(value)));
    }
    lines.join("\n")
}

async fn terminal_loop(
    mut app: App,
    terminal: &mut DefaultTerminal,
    mut updates: watch::Receiver<Arc<Snapshot>>,
) -> Result<()> {
    let mut input = EventStream::new();
    let mut ticks = tokio::time::interval(Duration::from_secs(1));
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let mut ring = !app.snapshot.pending.is_empty();
    loop {
        terminal.draw(|frame| app.draw(frame))?;
        if std::mem::take(&mut ring) {
            client::stdout_bytes(b"\x07")?;
        }
        tokio::select! {
            biased;
            _ = interrupt.recv() => return Ok(()),
            _ = terminate.recv() => return Ok(()),
            _ = hangup.recv() => return Ok(()),
            status = updates.changed() => {
                status.context("lost connection to uped")?;
                ring = app.update(updates.borrow_and_update().clone());
            }
            event = input.next() => {
                match event.context("terminal input closed")?? {
                    Event::Key(key) => {
                        if !app.key(key).await? {
                            return Ok(());
                        }
                    }
                    Event::Paste(mut text) => text.zeroize(),
                    _ => {}
                }
            }
            _ = ticks.tick() => {}
        }
    }
}

struct RestoreTerminal;

impl Drop for RestoreTerminal {
    fn drop(&mut self) {
        let _ = ratatui::try_restore();
    }
}

pub async fn run() -> Result<()> {
    ensure!(
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        "upe-tui needs a terminal (use ssh -t for a remote session)"
    );
    let mut reader = client::subscribe().await?;
    let Reply::Snapshot { snapshot } = client::reply(&mut reader).await? else {
        bail!("unexpected subscription reply from uped");
    };
    let (updates, receiver) = watch::channel(snapshot.clone());

    let _restore = RestoreTerminal;
    let mut terminal = ratatui::try_init()?;
    let reader = tokio::spawn(async move {
        while let Ok(Reply::Snapshot { snapshot }) = reader.receive(REPLY_FRAME).await {
            if updates.send(snapshot).is_err() {
                break;
            }
        }
    });
    let result = terminal_loop(App::new(snapshot), &mut terminal, receiver).await;
    reader.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{AskPasswordHint, ContextHint, Origin, Source, Status, Submission};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn sample_request(source: Source, silent: bool) -> Request {
        let mut submission = Submission::new(Kind::Secret, source, "Unlock disk".to_owned());
        submission.context = ContextHint {
            ask_password: Some(AskPasswordHint {
                pid: 4242,
                exe: Some("/usr/bin/systemd-cryptsetup\x1b[31m".to_owned()),
                unit: Some("systemd-cryptsetup@root.service\u{202e}".to_owned()),
                id: Some("cryptsetup:/dev/vda2\nnext".to_owned()),
                silent,
            }),
            ..ContextHint::default()
        };
        Request {
            id: Uuid::new_v4(),
            submission,
            origin: Origin {
                pid: None,
                exe: None,
                cgroup: None,
                unit: None,
                parent_exe: None,
            },
            created_ms: 0,
            deadline_ms: 0,
            state: Status::Pending,
        }
    }

    fn render_text(app: &mut App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let buffer = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[tokio::test]
    async fn silent_ask_password_prompt_hides_input_length_dots() {
        for silent in [false, true] {
            let request = sample_request(Source::AskPassword, silent);
            let mut app = App::new(Arc::new(Snapshot {
                pending: vec![request],
                ..Snapshot::default()
            }));
            app.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
                .await
                .unwrap();
            for ch in ['a', 'b', 'c'] {
                app.key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE))
                    .await
                    .unwrap();
            }
            let rendered = render_text(&mut app);
            if silent {
                assert!(!rendered.contains('•'), "silent prompt leaked length dots");
            } else {
                assert!(
                    rendered.contains("•••"),
                    "non-silent prompt should render mask dots"
                );
            }
        }
    }

    #[test]
    fn details_render_and_sanitize_ask_password_metadata() {
        let request = sample_request(Source::Sysagent, true);
        let text = details(&request);
        assert!(text.contains("Systemd requester PID 4242"));
        assert!(text.contains("Systemd requester executable  /usr/bin/systemd-cryptsetup[31m"));
        assert!(!text.contains('\x1b'));
        assert!(text.contains("Systemd requester unit  systemd-cryptsetup@root.service"));
        assert!(!text.contains('\u{202e}'));
        assert!(text.contains("Systemd request ID  cryptsetup:/dev/vda2 next"));
    }

    #[tokio::test]
    async fn resolving_a_draft_cannot_apply_its_remaining_keys_to_another_request() {
        let request = Request {
            id: Uuid::new_v4(),
            submission: Submission::new(Kind::Secret, Source::Cli, "first".to_owned()),
            origin: Origin {
                pid: None,
                exe: None,
                cgroup: None,
                unit: None,
                parent_exe: None,
            },
            created_ms: 0,
            deadline_ms: 0,
            state: Status::Pending,
        };
        let mut second = request.clone();
        second.id = Uuid::new_v4();
        second.submission.kind = Kind::Confirm;
        let mut app = App::new(Arc::new(Snapshot {
            pending: vec![request, second.clone()],
            ..Snapshot::default()
        }));

        app.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
            .await
            .unwrap();
        app.update(Arc::new(Snapshot {
            pending: vec![second],
            ..Snapshot::default()
        }));

        assert!(app.selected().is_none());
        for ch in ['y', 'n', 'd', 'q'] {
            assert!(
                app.key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE))
                    .await
                    .unwrap()
            );
            assert!(matches!(app.input, Some(SecretInput::Resolved)));
        }
        app.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
            .await
            .unwrap();
        assert!(app.input.is_none());
        assert!(app.selected().is_none());
    }

    #[test]
    fn details_render_polkit_action_and_sanitized_details() {
        let mut submission = Submission::new(Kind::Secret, Source::Polkit, "Password:".to_owned());
        submission.title = "Authentication as alice".to_owned();
        submission.description = "Manage system services".to_owned();
        submission.context.polkit_action = Some("org.freedesktop.systemd1.manage-units".to_owned());
        submission
            .context
            .polkit_details
            .insert("unit".to_owned(), "sshd.service\x1b[31m\nnext".to_owned());
        let request = Request {
            id: Uuid::new_v4(),
            submission,
            origin: Origin {
                pid: Some(42),
                exe: Some("/usr/bin/upe-polkit-agent".to_owned()),
                cgroup: None,
                unit: Some("upe-polkit-agent.service".to_owned()),
                parent_exe: None,
            },
            created_ms: 0,
            deadline_ms: 0,
            state: Status::Pending,
        };
        let rendered = details(&request);
        assert!(rendered.contains("Polkit action  org.freedesktop.systemd1.manage-units"));
        assert!(rendered.contains("unit  sshd.service[31m next"));
        assert!(!rendered.contains('\x1b'));
    }
}
