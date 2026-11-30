//! Presentation logic shared by the popup and the request list. Nothing here
//! touches GTK, so it is unit tested directly.

use crate::i18n::{fill, tr, trn};
use upe_ipc::protocol::{Channel, Kind, Request, Source, Status, printable};

/// Per-source styling: a symbolic icon name and a CSS class choosing the accent.
pub struct SourceStyle {
    pub icon: &'static str,
    pub class: &'static str,
}

pub fn source_style(source: Source) -> SourceStyle {
    let (icon, class) = match source {
        Source::Pinentry => ("dialog-password-symbolic", "src-pinentry"),
        Source::Askpass => ("utilities-terminal-symbolic", "src-askpass"),
        Source::Polkit => ("security-high-symbolic", "src-polkit"),
        Source::AskPassword => ("drive-harddisk-symbolic", "src-ask-password"),
        Source::Sysagent => ("computer-symbolic", "src-sysagent"),
        Source::Cli => ("system-run-symbolic", "src-cli"),
    };
    SourceStyle { icon, class }
}

pub fn source_label(source: Source) -> String {
    match source {
        Source::Pinentry => tr("GnuPG"),
        Source::Askpass => tr("askpass"),
        Source::Polkit => tr("polkit"),
        Source::AskPassword => tr("systemd"),
        Source::Sysagent => tr("system"),
        Source::Cli => tr("script"),
    }
}

pub fn kind_label(kind: Kind) -> String {
    match kind {
        Kind::Secret => tr("secret"),
        Kind::Confirm => tr("confirm"),
        Kind::Message => tr("message"),
    }
}

pub fn status_label(status: Status) -> String {
    match status {
        Status::Pending => tr("pending"),
        Status::Answered => tr("answered"),
        Status::Denied => tr("denied"),
        Status::Cancelled => tr("cancelled"),
        Status::Expired => tr("expired"),
    }
}

pub fn status_class(status: Status) -> &'static str {
    match status {
        Status::Pending => "st-pending",
        Status::Answered => "st-answered",
        Status::Denied => "st-denied",
        Status::Cancelled => "st-cancelled",
        Status::Expired => "st-expired",
    }
}

pub fn channel_label(channel: Option<Channel>) -> String {
    match channel {
        None => "–".to_owned(),
        Some(Channel::Cli) => tr("cli"),
        Some(Channel::Tui) => tr("tui"),
        Some(Channel::Prompt) => tr("terminal"),
        Some(Channel::Serve) => tr("serve"),
        Some(Channel::Cache) => tr("cache"),
        Some(Channel::Gui) => tr("gui"),
    }
}

/// Large heading: the protocol title, or a generic one for the request kind.
pub fn headline(request: &Request) -> String {
    let submission = &request.submission;
    let title = printable(submission.title.trim());
    if !title.is_empty() {
        return title;
    }
    match submission.kind {
        Kind::Secret => tr("Authentication required"),
        Kind::Confirm => tr("Confirmation required"),
        Kind::Message => tr("Message"),
    }
}

/// Body paragraphs with control and bidi override characters removed; line
/// breaks are kept so multi-line pinentry descriptions read naturally.
pub fn body(request: &Request) -> String {
    multiline(&request.submission.description)
}

/// The prompt line, used as the entry label for secrets and as body text when
/// there is no description.
pub fn prompt(request: &Request) -> String {
    printable(request.submission.prompt.trim())
}

pub fn error(request: &Request) -> String {
    multiline(&request.submission.error)
}

fn multiline(text: &str) -> String {
    text.trim()
        .split('\n')
        .map(|line| printable(line.trim_end()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// True when the input length must not be shown (systemd `Silent=1`).
pub fn silent(request: &Request) -> bool {
    request
        .submission
        .context
        .ask_password
        .as_ref()
        .is_some_and(|hint| hint.silent)
}

/// Summary rows shown on every card: who is asking.
pub fn requester_rows(request: &Request) -> Vec<(String, String)> {
    let (exe, unit) = request.requester();
    let mut rows = Vec::new();
    let pid = request
        .submission
        .context
        .ask_password
        .as_ref()
        .map(|hint| hint.pid)
        .or(request.origin.pid);
    push(&mut rows, tr("program"), exe);
    push(&mut rows, tr("unit"), unit);
    if let Some(pid) = pid {
        rows.push((tr("pid"), pid.to_string()));
    }
    push(
        &mut rows,
        tr("action"),
        request.submission.context.polkit_action.as_deref(),
    );
    push(
        &mut rows,
        tr("key"),
        request.submission.context.keyinfo.as_deref(),
    );
    rows
}

/// Everything else, behind an expander.
pub fn extra_rows(request: &Request) -> Vec<(String, String)> {
    let origin = &request.origin;
    let context = &request.submission.context;
    let mut rows = Vec::new();
    rows.push((tr("request"), request.short_id()));
    if context.ask_password.is_some() {
        // The summary shows the real requester; also show the forwarding agent.
        push(&mut rows, tr("via"), origin.exe.as_deref());
        push(&mut rows, tr("via unit"), origin.unit.as_deref());
        push(
            &mut rows,
            tr("systemd id"),
            context
                .ask_password
                .as_ref()
                .and_then(|hint| hint.id.as_deref()),
        );
    }
    push(&mut rows, tr("launcher"), origin.parent_exe.as_deref());
    push(&mut rows, tr("cgroup"), origin.cgroup.as_deref());
    for (label, value) in [
        ("GPG_TTY", &context.gpg_tty),
        ("SSH_CONNECTION", &context.ssh_connection),
        ("DISPLAY", &context.display),
        ("WAYLAND_DISPLAY", &context.wayland_display),
    ] {
        push(&mut rows, label.to_owned(), value.as_deref());
    }
    for (key, value) in &context.polkit_details {
        rows.push((printable(key), printable(value)));
    }
    rows
}

fn push(rows: &mut Vec<(String, String)>, label: String, value: Option<&str>) {
    if let Some(value) = value.map(printable).filter(|value| !value.is_empty()) {
        rows.push((label, value));
    }
}

/// `m:ss`, or `h:mm:ss` from one hour on.
pub fn clock(secs: u64) -> String {
    let (hours, minutes, seconds) = (secs / 3600, secs / 60 % 60, secs % 60);
    if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes}:{seconds:02}")
    }
}

/// Short relative age such as "12s", "4m" or "3h".
pub fn age(secs: u64) -> String {
    let (count, unit) = match secs {
        0..60 => (secs, tr("{n}s")),
        60..3600 => (secs / 60, tr("{n}m")),
        3600..86400 => (secs / 3600, tr("{n}h")),
        _ => (secs / 86400, tr("{n}d")),
    };
    fill(&unit, &[("n", &count.to_string())])
}

pub fn remaining_secs(deadline_ms: u64, now_ms: u64) -> u64 {
    deadline_ms.saturating_sub(now_ms).div_ceil(1000)
}

/// Fraction of the request lifetime left, for the deadline bar.
pub fn remaining_fraction(created_ms: u64, deadline_ms: u64, now_ms: u64) -> f64 {
    let total = deadline_ms.saturating_sub(created_ms);
    if total == 0 {
        return 0.0;
    }
    (deadline_ms.saturating_sub(now_ms) as f64 / total as f64).clamp(0.0, 1.0)
}

pub fn online(online_frontends: usize) -> String {
    // The snapshot counts this window too.
    let count = online_frontends as u64;
    fill(
        &trn("{count} frontend online", "{count} frontends online", count),
        &[("count", &count.to_string())],
    )
}

pub fn pending_count(count: usize) -> String {
    fill(
        &trn("{count} pending", "{count} pending", count as u64),
        &[("count", &count.to_string())],
    )
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use upe_ipc::protocol::{AskPasswordHint, ContextHint, Origin, Submission};
    use uuid::Uuid;

    pub fn request(kind: Kind, source: Source) -> Request {
        Request {
            id: Uuid::nil(),
            submission: Submission {
                kind,
                source,
                prompt: "Passphrase:".to_owned(),
                description: String::new(),
                title: String::new(),
                error: String::new(),
                timeout_secs: None,
                not_after_monotonic_usec: None,
                context: ContextHint::default(),
            },
            origin: Origin {
                pid: Some(42),
                exe: Some("/usr/bin/gpg-agent".to_owned()),
                cgroup: None,
                unit: Some("gpg-agent.service".to_owned()),
                parent_exe: None,
            },
            created_ms: 10_000,
            deadline_ms: 70_000,
            state: Status::Pending,
        }
    }

    #[test]
    fn headline_prefers_the_sanitized_title_and_falls_back_per_kind() {
        let mut item = request(Kind::Secret, Source::Pinentry);
        assert_eq!(headline(&item), "Authentication required");
        item.submission.kind = Kind::Confirm;
        assert_eq!(headline(&item), "Confirmation required");
        item.submission.title = "  Unlock\u{202e} key\x1b ".to_owned();
        assert_eq!(headline(&item), "Unlock key");
    }

    #[test]
    fn body_keeps_line_breaks_but_drops_control_characters() {
        let mut item = request(Kind::Secret, Source::Pinentry);
        item.submission.description = "line one\x07\n\"Alice\" \u{2066}<a@example>\n".to_owned();
        assert_eq!(body(&item), "line one\n\"Alice\" <a@example>");
    }

    #[test]
    fn requester_rows_show_the_forwarded_systemd_requester() {
        let mut item = request(Kind::Secret, Source::AskPassword);
        item.submission.context.ask_password = Some(AskPasswordHint {
            pid: 4242,
            exe: Some("/usr/bin/systemd-cryptsetup".to_owned()),
            unit: Some("systemd-cryptsetup@root.service".to_owned()),
            id: Some("cryptsetup:/dev/vda2".to_owned()),
            silent: true,
        });
        let rows: BTreeMap<_, _> = requester_rows(&item).into_iter().collect();
        assert_eq!(rows["program"], "/usr/bin/systemd-cryptsetup");
        assert_eq!(rows["unit"], "systemd-cryptsetup@root.service");
        assert_eq!(rows["pid"], "4242");
        let extra: BTreeMap<_, _> = extra_rows(&item).into_iter().collect();
        assert_eq!(extra["via"], "/usr/bin/gpg-agent");
        assert_eq!(extra["systemd id"], "cryptsetup:/dev/vda2");
        assert!(silent(&item));
    }

    #[test]
    fn extra_rows_sanitize_polkit_details() {
        let mut item = request(Kind::Secret, Source::Polkit);
        item.submission
            .context
            .polkit_details
            .insert("unit".to_owned(), "sshd.service\x1b[31m\nnext".to_owned());
        let extra: BTreeMap<_, _> = extra_rows(&item).into_iter().collect();
        assert_eq!(extra["unit"], "sshd.service[31m next");
        assert_eq!(extra["request"], "00000000");
    }

    #[test]
    fn clocks_and_ages_are_compact() {
        assert_eq!(clock(0), "0:00");
        assert_eq!(clock(61), "1:01");
        assert_eq!(clock(3_725), "1:02:05");
        assert_eq!(age(5), "5s");
        assert_eq!(age(125), "2m");
        assert_eq!(age(7_200), "2h");
        assert_eq!(age(200_000), "2d");
    }

    #[test]
    fn deadline_fraction_tracks_the_request_lifetime() {
        let item = request(Kind::Confirm, Source::Cli);
        let fraction = |now| remaining_fraction(item.created_ms, item.deadline_ms, now);
        assert_eq!(fraction(10_000), 1.0);
        assert_eq!(fraction(40_000), 0.5);
        assert_eq!(fraction(90_000), 0.0);
        assert_eq!(remaining_secs(item.deadline_ms, 69_001), 1);
    }

    #[test]
    fn online_count_includes_this_window() {
        assert_eq!(online(3), "3 frontends online");
        assert_eq!(online(1), "1 frontend online");
    }
}
