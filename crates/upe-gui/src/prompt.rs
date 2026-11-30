//! `upe-gui prompt`: a single approval dialog driven by uped's `exec` serve.
//!
//! Contract (see README "serve"): one request JSON line arrives on stdin.
//! A decision exits 0 with a verdict on stdout: `approve` (followed by the
//! secret on the next line for secret requests) or `deny` (Deny button, Esc).
//! The close button, closing the window, reaching the deadline, an unreadable
//! request or a missing display exit 1 without a verdict, which leaves the
//! request pending for other channels. When another channel answers first,
//! uped terminates the process group with SIGTERM and closes the pipes; the
//! dialog also quits when stdout hangs up, so it closes even when started
//! through a launcher such as `systemd-run --pipe`.

use crate::card::{Action, Card, Presentation};
use crate::i18n::tr;
use crate::style;
use anyhow::{Context, Result, ensure};
use gtk::prelude::*;
use gtk::{gdk, glib};
use gtk4_layer_shell::{Edge, KeyboardMode, Layer, LayerShell};
use rustix::event::{PollFd, PollFlags};
use std::cell::Cell;
use std::io::{BufRead, Read};
use std::process::ExitCode;
use std::rc::Rc;
use std::time::Duration;
use upe_ipc::protocol::{EXEC_APPROVE, EXEC_DENY, Request, Status, now_ms};
use zeroize::Zeroizing;

pub const APP_ID: &str = "upe.Popup";
pub const LAYER_NAMESPACE: &str = "upe-popup";
const MAX_REQUEST: u64 = 1024 * 1024;
const INPUT_GUARD: Duration = Duration::from_millis(450);
/// Exit status without a verdict: uped leaves the request to other channels.
const UNDECIDED: u8 = 1;

pub fn read_request(input: impl Read) -> Result<Request> {
    let mut line = Vec::new();
    std::io::BufReader::new(input.take(MAX_REQUEST + 1))
        .read_until(b'\n', &mut line)
        .context("reading the request from stdin")?;
    ensure!(
        line.len() as u64 <= MAX_REQUEST,
        "request exceeds {MAX_REQUEST} bytes"
    );
    ensure!(!line.is_empty(), "no request on stdin");
    let request: Request =
        serde_json::from_slice(&line).map_err(|_| anyhow::anyhow!("invalid request JSON"))?;
    request.submission.validate()?;
    ensure!(
        request.state == Status::Pending,
        "request is no longer pending"
    );
    Ok(request)
}

/// The stdout verdict for an exit 0. A secret goes on its own line after
/// `approve`, followed by the newline uped strips, so a trailing newline in
/// the secret itself survives.
pub fn encode_verdict(action: &Action) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    match action {
        Action::Answer(secret) => {
            out.extend_from_slice(EXEC_APPROVE.as_bytes());
            out.push(b'\n');
            if let Some(secret) = secret {
                out.reserve(secret.bytes().len() + 1);
                out.extend_from_slice(secret.bytes());
                out.push(b'\n');
            }
        }
        Action::Deny => {
            out.extend_from_slice(EXEC_DENY.as_bytes());
            out.push(b'\n');
        }
        Action::Dismiss => return None,
    }
    Some(out)
}

fn finish(app: &gtk::Application, exit: &Cell<u8>, action: Action) {
    if let Some(verdict) = encode_verdict(&action) {
        match upe_ipc::client::stdout_bytes(&verdict) {
            Ok(()) => exit.set(0),
            Err(error) => eprintln!("upe-gui: {error:#}"),
        }
        // uped reads stdout until EOF; close it now rather than at exit.
        if let Ok(null) = std::fs::File::open("/dev/null") {
            let _ = rustix::stdio::dup2_stdout(&null);
        }
    }
    app.quit();
}

/// Quits without a verdict once nobody reads stdout any more: uped closes its
/// end when the request is resolved elsewhere. A launcher such as
/// `systemd-run --pipe` hands this pipe through but does not stop the dialog
/// when it is itself terminated, so the signal alone is not enough.
fn watch_stdout(app: &gtk::Application) {
    let (sender, closed) = async_channel::bounded::<()>(1);
    let spawned = std::thread::Builder::new()
        .name("upe-gui-stdout".to_owned())
        .spawn(move || {
            let stdout = std::io::stdout();
            let mut fds = [PollFd::new(&stdout, PollFlags::empty())];
            loop {
                match rustix::event::poll(&mut fds, None) {
                    Ok(_) if fds[0].revents().intersects(PollFlags::ERR | PollFlags::HUP) => {
                        let _ = sender.send_blocking(());
                        return;
                    }
                    Ok(_) | Err(rustix::io::Errno::INTR) => {}
                    Err(_) => return,
                }
            }
        });
    if spawned.is_err() {
        return;
    }
    let app = app.clone();
    glib::spawn_future_local(async move {
        if closed.recv().await.is_ok() {
            app.quit();
        }
    });
}

fn build(app: &gtk::Application, request: &Request, exit: Rc<Cell<u8>>) {
    style::load();
    let window = gtk::ApplicationWindow::builder()
        .application(app)
        .title(tr("Authentication request"))
        .build();
    window.add_css_class("upe-popup");

    let layered = gtk4_layer_shell::is_supported();
    if layered {
        window.init_layer_shell();
        window.set_layer(Layer::Overlay);
        window.set_namespace(Some(LAYER_NAMESPACE));
        for edge in [Edge::Top, Edge::Bottom, Edge::Left, Edge::Right] {
            window.set_anchor(edge, true);
        }
        window.set_exclusive_zone(-1);
        window.set_keyboard_mode(KeyboardMode::Exclusive);
    } else {
        window.add_css_class("fallback");
        window.set_resizable(false);
        window.set_default_size(480, -1);
    }

    let app_ref = app.clone();
    let exit_ref = exit.clone();
    let card = Card::new(request, Presentation::Popup, move |action| {
        finish(&app_ref, &exit_ref, action);
    });
    let holder = gtk::Box::new(gtk::Orientation::Vertical, 0);
    holder.add_css_class("popup-holder");
    if layered {
        holder.set_halign(gtk::Align::Center);
        holder.set_valign(gtk::Align::Center);
    }
    holder.append(&card.root);
    window.set_child(Some(&holder));

    let keys = gtk::EventControllerKey::new();
    keys.set_propagation_phase(gtk::PropagationPhase::Capture);
    let weak = Rc::downgrade(&card);
    keys.connect_key_pressed(move |_, key, _, _| {
        if key == gdk::Key::Escape
            && let Some(card) = weak.upgrade()
        {
            card.deny();
            return glib::Propagation::Stop;
        }
        glib::Propagation::Proceed
    });
    window.add_controller(keys);

    let ticking = card.clone();
    let deadline = request.deadline_ms;
    let app_ref = app.clone();
    glib::timeout_add_local(Duration::from_millis(250), move || {
        let now = now_ms();
        ticking.tick(now);
        if now >= deadline {
            app_ref.quit();
            return glib::ControlFlow::Break;
        }
        glib::ControlFlow::Continue
    });

    let app_ref = app.clone();
    window.connect_close_request(move |_| {
        app_ref.quit();
        glib::Propagation::Proceed
    });
    window.present();
    card.guard(INPUT_GUARD);
}

pub fn run() -> ExitCode {
    let request = match read_request(std::io::stdin().lock()) {
        Ok(request) => request,
        Err(error) => {
            eprintln!("upe-gui: {error:#}");
            return ExitCode::from(UNDECIDED);
        }
    };
    // Without a display (an SSH-only login, a session that has not exported
    // WAYLAND_DISPLAY to uped yet) GTK's own init would exit 1, which uped
    // reads as a denial. Step aside so the terminal channels can answer.
    if let Err(error) = gtk::init() {
        eprintln!("upe-gui: {error}");
        return ExitCode::from(UNDECIDED);
    }
    // Anything other than an explicit answer leaves the request pending.
    let exit = Rc::new(Cell::new(UNDECIDED));
    let app = gtk::Application::builder()
        .application_id(APP_ID)
        .flags(gtk::gio::ApplicationFlags::NON_UNIQUE)
        .build();
    // SIGTERM from uped keeps its default action: the process ends at once and
    // GTK's secure memory holding any typed secret goes with it.
    let exit_ref = exit.clone();
    app.connect_activate(move |app| {
        build(app, &request, exit_ref.clone());
        watch_stdout(app);
    });
    app.run_with_args::<&str>(&[]);
    ExitCode::from(exit.get())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::request;
    use upe_ipc::protocol::{Kind, Source};

    #[test]
    fn reads_one_request_line_from_the_exec_payload() {
        let item = request(Kind::Secret, Source::Pinentry);
        let mut payload = serde_json::to_vec(&item).unwrap();
        payload.extend_from_slice(b"\ntrailing");
        let parsed = read_request(payload.as_slice()).unwrap();
        assert_eq!(parsed.id, item.id);
        assert_eq!(parsed.submission.prompt, "Passphrase:");
    }

    #[test]
    fn rejects_empty_oversized_and_invalid_payloads() {
        assert!(read_request(&b""[..]).is_err());
        assert!(read_request(&b"{not json}\n"[..]).is_err());
        let huge = vec![b' '; MAX_REQUEST as usize + 2];
        assert!(read_request(huge.as_slice()).is_err());
        let mut resolved = request(Kind::Confirm, Source::Cli);
        resolved.state = Status::Answered;
        let payload = serde_json::to_vec(&resolved).unwrap();
        assert!(read_request(payload.as_slice()).is_err());
    }

    #[test]
    fn invalid_json_errors_do_not_echo_the_payload() {
        let Err(error) = read_request(&b"{\"dummy-secret\": \n"[..]) else {
            panic!("invalid JSON was accepted");
        };
        assert!(!format!("{error:#}").contains("dummy-secret"));
    }

    #[test]
    fn verdicts_follow_the_exec_contract() {
        let secret = |bytes: &[u8]| {
            Action::Answer(Some(
                upe_ipc::protocol::Secret::new(Zeroizing::new(bytes.to_vec())).unwrap(),
            ))
        };
        let verdict = |action| encode_verdict(&action).map(|out| out.to_vec());
        assert_eq!(verdict(secret(b"dummy")).unwrap(), b"approve\ndummy\n");
        assert_eq!(verdict(secret(b"line\n")).unwrap(), b"approve\nline\n\n");
        assert_eq!(verdict(Action::Answer(None)).unwrap(), b"approve\n");
        assert_eq!(verdict(Action::Deny).unwrap(), b"deny\n");
        assert!(verdict(Action::Dismiss).is_none());
    }
}
