//! `upe-gui` / `upe-gui list`: the request list, a GTK take on upe-tui.

use crate::bridge::{self, Update};
use crate::card::{Action, Card, Presentation, icon_tile};
use crate::i18n::{fill, tr};
use crate::model;
use crate::style;
use gtk::prelude::*;
use gtk::{gdk, gio, glib};
use std::cell::RefCell;
use std::collections::HashMap;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use upe_ipc::protocol::{Frontend, History, Request, Snapshot, now_ms, short_id};
use uuid::Uuid;

pub const APP_ID: &str = "upe.Gui";

struct Row {
    row: gtk::ListBoxRow,
    deadline_ms: u64,
    countdown: gtk::Label,
}

struct Ui {
    window: gtk::ApplicationWindow,
    pages: gtk::Stack,
    pending_toggle: gtk::ToggleButton,
    history_toggle: gtk::ToggleButton,
    pending_count: gtk::Label,
    status: gtk::Box,
    status_label: gtk::Label,
    body: gtk::Stack,
    offline_detail: gtk::Label,
    list: gtk::ListBox,
    detail: gtk::Stack,
    detail_slot: gtk::Box,
    history: gtk::ListBox,
    history_body: gtk::Stack,
    toast: gtk::Revealer,
    toast_label: gtk::Label,
}

struct State {
    ui: Ui,
    snapshot: RefCell<Arc<Snapshot>>,
    rows: RefCell<HashMap<Uuid, Row>>,
    card: RefCell<Option<Rc<Card>>>,
    online: RefCell<bool>,
}

fn icon_label(icon: &str, text: &str, spacing: i32) -> gtk::Box {
    let content = gtk::Box::new(gtk::Orientation::Horizontal, spacing);
    content.append(&gtk::Image::from_icon_name(icon));
    content.append(&gtk::Label::new(Some(text)));
    content
}

fn empty_state(icon: &str, title: &str, subtitle: &str) -> (gtk::Box, gtk::Label) {
    let page = gtk::Box::new(gtk::Orientation::Vertical, 14);
    page.add_css_class("empty");
    page.set_valign(gtk::Align::Center);
    page.set_halign(gtk::Align::Center);
    page.append(&icon_tile(icon, &["hero"]));
    let heading = gtk::Label::new(Some(title));
    heading.add_css_class("empty-title");
    page.append(&heading);
    let sub = gtk::Label::builder()
        .label(subtitle)
        .wrap(true)
        .justify(gtk::Justification::Center)
        .max_width_chars(44)
        .build();
    sub.add_css_class("empty-sub");
    page.append(&sub);
    (page, sub)
}

fn build_ui(app: &gtk::Application) -> Ui {
    let window = gtk::ApplicationWindow::builder()
        .application(app)
        .title("upe")
        .default_width(1000)
        .default_height(660)
        .build();
    window.add_css_class("upe-list");

    // Header: page switcher in the middle, connection status at the end.
    let header = gtk::HeaderBar::new();
    let switcher = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    switcher.add_css_class("segmented");
    let pending_toggle = gtk::ToggleButton::builder().active(true).build();
    let pending_content = icon_label("view-list-symbolic", &tr("Pending"), 8);
    let pending_count = gtk::Label::new(Some("0"));
    pending_count.add_css_class("count");
    pending_content.append(&pending_count);
    pending_toggle.set_child(Some(&pending_content));
    let history_toggle = gtk::ToggleButton::builder()
        .group(&pending_toggle)
        .child(&icon_label(
            "document-open-recent-symbolic",
            &tr("History"),
            8,
        ))
        .build();
    switcher.append(&pending_toggle);
    switcher.append(&history_toggle);
    header.set_title_widget(Some(&switcher));

    let brand = gtk::Label::new(Some("upe"));
    brand.add_css_class("brand");
    header.pack_start(&brand);

    let status = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    status.add_css_class("status");
    status.add_css_class("offline");
    let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    dot.add_css_class("dot");
    dot.set_valign(gtk::Align::Center);
    status.append(&dot);
    let status_label = gtk::Label::new(Some(&tr("Connecting…")));
    status.append(&status_label);
    header.pack_end(&status);
    window.set_titlebar(Some(&header));

    // Pending page: request list on the left, the selected card on the right.
    let list = gtk::ListBox::new();
    list.add_css_class("requests");
    list.set_selection_mode(gtk::SelectionMode::Single);
    let sidebar = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&list)
        .width_request(340)
        .build();
    sidebar.add_css_class("sidebar");

    let detail = gtk::Stack::builder()
        .transition_type(gtk::StackTransitionType::Crossfade)
        .transition_duration(160)
        .hexpand(true)
        .build();
    let (select, _) = empty_state(
        "input-mouse-symbolic",
        &tr("Pick a request"),
        &tr("Select a pending request on the left to review it."),
    );
    detail.add_named(&select, Some("select"));
    let detail_slot = gtk::Box::new(gtk::Orientation::Vertical, 0);
    detail_slot.add_css_class("detail-slot");
    let detail_scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&detail_slot)
        .build();
    detail.add_named(&detail_scroll, Some("card"));

    let split = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    split.append(&sidebar);
    split.append(&detail);

    let body = gtk::Stack::builder()
        .transition_type(gtk::StackTransitionType::Crossfade)
        .transition_duration(200)
        .vexpand(true)
        .build();
    let (quiet, _) = empty_state(
        "security-high-symbolic",
        &tr("All quiet"),
        &tr("No pending requests. New prompts appear here the moment they arrive."),
    );
    let (offline, offline_detail) =
        empty_state("network-offline-symbolic", &tr("Waiting for uped"), "");
    body.add_named(&offline, Some("offline"));
    body.add_named(&quiet, Some("quiet"));
    body.add_named(&split, Some("split"));

    // History page.
    let history = gtk::ListBox::new();
    history.add_css_class("history");
    history.set_selection_mode(gtk::SelectionMode::None);
    let history_scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&history)
        .build();
    let history_body = gtk::Stack::new();
    let (no_history, _) = empty_state(
        "document-open-recent-symbolic",
        &tr("No history yet"),
        &tr("Answered, denied and expired requests are listed here."),
    );
    history_body.add_named(&no_history, Some("empty"));
    history_body.add_named(&history_scroll, Some("list"));

    let pages = gtk::Stack::builder()
        .transition_type(gtk::StackTransitionType::SlideLeftRight)
        .transition_duration(220)
        .build();
    pages.add_named(&body, Some("pending"));
    pages.add_named(&history_body, Some("history"));

    // Toast for notices that outlive a card.
    let toast_label = gtk::Label::builder().wrap(true).build();
    let toast_box = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    toast_box.add_css_class("toast");
    toast_box.append(&gtk::Image::from_icon_name("dialog-information-symbolic"));
    toast_box.append(&toast_label);
    let toast = gtk::Revealer::builder()
        .transition_type(gtk::RevealerTransitionType::SlideUp)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::End)
        .child(&toast_box)
        .build();
    let overlay = gtk::Overlay::new();
    overlay.set_child(Some(&pages));
    overlay.add_overlay(&toast);
    window.set_child(Some(&overlay));

    Ui {
        window,
        pages,
        pending_toggle,
        history_toggle,
        pending_count,
        status,
        status_label,
        body,
        offline_detail,
        list,
        detail,
        detail_slot,
        history,
        history_body,
        toast,
        toast_label,
    }
}

fn request_row(request: &Request) -> Row {
    let style = model::source_style(request.submission.source);
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    content.add_css_class(style.class);
    content.append(&icon_tile(style.icon, &["badge", "small"]));

    let text = gtk::Box::new(gtk::Orientation::Vertical, 3);
    text.set_hexpand(true);
    let title = gtk::Label::builder()
        .label(model::headline(request))
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .build();
    title.add_css_class("row-title");
    text.append(&title);
    let exe = request
        .requester_exe()
        .map(|exe| exe.rsplit('/').next().unwrap_or(exe).to_owned())
        .unwrap_or_default();
    let subtitle = [
        model::source_label(request.submission.source),
        model::kind_label(request.submission.kind),
        upe_ipc::protocol::printable(&exe),
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join(" · ");
    let subtitle = gtk::Label::builder()
        .label(subtitle)
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .build();
    subtitle.add_css_class("row-subtitle");
    text.append(&subtitle);
    content.append(&text);

    let countdown = gtk::Label::builder().valign(gtk::Align::Center).build();
    countdown.add_css_class("row-countdown");
    content.append(&countdown);

    let row = gtk::ListBoxRow::builder().child(&content).build();
    row.set_widget_name(&request.id.to_string());
    let row = Row {
        row,
        deadline_ms: request.deadline_ms,
        countdown,
    };
    tick_row(&row, now_ms());
    row
}

fn tick_row(row: &Row, now: u64) {
    let remaining = model::remaining_secs(row.deadline_ms, now);
    row.countdown.set_label(&model::clock(remaining));
    if remaining <= 30 {
        row.countdown.add_css_class("urgent");
    } else {
        row.countdown.remove_css_class("urgent");
    }
}

fn history_row(item: &History, now: u64) -> gtk::ListBoxRow {
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let status = gtk::Label::new(Some(&model::status_label(item.status)));
    status.add_css_class("pill");
    status.add_css_class("status-pill");
    status.add_css_class(model::status_class(item.status));
    status.set_width_chars(10);
    content.append(&status);
    let id = gtk::Label::new(Some(&short_id(item.id)));
    id.add_css_class("mono");
    id.add_css_class("dim");
    content.append(&id);
    let style = model::source_style(item.source);
    let source = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    source.add_css_class(style.class);
    source.add_css_class("history-source");
    source.append(&gtk::Image::from_icon_name(style.icon));
    source.append(&gtk::Label::new(Some(&format!(
        "{} · {}",
        model::source_label(item.source),
        model::kind_label(item.kind)
    ))));
    source.set_hexpand(true);
    content.append(&source);
    let channel = gtk::Label::new(Some(&fill(
        &tr("via {channel}"),
        &[("channel", &model::channel_label(item.channel))],
    )));
    channel.add_css_class("dim");
    content.append(&channel);
    let ago = gtk::Label::new(Some(&fill(
        &tr("{age} ago"),
        &[(
            "age",
            &model::age(now.saturating_sub(item.finished_ms) / 1000),
        )],
    )));
    ago.add_css_class("mono");
    ago.add_css_class("dim");
    ago.set_width_chars(8);
    ago.set_xalign(1.0);
    content.append(&ago);
    gtk::ListBoxRow::builder()
        .child(&content)
        .activatable(false)
        .build()
}

impl State {
    fn selected_id(&self) -> Option<Uuid> {
        self.ui
            .list
            .selected_row()
            .and_then(|row| row.widget_name().parse().ok())
    }

    fn notify(&self, text: &str) {
        self.ui.toast_label.set_label(text);
        self.ui.toast.set_reveal_child(true);
        let toast = self.ui.toast.clone();
        glib::timeout_add_local_once(Duration::from_secs(4), move || {
            toast.set_reveal_child(false)
        });
    }

    fn set_online(&self, online: bool, detail: &str) {
        *self.online.borrow_mut() = online;
        if online {
            self.ui.status.remove_css_class("offline");
        } else {
            self.ui.status.add_css_class("offline");
            self.ui.status_label.set_label(&tr("Disconnected"));
            self.ui.offline_detail.set_label(&fill(
                &tr("Cannot reach the upe daemon: {error}. Retrying…"),
                &[("error", detail)],
            ));
        }
    }

    fn apply(self: &Rc<Self>, snapshot: Arc<Snapshot>) {
        let selected = self.selected_id();
        let now = now_ms();
        {
            let mut rows = self.rows.borrow_mut();
            rows.retain(|id, row| {
                let keep = snapshot.pending.iter().any(|request| request.id == *id);
                if !keep {
                    self.ui.list.remove(&row.row);
                }
                keep
            });
            for request in &snapshot.pending {
                rows.entry(request.id).or_insert_with(|| {
                    let row = request_row(request);
                    self.ui.list.append(&row.row);
                    row
                });
            }
        }

        // A card whose request vanished is dropped, and nothing else is
        // selected in its place, so typing cannot carry over to another request.
        let card = self.card.borrow().clone();
        if let Some(card) = card
            && !snapshot
                .pending
                .iter()
                .any(|request| request.id == card.id())
        {
            if card.has_draft() {
                self.notify(&tr("The request was resolved before your input was sent."));
            }
            self.clear_card();
        }
        if let Some(id) = selected
            && let Some(row) = self.rows.borrow().get(&id)
        {
            self.ui.list.select_row(Some(&row.row));
        }
        if self.card.borrow().is_none() && selected.is_none() {
            self.ui.detail.set_visible_child_name("select");
        }

        let count = snapshot.pending.len();
        self.ui.pending_count.set_label(&count.to_string());
        self.ui.pending_count.set_visible(count > 0);
        self.ui
            .status_label
            .set_label(&model::online(snapshot.online_frontends));
        self.ui
            .body
            .set_visible_child_name(if count == 0 { "quiet" } else { "split" });
        self.ui.window.set_title(Some(&if count == 0 {
            "upe".to_owned()
        } else {
            format!("upe · {}", model::pending_count(count))
        }));

        *self.snapshot.borrow_mut() = snapshot;
        self.render_history(now);
    }

    fn render_history(&self, now: u64) {
        let snapshot = self.snapshot.borrow();
        while let Some(child) = self.ui.history.first_child() {
            self.ui.history.remove(&child);
        }
        for item in snapshot.history.iter().rev() {
            self.ui.history.append(&history_row(item, now));
        }
        self.ui
            .history_body
            .set_visible_child_name(if snapshot.history.is_empty() {
                "empty"
            } else {
                "list"
            });
    }

    fn clear_card(&self) {
        self.card.borrow_mut().take();
        while let Some(child) = self.ui.detail_slot.first_child() {
            self.ui.detail_slot.remove(&child);
        }
        self.ui.list.unselect_all();
        self.ui.detail.set_visible_child_name("select");
    }

    fn show(self: &Rc<Self>, id: Uuid) {
        if self
            .card
            .borrow()
            .as_ref()
            .is_some_and(|card| card.id() == id)
        {
            return;
        }
        let snapshot = self.snapshot.borrow().clone();
        let Some(request) = snapshot.pending.iter().find(|request| request.id == id) else {
            return;
        };
        self.card.borrow_mut().take();
        while let Some(child) = self.ui.detail_slot.first_child() {
            self.ui.detail_slot.remove(&child);
        }
        let weak = Rc::downgrade(self);
        let card = Card::new(request, Presentation::Embedded, move |action| {
            if let Some(state) = weak.upgrade() {
                state.act(id, action);
            }
        });
        self.ui.detail_slot.append(&card.root);
        self.ui.detail.set_visible_child_name("card");
        *self.card.borrow_mut() = Some(card);
    }

    fn act(self: &Rc<Self>, id: Uuid, action: Action) {
        let command = match action {
            Action::Answer(secret) => Frontend::GuiAnswer {
                id: id.to_string(),
                secret,
            },
            Action::Deny => Frontend::GuiDeny { id: id.to_string() },
            // Embedded cards have no close button; nothing to send.
            Action::Dismiss => return,
        };
        if let Some(card) = self.card.borrow().as_ref() {
            card.set_busy(true);
        }
        let state = self.clone();
        glib::spawn_future_local(async move {
            let result = bridge::change(command).await;
            let card = state.card.borrow().clone();
            if let Some(card) = card.filter(|card| card.id() == id) {
                card.set_busy(false);
                if let Err(error) = result {
                    card.show_notice(&bridge::describe(&error));
                }
            } else if let Err(error) = result {
                state.notify(&bridge::describe(&error));
            }
        });
    }

    fn tick(&self) {
        let now = now_ms();
        for row in self.rows.borrow().values() {
            tick_row(row, now);
        }
        if let Some(card) = self.card.borrow().as_ref() {
            card.tick(now);
        }
        // Keep the "… ago" column current while the history page is shown.
        if self.ui.pages.visible_child_name().as_deref() == Some("history") {
            self.render_history(now);
        }
    }
}

fn install_shortcuts(state: &Rc<State>, app: &gtk::Application) {
    let close = gio::SimpleAction::new("close", None);
    let window = state.ui.window.clone();
    close.connect_activate(move |_, _| window.close());
    state.ui.window.add_action(&close);
    app.set_accels_for_action("win.close", &["<Control>w", "<Control>q"]);

    for (name, page, accel) in [
        ("show-pending", "pending", "<Control>1"),
        ("show-history", "history", "<Control>2"),
    ] {
        let action = gio::SimpleAction::new(name, None);
        let weak = Rc::downgrade(state);
        action.connect_activate(move |_, _| {
            if let Some(state) = weak.upgrade() {
                let toggle = if page == "pending" {
                    &state.ui.pending_toggle
                } else {
                    &state.ui.history_toggle
                };
                toggle.set_active(true);
            }
        });
        state.ui.window.add_action(&action);
        app.set_accels_for_action(&format!("win.{name}"), &[accel]);
    }

    // Esc denies the open request, matching the keycap on its Deny button.
    let keys = gtk::EventControllerKey::new();
    let weak = Rc::downgrade(state);
    keys.connect_key_pressed(move |_, key, _, _| {
        if key == gdk::Key::Escape
            && let Some(state) = weak.upgrade()
            && let Some(card) = state.card.borrow().clone()
        {
            card.deny();
            return glib::Propagation::Stop;
        }
        glib::Propagation::Proceed
    });
    state.ui.window.add_controller(keys);
}

fn activate(app: &gtk::Application) {
    if let Some(window) = app.active_window() {
        window.present();
        return;
    }
    style::load();
    let state = Rc::new(State {
        ui: build_ui(app),
        snapshot: RefCell::new(Arc::new(Snapshot::default())),
        rows: RefCell::new(HashMap::new()),
        card: RefCell::new(None),
        online: RefCell::new(false),
    });

    let weak = Rc::downgrade(&state);
    state.ui.list.connect_row_selected(move |_, row| {
        if let (Some(state), Some(row)) = (weak.upgrade(), row)
            && let Ok(id) = row.widget_name().parse()
        {
            state.show(id);
        }
    });
    let weak = Rc::downgrade(&state);
    state.ui.pending_toggle.connect_toggled(move |toggle| {
        if let Some(state) = weak.upgrade() {
            state
                .ui
                .pages
                .set_visible_child_name(if toggle.is_active() {
                    "pending"
                } else {
                    "history"
                });
        }
    });
    install_shortcuts(&state, app);

    let updates = bridge::subscribe();
    let weak = Rc::downgrade(&state);
    glib::spawn_future_local(async move {
        while let Ok(update) = updates.recv().await {
            let Some(state) = weak.upgrade() else { break };
            match update {
                Update::Snapshot(snapshot) => {
                    let was_online = *state.online.borrow();
                    let was_empty = state.snapshot.borrow().pending.is_empty();
                    state.set_online(true, "");
                    state.apply(snapshot);
                    // Like upe-tui, select the first request when the list
                    // fills up from empty or after (re)connecting. Selecting
                    // does not move keyboard focus into the card.
                    if (!was_online || was_empty)
                        && state.card.borrow().is_none()
                        && let Some(row) = state.ui.list.row_at_index(0)
                    {
                        state.ui.list.select_row(Some(&row));
                    }
                }
                Update::Offline(reason) => {
                    state.apply(Arc::new(Snapshot::default()));
                    state.set_online(false, &reason);
                    state.ui.body.set_visible_child_name("offline");
                }
            }
        }
    });

    let weak = Rc::downgrade(&state);
    glib::timeout_add_local(Duration::from_secs(1), move || match weak.upgrade() {
        Some(state) => {
            state.tick();
            glib::ControlFlow::Continue
        }
        None => glib::ControlFlow::Break,
    });

    let keep = state.clone();
    state.ui.window.connect_destroy(move |_| {
        keep.card.borrow_mut().take();
    });
    state.ui.window.present();
}

pub fn run() -> ExitCode {
    if let Err(error) = gtk::init() {
        eprintln!("upe-gui: {error} (no graphical session; try upe-tui)");
        return ExitCode::FAILURE;
    }
    let app = gtk::Application::builder().application_id(APP_ID).build();
    app.connect_activate(activate);
    ExitCode::from(u8::from(app.run_with_args::<&str>(&[])))
}
