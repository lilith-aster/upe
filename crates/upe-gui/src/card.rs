//! The request card shared by the approval popup and the list page.

use crate::i18n::tr;
use crate::model;
use crate::secret;
use gtk::glib;
use gtk::prelude::*;
use std::cell::Cell;
use std::rc::{Rc, Weak};
use std::time::Duration;
use upe_ipc::protocol::{Kind, Request, Secret, now_ms};
use uuid::Uuid;

pub enum Action {
    Answer(Option<Secret>),
    Deny,
    /// Close without deciding; the request stays pending for other channels.
    Dismiss,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Presentation {
    Popup,
    Embedded,
}

pub struct Card {
    pub root: gtk::Box,
    id: Uuid,
    kind: Kind,
    created_ms: u64,
    deadline_ms: u64,
    bar: gtk::ProgressBar,
    countdown: gtk::Label,
    entry: Option<gtk::PasswordEntry>,
    actions: gtk::Box,
    approve: gtk::Button,
    notice: gtk::Label,
    guarded: Cell<bool>,
    busy: Cell<bool>,
    on_action: Box<dyn Fn(Action)>,
}

fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let label = gtk::Label::builder()
        .label(text)
        .xalign(0.0)
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::WordChar)
        .width_chars(30)
        .max_width_chars(64)
        .build();
    for class in classes {
        label.add_css_class(class);
    }
    label
}

/// A rounded tile with a centred icon. The tile sets its own expand flags so
/// the icon's do not propagate to the surrounding layout.
pub fn icon_tile(name: &str, classes: &[&str]) -> gtk::Box {
    let tile = gtk::Box::builder()
        .hexpand(false)
        .vexpand(false)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .build();
    for class in classes {
        tile.add_css_class(class);
    }
    tile.append(
        &gtk::Image::builder()
            .icon_name(name)
            .hexpand(true)
            .vexpand(true)
            .build(),
    );
    tile
}

/// Two-column monospace grid of label/value rows.
pub fn meta_grid(rows: &[(String, String)]) -> gtk::Grid {
    let grid = gtk::Grid::builder()
        .column_spacing(16)
        .row_spacing(4)
        .build();
    grid.add_css_class("meta");
    for (row, (key, value)) in rows.iter().enumerate() {
        let key = gtk::Label::builder()
            .label(key)
            .xalign(0.0)
            .yalign(0.0)
            .build();
        key.add_css_class("meta-key");
        // Mouse selection only: a focusable label would take the initial
        // focus and show its text selected.
        let value = gtk::Label::builder()
            .label(value)
            .xalign(0.0)
            .hexpand(true)
            .selectable(true)
            .focusable(false)
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::Char)
            .width_chars(24)
            .max_width_chars(56)
            .build();
        value.add_css_class("meta-value");
        grid.attach(&key, 0, row as i32, 1, 1);
        grid.attach(&value, 1, row as i32, 1, 1);
    }
    grid
}

fn action_button(text: &str, keycap: &str, classes: &[&str]) -> gtk::Button {
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    content.append(&gtk::Label::new(Some(text)));
    let cap = gtk::Label::builder()
        .label(keycap)
        .valign(gtk::Align::Center)
        .build();
    cap.add_css_class("keycap");
    content.append(&cap);
    let button = gtk::Button::builder().child(&content).build();
    button.add_css_class("btn");
    for class in classes {
        button.add_css_class(class);
    }
    button
}

impl Card {
    pub fn new(
        request: &Request,
        presentation: Presentation,
        on_action: impl Fn(Action) + 'static,
    ) -> Rc<Self> {
        let submission = &request.submission;
        let style = model::source_style(submission.source);

        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .valign(gtk::Align::Start)
            .build();
        root.add_css_class("card");
        root.add_css_class(style.class);
        root.add_css_class(match presentation {
            Presentation::Popup => "popup",
            Presentation::Embedded => "embedded",
        });

        let bar = gtk::ProgressBar::new();
        bar.add_css_class("deadline");
        root.append(&bar);

        let inner = gtk::Box::new(gtk::Orientation::Vertical, 16);
        inner.add_css_class("card-inner");
        root.append(&inner);

        // Header: badge, source/kind pills, headline, countdown.
        let header = gtk::Box::new(gtk::Orientation::Horizontal, 16);
        let badge = icon_tile(style.icon, &["badge"]);
        badge.set_valign(gtk::Align::Start);
        header.append(&badge);

        let titles = gtk::Box::new(gtk::Orientation::Vertical, 6);
        titles.set_hexpand(true);
        titles.set_valign(gtk::Align::Center);
        // Informational eyebrow, deliberately not button-shaped.
        let eyebrow = gtk::Box::new(gtk::Orientation::Horizontal, 7);
        eyebrow.add_css_class("eyebrow");
        let source = gtk::Label::new(Some(&model::source_label(submission.source)));
        source.add_css_class("eyebrow-source");
        eyebrow.append(&source);
        eyebrow.append(&gtk::Label::new(Some("·")));
        eyebrow.append(&gtk::Label::new(Some(&model::kind_label(submission.kind))));
        titles.append(&eyebrow);
        titles.append(&label(&model::headline(request), &["headline"]));
        header.append(&titles);

        let corner = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .valign(gtk::Align::Start)
            .build();
        let countdown = gtk::Label::builder().valign(gtk::Align::Center).build();
        countdown.add_css_class("countdown");
        corner.append(&countdown);
        let close = (presentation == Presentation::Popup).then(|| {
            let close = gtk::Button::builder()
                .icon_name("window-close-symbolic")
                .tooltip_text(tr("Close and leave the request to other frontends"))
                .valign(gtk::Align::Center)
                .build();
            close.add_css_class("close-btn");
            corner.append(&close);
            close
        });
        header.append(&corner);
        inner.append(&header);

        let prompt = model::prompt(request);
        let mut body = model::body(request);
        if body.is_empty() && submission.kind != Kind::Secret {
            body = prompt.clone();
        }
        if !body.is_empty() {
            inner.append(&label(&body, &["body"]));
        }

        let error = model::error(request);
        if !error.is_empty() {
            let banner = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            banner.add_css_class("error-banner");
            let icon = gtk::Image::from_icon_name("dialog-warning-symbolic");
            icon.set_valign(gtk::Align::Start);
            banner.append(&icon);
            let text = label(&error, &[]);
            text.set_hexpand(true);
            banner.append(&text);
            inner.append(&banner);
        }

        let requester = model::requester_rows(request);
        if !requester.is_empty() {
            inner.append(&meta_grid(&requester));
        }
        let extra = model::extra_rows(request);
        if !extra.is_empty() {
            let expander = gtk::Expander::builder()
                .label(tr("More details"))
                .child(&meta_grid(&extra))
                .expanded(presentation == Presentation::Embedded && requester.is_empty())
                .build();
            expander.add_css_class("details");
            inner.append(&expander);
        }

        let entry = (submission.kind == Kind::Secret).then(|| {
            let field = gtk::Box::new(gtk::Orientation::Vertical, 8);
            let caption = if prompt.is_empty() {
                tr("Password")
            } else {
                prompt.clone()
            };
            field.append(&label(&caption, &["field-label"]));
            let silent = model::silent(request);
            let entry = gtk::PasswordEntry::builder()
                .show_peek_icon(!silent)
                .placeholder_text(tr("Type here"))
                .activates_default(false)
                .hexpand(true)
                .build();
            entry.add_css_class("secret-entry");
            if silent
                && let Some(text) = entry
                    .delegate()
                    .and_then(|delegate| delegate.downcast::<gtk::Text>().ok())
            {
                // Systemd asked for silent input: do not reveal the length.
                text.set_invisible_char('\u{200b}');
            }
            field.append(&entry);
            inner.append(&field);
            entry
        });

        let notice = label("", &["notice"]);
        notice.set_visible(false);
        inner.append(&notice);

        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        actions.set_halign(gtk::Align::End);
        actions.add_css_class("actions");
        let deny = action_button(&tr("Deny"), "Esc", &["btn-deny"]);
        let approve_text = match submission.kind {
            Kind::Secret => tr("Submit"),
            Kind::Confirm => tr("Approve"),
            Kind::Message => tr("OK"),
        };
        let approve = action_button(&approve_text, "⏎", &["btn-approve"]);
        if submission.kind != Kind::Message {
            actions.append(&deny);
        }
        actions.append(&approve);
        inner.append(&actions);

        let card = Rc::new(Self {
            root,
            id: request.id,
            kind: submission.kind,
            created_ms: request.created_ms,
            deadline_ms: request.deadline_ms,
            bar,
            countdown,
            entry,
            actions,
            approve: approve.clone(),
            notice,
            guarded: Cell::new(false),
            busy: Cell::new(false),
            on_action: Box::new(on_action),
        });

        if let Some(close) = close {
            let weak = Rc::downgrade(&card);
            close.connect_clicked(move |_| {
                if let Some(card) = weak.upgrade() {
                    card.dismiss();
                }
            });
        }
        let weak = Rc::downgrade(&card);
        approve.connect_clicked(move |_| {
            if let Some(card) = weak.upgrade() {
                card.approve();
            }
        });
        let weak = Rc::downgrade(&card);
        deny.connect_clicked(move |_| {
            if let Some(card) = weak.upgrade() {
                card.deny();
            }
        });
        if let Some(entry) = &card.entry {
            let weak = Rc::downgrade(&card);
            entry.connect_activate(move |_| {
                if let Some(card) = weak.upgrade() {
                    card.approve();
                }
            });
            let weak = Rc::downgrade(&card);
            entry.connect_changed(move |_| {
                if let Some(card) = weak.upgrade() {
                    card.notice.set_visible(false);
                }
            });
        }
        card.tick(now_ms());
        card
    }

    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn has_draft(&self) -> bool {
        self.entry
            .as_ref()
            .is_some_and(|entry| secret::len(entry) > 0)
    }

    fn ready(&self) -> bool {
        !self.guarded.get() && !self.busy.get()
    }

    pub fn approve(&self) {
        if !self.ready() {
            return;
        }
        let answer = match &self.entry {
            Some(entry) => match secret::take(entry) {
                Ok(secret) => Some(secret),
                Err(error) => {
                    self.show_notice(&error.to_string());
                    return;
                }
            },
            None => None,
        };
        (self.on_action)(Action::Answer(answer));
    }

    pub fn deny(&self) {
        if self.kind == Kind::Message {
            // A message only has OK; Esc dismisses it the same way.
            self.approve();
            return;
        }
        if !self.ready() {
            return;
        }
        if let Some(entry) = &self.entry {
            secret::clear(entry);
        }
        (self.on_action)(Action::Deny);
    }

    /// Steps aside without deciding. Allowed during the input guard because it
    /// answers nothing.
    pub fn dismiss(&self) {
        if let Some(entry) = &self.entry {
            secret::clear(entry);
        }
        (self.on_action)(Action::Dismiss);
    }

    pub fn show_notice(&self, text: &str) {
        self.notice.set_label(&upe_ipc::protocol::printable(text));
        self.notice.set_visible(true);
    }

    pub fn set_busy(&self, busy: bool) {
        self.busy.set(busy);
        self.actions.set_sensitive(!busy);
        if let Some(entry) = &self.entry {
            entry.set_sensitive(!busy);
        }
    }

    pub fn focus(&self) {
        match &self.entry {
            Some(entry) => entry.grab_focus(),
            None => self.approve.grab_focus(),
        };
    }

    /// Ignores input for a moment so keystrokes aimed at another window cannot
    /// answer a prompt that just grabbed the keyboard.
    pub fn guard(self: &Rc<Self>, delay: Duration) {
        self.guarded.set(true);
        self.root.add_css_class("guarded");
        // Nothing in the card, such as the details expander, can take focus
        // (and stray keys) until the guard ends.
        self.root.set_can_focus(false);
        self.actions.set_sensitive(false);
        if let Some(entry) = &self.entry {
            entry.set_sensitive(false);
        }
        let weak: Weak<Self> = Rc::downgrade(self);
        glib::timeout_add_local_once(delay, move || {
            if let Some(card) = weak.upgrade() {
                card.guarded.set(false);
                card.root.remove_css_class("guarded");
                card.root.set_can_focus(true);
                card.set_busy(card.busy.get());
                card.focus();
            }
        });
    }

    pub fn tick(&self, now: u64) {
        let remaining = model::remaining_secs(self.deadline_ms, now);
        self.countdown.set_label(&model::clock(remaining));
        self.bar.set_fraction(model::remaining_fraction(
            self.created_ms,
            self.deadline_ms,
            now,
        ));
        if remaining <= 30 {
            self.root.add_css_class("urgent");
        } else {
            self.root.remove_css_class("urgent");
        }
    }
}

impl Drop for Card {
    fn drop(&mut self) {
        if let Some(entry) = &self.entry {
            secret::clear(entry);
        }
    }
}
