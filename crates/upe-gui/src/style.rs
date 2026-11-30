//! Loads the bundled Catppuccin stylesheet and an optional user override from
//! `$XDG_CONFIG_HOME/upe/gtk.css`.

use gtk::gdk;
use gtk::glib;

const STYLE: &str = include_str!("../data/style.css");

fn provider(name: &str) -> gtk::CssProvider {
    let provider = gtk::CssProvider::new();
    let name = name.to_owned();
    provider.connect_parsing_error(move |_, section, error| {
        eprintln!("upe-gui: {name}: {section}: {error}");
    });
    provider
}

pub fn load() {
    let Some(display) = gdk::Display::default() else {
        return;
    };
    let bundled = provider("style.css");
    bundled.load_from_string(STYLE);
    gtk::style_context_add_provider_for_display(
        &display,
        &bundled,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );

    let user = glib::user_config_dir().join("upe").join("gtk.css");
    if user.is_file() {
        let custom = provider(&user.display().to_string());
        custom.load_from_path(&user);
        gtk::style_context_add_provider_for_display(
            &display,
            &custom,
            gtk::STYLE_PROVIDER_PRIORITY_USER,
        );
        follow_color_scheme(&custom);
    }
    follow_color_scheme(&bundled);
}

/// Media queries are evaluated against the provider's own
/// `prefers-color-scheme`, so keep it in step with the desktop preference.
fn follow_color_scheme(provider: &gtk::CssProvider) {
    let Some(settings) = gtk::Settings::default() else {
        return;
    };
    let apply = |settings: &gtk::Settings, provider: &gtk::CssProvider| {
        let scheme = match settings.gtk_interface_color_scheme() {
            gtk::InterfaceColorScheme::Dark => gtk::InterfaceColorScheme::Dark,
            _ => gtk::InterfaceColorScheme::Light,
        };
        provider.set_prefers_color_scheme(scheme);
    };
    apply(&settings, provider);
    let provider = provider.clone();
    settings.connect_gtk_interface_color_scheme_notify(move |settings| apply(settings, &provider));
}
