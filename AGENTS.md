# Repository Guidelines

## Project Structure

upe is a Linux Rust application that brokers GnuPG pinentry and SSH, sudo, and Git askpass prompts through a per-user daemon. The root `Cargo.toml` is a workspace: the root package `upe`, `crates/upe-ipc`, and `crates/upe-gui`. `default-members` is the root package and `upe-ipc`, so root `cargo` commands do not need GTK.

`src/main.rs` dispatches the CLI and the `uped`, `upe-tui`, `upe-pinentry`, and `upe-askpass` applets from one executable. Request handling lives in `src/daemon.rs`, which keeps only the daemon listener code in `src/runtime.rs` and process metadata in `src/origin.rs`. Frontend and adapter code lives in `src/cli.rs`, `src/tui.rs`, `src/pinentry.rs`, and `src/askpass.rs`.

`crates/upe-ipc` is the shared library: wire messages in `crates/upe-ipc/src/protocol.rs`, socket paths and connect helpers in `crates/upe-ipc/src/runtime.rs`, and the client in `crates/upe-ipc/src/client.rs`. `crates/upe-gui` is the standalone GTK 4 binary `upe-gui` (list page and the `prompt` approval dialog; it is not part of the multicall executable). It has `data/` (desktop entry, `style.css`) and `po/` (gettext catalogs for domain `upe-gui`).

Integration tests live in `tests/flow.rs`. User-level systemd units live in `systemd/`, and the Fedora RPM spec is `packaging/fedora/upe.spec`. See `README.md` for installation and integration examples.

## Build, Test, and Run

Use Linux with Rust 1.89 or newer.

- `cargo build --release --locked` builds the release executable at `target/release/upe`.
- `cargo test --locked` runs unit and integration tests. Use `cargo test --locked --test flow` for the daemon and applet integration suite.
- `cargo fmt --all -- --check` checks formatting. Run `cargo fmt --all` to apply it.
- `cargo clippy --locked --all-targets` lints the binary and tests.

The GUI is excluded from the commands above. It needs `gtk4-devel` (>= 4.20), `gtk4-layer-shell-devel`, and `gettext` (`msgfmt` is used by `build.rs`).

- `cargo build --release --locked -p upe-gui` builds `target/release/upe-gui`.
- `cargo test --locked -p upe-gui` runs the GUI tests, including the translation completeness check.
- `cargo clippy --locked --all-targets -p upe-gui` lints the GUI.

Adding or changing a `tr()`/`trn()` message requires updating `crates/upe-gui/po`: regenerate the template with `xgettext -L Rust --keyword=tr --keyword=trn:1,2 --from-code=UTF-8 --package-name=upe-gui -f crates/upe-gui/po/POTFILES -o crates/upe-gui/po/upe-gui.pot`, run `msgmerge -U crates/upe-gui/po/zh_CN.po crates/upe-gui/po/upe-gui.pot`, and translate the new entries. A unit test fails on missing translations or mismatched `{name}` placeholders.

For a local smoke test, set `XDG_RUNTIME_DIR` to the same private temporary directory in two terminals. Run `cargo run --locked -- uped` in one and `cargo run --locked -- state` or `cargo run --locked -- upe-tui` in the other.

## Style and Testing

Follow Rust 2024 and rustfmt defaults, with four-space indentation, `snake_case` for functions and modules, and `PascalCase` for types. Use behavior-based test names such as `deny_expiry_and_disconnect_remove_pending_requests`. Put TUI unit tests alongside the implementation and reuse the temporary runtime directory fixture for end-to-end request flows. No coverage threshold is configured.

Use dummy credentials in tests and screenshots. Preserve same-UID peer checks and keep secrets out of logs, state output, and history.

## Commits and Pull Requests

Git history is empty. Use short, imperative subjects such as `Handle expired pinentry requests`. In pull requests, explain the behavior change, list the checks run, and link a related issue when available. Include a screenshot for visible TUI changes.
