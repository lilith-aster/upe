# Repository Guidelines

## Project Structure

upe is a Linux Rust application that brokers GnuPG pinentry and SSH, sudo, and Git askpass prompts through a per-user daemon. `src/main.rs` dispatches the CLI and the `uped`, `upe-tui`, `upe-pinentry`, and `upe-askpass` applets from one executable. Request handling lives in `src/daemon.rs`. Wire messages, socket handling, and process metadata live in `src/protocol.rs`, `src/runtime.rs`, and `src/origin.rs`, respectively. Frontend and adapter code lives in `src/cli.rs`, `src/tui.rs`, `src/client.rs`, `src/pinentry.rs`, and `src/askpass.rs`.

Integration tests live in `tests/flow.rs`. User-level systemd units live in `systemd/`, and the Fedora RPM spec is `packaging/fedora/upe.spec`. See `README.md` for installation and integration examples.

## Build, Test, and Run

Use Linux with Rust 1.89 or newer.

- `cargo build --release --locked` builds the release executable at `target/release/upe`.
- `cargo test --locked` runs unit and integration tests. Use `cargo test --locked --test flow` for the daemon and applet integration suite.
- `cargo fmt --all -- --check` checks formatting. Run `cargo fmt --all` to apply it.
- `cargo clippy --locked --all-targets` lints the binary and tests.

For a local smoke test, set `XDG_RUNTIME_DIR` to the same private temporary directory in two terminals. Run `cargo run --locked -- uped` in one and `cargo run --locked -- state` or `cargo run --locked -- upe-tui` in the other.

## Style and Testing

Follow Rust 2024 and rustfmt defaults, with four-space indentation, `snake_case` for functions and modules, and `PascalCase` for types. Use behavior-based test names such as `deny_expiry_and_disconnect_remove_pending_requests`. Put TUI unit tests alongside the implementation and reuse the temporary runtime directory fixture for end-to-end request flows. No coverage threshold is configured.

Use dummy credentials in tests and screenshots. Preserve same-UID peer checks and keep secrets out of logs, state output, and history.

## Commits and Pull Requests

Git history is empty. Use short, imperative subjects such as `Handle expired pinentry requests`. In pull requests, explain the behavior change, list the checks run, and link a related issue when available. Include a screenshot for visible TUI changes.
