# upe

English | [简体中文](README.zh-cn.md)

`upe` routes GnuPG pinentry, SSH/sudo/Git askpass, polkit, and systemd password prompts to a per-user daemon (`uped`). You can answer prompts directly in a foreground controlling terminal via `upe` (or `upe prompt`), have them pop up automatically at your shell prompt over SSH via shell hooks, or review, confirm, and enter secrets in `upe-tui` locally or over SSH. `uped` broadcasts every request to all online frontends and concurrently launches any configured external pinentry or approval commands.

## Installation

### Fedora RPM

Copy the RPM to a Fedora x86_64 host, install it from its directory, and enable the user socket as a regular user:

```sh
sudo dnf install ./upe-0.1.0-1.fc44.x86_64.rpm
systemctl --user daemon-reload
systemctl --user enable --now uped.socket
upe state
```

The RPM installs the binaries into `/usr/bin` and the default signal script into `/usr/libexec/upe/upe-signal`. For GnuPG, SSH, sudo, or Git integration, point them to `/usr/bin/upe-pinentry` and `/usr/bin/upe-askpass`.

### From Source

Build on Linux with Rust 1.89 or newer and install into your user directory:

```sh
cargo build --release --locked
install -Dm755 target/release/upe ~/.local/bin/upe
for applet in uped upe-tui upe-pinentry upe-askpass upe-polkit-agent upe-ask-password-agent; do
    ln -s upe ~/.local/bin/"$applet"
done
install -Dm644 systemd/uped.socket ~/.config/systemd/user/uped.socket
install -Dm644 systemd/uped.service ~/.config/systemd/user/uped.service
install -Dm644 systemd/upe-polkit-agent.service ~/.config/systemd/user/upe-polkit-agent.service
systemctl --user daemon-reload
systemctl --user enable --now uped.socket
```

The GTK 4 frontend `upe-gui` is a separate binary excluded from the build above; see the [GUI (`upe-gui`)](#gui-upe-gui) section if you want to build it.

Add `~/.local/bin` to `PATH` for both local and SSH sessions, or use absolute paths directly. Sockets live under `$XDG_RUNTIME_DIR/upe/` (falling back to `/run/user/<UID>/upe/` if `XDG_RUNTIME_DIR` is unset). Without a systemd user session, set `XDG_RUNTIME_DIR` to a private temporary directory owned by your user and run `upe uped` in the foreground.

## Quick Start

Open `upe-tui` in one terminal, or connect over SSH with `ssh -t host ~/.local/bin/upe-tui`. In another terminal on the same host, submit test requests:

```sh
upe ask --kind confirm 'Allow this test request?'
upe ask 'Enter a test string'
```

Use arrow keys to select a request. Press `Enter` on a secret request to open the masked input box, or `Enter` / `y` on confirmation and message requests to approve. Press `n` or `d` to deny, `h` to view the last 100 outcomes, and `q` to quit. A terminal BEL is emitted when a new prompt arrives. Scroll details with `Page Up` and `Page Down`. The bottom bar shows the count of other online frontends.

Running `upe` with no arguments defaults to `upe prompt`: it walks through pending requests in the foreground controlling terminal (requiring a PTY; if none is allocated, it suggests `ssh -t`). Passing `--tty` (`upe prompt --tty`) restores the previous terminal screen on exit. During a prompt, press `Enter` to enter a masked secret or approve, `n` to deny, or `Esc` / `Ctrl-C` to skip while leaving the request pending. If the request is resolved elsewhere or expires, any uncommitted input draft is immediately zeroized and `upe` exits or moves to the next request.

```sh
upe list
upe list --json
upe answer ID --yes
printf '%s\n' 'test-string' | upe answer ID
upe deny ID
upe state --json
```

`ID` accepts a full UUID or a unique hex prefix of at least 4 characters. `upe answer` reads stdin until EOF and strips one trailing LF or CRLF. `upe ask` prints the secret followed by a newline to stdout on success, while confirm/message requests report their outcome purely via exit status. Request deadlines take the minimum of `upe ask --timeout SECONDS` (or the source protocol's deadline) and the daemon cap (1800s by default, configurable in `[daemon]`, via `UPE_MAX_PENDING_SECS`, or `uped --max-pending-secs`). The first valid answer or explicit denial wins. `online_frontends` in `upe state --json` reports the number of active frontend subscriptions.

## Integrations

In `~/.gnupg/gpg-agent.conf`, set `pinentry-program /home/YOU/.local/bin/upe-pinentry` (using your absolute path), then run `gpgconf --reload gpg-agent`. Pinentry supports passphrases, confirmations, messages, and repeated entry for new passphrases.

```sh
export SSH_ASKPASS="$HOME/.local/bin/upe-askpass"
export SSH_ASKPASS_REQUIRE=force
export SUDO_ASKPASS="$HOME/.local/bin/upe-askpass"  # sudo -A
export GIT_ASKPASS="$HOME/.local/bin/upe-askpass"
```

Confirmations for `ssh-add -c` are initiated by `ssh-agent`. Askpass secrets must be single-line and at most 1022 bytes. The environment running `ssh-agent` also needs the `SSH_ASKPASS` variables above.

### Foreground SSH Prompts

In interactive SSH sessions, shell hooks can automatically pop up `upe prompt --tty` in the foreground when returning to the prompt, without keeping `upe-tui` open:

```sh
# ~/.bashrc
[[ -n ${SSH_CONNECTION-} ]] && eval "$(upe shell-init bash)"

# ~/.zshrc
[[ -n ${SSH_CONNECTION-} ]] && eval "$(upe shell-init zsh)"
```

Hooks activate only in interactive shells when `SSH_CONNECTION` is set. They register the shell PID, start time, controlling TTY device, and `SSH_CONNECTION` in the private `0700` directory `$XDG_RUNTIME_DIR/upe/ttys/`, and unregister automatically on exit (preserving any existing `EXIT` trap or `zshexit` hook). If a `USR1` (or `URG` in bash) handler already exists at startup, initialization skips installation with a notice.

When a new request arrives, `upe signal-ttys` verifies the process start time and TTY device, writes a control-character-escaped `upe: <source> <requester>` notice and BEL (`\x07`) to the controlling TTY, and sends a signal:

- **Zsh**: Sends `SIGUSR1`. When idle in ZLE, it triggers `zle -I` and `zle reset-prompt` to run the prompt and redraw the prompt and edit buffer; if a foreground job is running, it defers until `precmd` after the job finishes.
- **Bash (including Bash 5.3)**: Bash 5.3's Readline marks `SIGUSR1` as caught in kernel `SigCgt` even without a user `USR1` trap (which would terminate the process under default handling if no shell trap is set) and defers signal handling while idle. Therefore, the bash hook wakes via harmless `SIGURG` and verifies that the `USR1` trap still belongs to `upe` (safely unregistering without killing the shell if the `USR1` trap is removed or replaced). If no `WINCH` trap is set, initialization installs a no-op `trap ':' WINCH` so `upe signal-ttys` can send a targeted `SIGWINCH` after the notification signal to wake Readline when Bash is idle, while `--tty` uses the alternate screen to preserve the prompt and partially typed command buffer. Any existing `WINCH` handler is preserved; if `WINCH` is explicitly ignored (`trap '' WINCH`), idle popups are deferred until the next keypress or command return.

### polkit (Niri or Other Graphical Sessions)

`upe-polkit-agent` registers with polkit on the system bus for the user's local graphical session and forwards PAM conversations to `uped`. If polkit provides the current user's identity, the agent prefers it; otherwise it uses the first resolvable Unix user identity. Each input round displays the authenticating user, action, and PAM prompt, and is handled as a secret. `polkit` must be installed on the system. The agent prefers connecting to `/run/polkit/agent-helper.socket` and also supports the distro's setuid helper.

In Niri, use `niri-session` or a graphical session started by a display manager. Disable any existing polkit agent in that session, including Niri `spawn-at-startup`, desktop shell built-in agents, and similar user units—polkit only accepts one agent per session. Run the following from a terminal inside the graphical session:

```sh
systemctl --user import-environment XDG_SESSION_ID WAYLAND_DISPLAY
systemctl --user enable --now upe-polkit-agent.service
systemctl --user status upe-polkit-agent.service
```

`XDG_SESSION_ID` should be the current local graphical session ID shown by `loginctl`. If your session launcher does not pass both variables to the systemd user manager on login, import them from within the graphical session and restart the unit. Before launching `niri-session`, you can also import `XDG_SESSION_ID` first and let Niri import `WAYLAND_DISPLAY` on startup; see [Niri's Getting Started docs](https://github.com/niri-wm/niri/wiki/Getting-Started).

Check registration failures with `journalctl --user -u upe-polkit-agent.service -b`. Actions already permitted by polkit rules will not trigger an authentication prompt. Because the requesting process PID is not a separate field in `BeginAuthentication`, kernel process info in the list points to `upe-polkit-agent`; use the action ID and polkit details to identify the request.

### systemd Ask-Password Agents

systemd 257+ supports user-level password requests. The RPM installs the user unit; when installing from source, copy the user unit first:

```sh
install -Dm644 systemd/upe-ask-password-agent.service ~/.config/systemd/user/upe-ask-password-agent.service
systemctl --user daemon-reload
systemctl --user enable --now upe-ask-password-agent.service
systemd-ask-password --user --no-tty --timeout=30 'Enter user test string'
```

`upe-ask-password-agent` watches `$XDG_RUNTIME_DIR/systemd/ask-password/` and forwards requests to `uped` as `ask-password`. Upon reply or denial, the agent returns the result via the requester's Unix datagram socket. If the request is withdrawn, the requester exits, or the monotonic deadline expires, the agent cancels the pending request. UPE always treats replies as secrets, and the TUI hides input length for requests marked `Silent`.

System-level requests are handled by the separate `upe-sysagent.service`. After installing the RPM, an administrator can explicitly enable it on hosts that need system password forwarding, provided the seat user has enabled `uped.socket`:

```sh
sudo systemctl enable --now upe-sysagent.service
sudo systemd-ask-password --system --no-tty --timeout=30 'Enter system test string'
```

The system agent only accepts root-owned request files and reply sockets under `/run/systemd/ask-password/`. It spawns a privilege-dropped child process for the active local non-root logind session on `seat0` to connect to `/run/user/<UID>/upe/request.sock` as that user. Replies are still sent by the system agent after re-verifying that the same session remains active. When no eligible session is active, native agents can handle the request. Because system prompts may be triggered by privileged services, verify the requester and prompt before approving, and use throwaway strings when testing.

When installing the system agent from source, place `upe` and `upe-sysagent` in a system-protected directory. The repository's unit defaults to `/usr/bin/upe-sysagent`—adjust it to match your install path, install the unit into `/etc/systemd/system/`, run `sudo systemctl daemon-reload`, and enable it explicitly.

## Broadcast, Serves, and Hooks

The config file lives at `XDG_CONFIG_HOME/upe/config.toml` (default `~/.config/upe/config.toml`). `uped` reads it on startup; reload changes with `systemctl --user restart uped.service`.

```toml
[daemon]
max_pending_secs = 1800

[frontend]
allow_cgroups = ["session-*.scope", "app-*.scope"]
deny_cgroups = ["*agent*"]

[serve.gui]
mode = "pinentry"
command = ["/usr/bin/pinentry-qt"]

[hook]
on_request = ["sh", "-c", 'notify-send "upe · $UPE_SOURCE" "$UPE_ORIGIN_EXE ($UPE_ORIGIN_UNIT)"']
timeout_secs = 5
```

Each new request is sent to all online frontends and queues one launch per configured serve. Up to 4 worker threads spawn serve processes in parallel; `uped` waits until it owns the child's process group before executing the configured command. Frontends that connect later immediately receive all pending requests. Once any channel returns a valid answer or explicit denial, other frontends remove the request, and `uped` sends `SIGTERM` to the corresponding serve process groups followed by `SIGKILL` 250 ms later for any remaining processes. Process groups are also cleaned up on expiry, requester disconnect, or daemon shutdown.

- `pinentry`: Sends password, confirmation, or message prompts to an external pinentry program via Assuan. If escaped fields exceed the Assuan line length limit, the full prompt remains visible in other channels.
- `exec`: Receives one line of request JSON on stdin and decides by exiting `0` with a verdict on stdout: `approve` on the first line (followed by the secret on the next line for secret requests, stripping one trailing LF or CRLF), or a single line `deny` for explicit denial. Non-zero exits, signals, spawn failures, or malformed output leave the request pending for other channels. Examples:

  ```sh
  # Confirmation request
  if confirm-somehow; then echo approve; else echo deny; fi
  # Secret request
  pass=$(fuzzel --dmenu --password) || exit 1   # Cancel exits without deciding
  printf 'approve\n%s\n' "$pass"
  ```

Serves inherit `uped`'s environment and can add variables via their `env` table (e.g., `env = { WAYLAND_DISPLAY = "wayland-1" }`). Both serves and hooks receive `UPE_ID`, `UPE_KIND`, `UPE_SOURCE`, `UPE_PROMPT`, `UPE_DESC`, `UPE_ORIGIN_EXE`, `UPE_ORIGIN_UNIT`, `UPE_REQUESTER_EXE`, `UPE_REQUESTER_UNIT`, and `UPE_POLKIT_ACTION` (for agent-forwarded systemd password requests, `UPE_REQUESTER_*` reflects the original requester rather than the agent). NUL bytes in environment variables are replaced with the Unicode replacement character.

If `[hook]` is omitted from the config, `uped` runs the default signal hook: when running as `/usr/bin/upe` and `/usr/libexec/upe/upe-signal` exists (provided in the repo at `scripts/upe-signal`), it executes that script; otherwise it invokes `signal-ttys` on the current executable (`upe signal-ttys`). If you customize `[hook].on_request` and still want to notify registered SSH terminals, call `upe signal-ttys` in your script (e.g., before `notify-send` or `ntfy`). `[hook].on_request` launches notification scripts asynchronously with stdin/stdout/stderr attached to `/dev/null`. It runs independently of approval, and its exit status is only used to log failures. The timeout (default 5s) covers both queueing and execution; process groups are cleaned up on timeout or `uped` exit. Up to 16 hooks can be in flight simultaneously (excess hooks are skipped and logged). Logs are written asynchronously via a bounded queue of 32 entries, dropping new messages when full.

When migrating from older configs, remove `[[route]]` and serve `when` fields, and move `notify` serve commands into `[hook].on_request`.

## GUI (`upe-gui`)

`upe-gui` is an optional GTK 4 frontend, built as a standalone executable separate from the `upe` multicall binary (no symlinks). It provides two pages:

- **List page** (`upe-gui` or `upe-gui list`): A graphical counterpart to `upe-tui`. The left pane lists pending requests with countdowns; the right pane displays the selected request card with source/kind, title, description, error banner, requester executable/unit/PID, polkit action, and keygrip; expanding "More details" shows cgroup, launcher, environment hints, and polkit details. Secret requests provide a password entry (`Esc` denies, `Enter` submits/approves). The header switches between Pending and History and shows the online frontend count (including this window). It subscribes to `frontend.sock` and is subject to the same `[frontend]` cgroup admission rules as `upe-tui`, recording answers under the `gui` channel in history and audit logs. When `uped` is not running, it shows a "Waiting for uped" page and retries every 2 seconds. If a request is resolved elsewhere while typing, the draft is discarded with a notice without auto-selecting another request. Application ID is `upe.Gui` (single-instance).
- **Approval popup** (`upe-gui prompt`): Launched on demand by `uped`'s `exec` serve, one process per request.

### Building and Installing

Requires development headers for GTK 4 (>= 4.20), `gtk4-layer-shell`, and `gettext` (Fedora: `gtk4-devel`, `gtk4-layer-shell-devel`, `gettext`). Root workspace `cargo build` and `cargo test` exclude `upe-gui` by default and do not require GTK. `build.rs` compiles `po/*.po` with `msgfmt` and fails if `msgfmt` is missing.

```sh
UPE_GUI_LOCALEDIR=$HOME/.local/share/locale cargo build --release --locked -p upe-gui
install -Dm755 target/release/upe-gui ~/.local/bin/upe-gui
install -Dm644 crates/upe-gui/data/upe.Gui.desktop ~/.local/share/applications/upe.Gui.desktop
install -d ~/.local/share/locale/zh_CN/LC_MESSAGES
msgfmt -o ~/.local/share/locale/zh_CN/LC_MESSAGES/upe-gui.mo crates/upe-gui/po/zh_CN.po
```

Debug builds read translations from `$OUT_DIR/locale`. Release builds read the compile-time `UPE_GUI_LOCALEDIR` (default `/usr/share/locale`), so the installed translation path must match (`<prefix>/share/locale/zh_CN/LC_MESSAGES/upe-gui.mo`). System-wide installs can omit `UPE_GUI_LOCALEDIR` and install into `/usr/share/locale`. The RPM includes a `upe-gui` subpackage with the binary, desktop entry, and translation catalogs.

### Approval Popup

Add an `exec` serve to `config.toml`:

```toml
[serve.gui]
mode = "exec"
command = ["/usr/bin/upe-gui", "prompt"]
# env = { WAYLAND_DISPLAY = "wayland-1" }
```

`upe-gui prompt` reads one line of request JSON from stdin (up to 1 MiB) and follows the `exec` protocol:

- **Approve**: Prints `approve` (followed by the secret on the next line for secret requests), closes stdout immediately, and exits `0`.
- **Deny**: Clicking Deny or pressing `Esc` prints `deny` and exits `0` (equivalent to pinentry cancel).
- **Step aside**: Clicking the top-right `×`, closing the window, timing out, receiving invalid stdin, or failing to connect to a graphical display (e.g., SSH-only login) prints no verdict and exits `1`, leaving the request pending for the list page, `upe-tui`, SSH terminals, etc.

When another channel answers first, `uped` sends `SIGTERM` and closes the pipe; the popup also exits on stdout hangup, so it closes even when started indirectly via a launcher. Because `uped` spawns commands with its own environment, `WAYLAND_DISPLAY` must be available to `uped` (via `systemctl --user import-environment WAYLAND_DISPLAY` in your compositor startup, or via the serve `env` table). You can also launch the popup in the systemd user instance with `systemd-run --pipe`, which uses the session-imported environment while passing through stdin, stdout, and exit status:

```toml
command = ["systemd-run", "--user", "--pipe", "--quiet", "--collect", "/usr/bin/upe-gui", "prompt"]
```

On compositors supporting `wlr-layer-shell`, the popup appears as an overlay layer anchored to all edges with exclusive keyboard focus, namespace `upe-popup`, a dimmed background, and a centered card. On X11, GNOME, or other environments without layer-shell, it falls back to a normal window (application ID `upe.Popup`). Input is ignored for ~450 ms after the popup appears to prevent accidental responses from keystrokes intended for other windows. Requests marked `Silent=` by systemd hide input length. Passwords are read directly from `GtkPasswordEntry`'s secure buffer into a zeroizing buffer and cleared after use.

In Niri, you can match the overlay layer by namespace:

```kdl
layer-rule {
    match namespace="^upe-popup$"
    // Optional: compositor-side effects for the overlay
}
```

### Theme and Language

The theme uses Catppuccin (Latte for light, Mocha for dark), following the desktop color scheme (`xdg-desktop-portal` or `GtkSettings`). The built-in stylesheet is `crates/upe-gui/data/style.css`. `$XDG_CONFIG_HOME/upe/gtk.css` (default `~/.config/upe/gtk.css`) is loaded at user priority and can override CSS custom properties (handy with `matugen` or `pywal`):

```css
:root { --accent: #f5c2e7; --accent-2: #89dceb; }
```

Available variables include `--accent`, `--accent-2`, and Catppuccin palette names such as `--base`, `--mantle`, `--crust`, `--text`, `--surface0`, `--mauve`, and `--blue`.

UI language follows `LANG`, `LC_MESSAGES`, and `LANGUAGE`, supporting `zh_CN` and `C` (English) under gettext domain `upe-gui`.

### Shortcuts

List page: `Ctrl+1` Pending, `Ctrl+2` History, `Ctrl+W` or `Ctrl+Q` close, `Esc` deny, `Enter` submit/approve. Popup: `Enter` approve, `Esc` deny (on message-only requests with an OK button, `Esc` acts as OK), top-right `×` closes the popup without deciding.

## Frontend Admission

Sockets verify UID via kernel peer credentials. When `allow_cgroups` is configured, frontends must match at least one allow pattern, and `deny_cgroups` takes precedence over the allow list. Globs starting with `/` match the full cgroup path; other globs match any single path component. Processes at the root of their cgroup namespace (path `/`) have no components and are matched against the full path, so `deny_cgroups = ["*"]` denies them as well. Matching uses the kernel-reported cgroup of the connecting process and applies to `upe-tui`, `list`, `state`, `answer`, `deny`, and `cache clear`. Same-UID processes may still be able to move themselves into an allowed scope; running an agent in a sandbox without access to `$XDG_RUNTIME_DIR/upe/` prevents it from reaching the frontend socket directly.

Executable, caller, and cgroup metadata in request details come from the kernel and `procfs` to help verify prompt origin. In-memory history only records ID, kind, source, outcome, and channel; configuring `[daemon].audit_log` enables an optional minimal JSONL audit log.

## Password Cache and Audit Log

The password cache is disabled by default. When `[[cache]]` rules are configured in `config.toml`, `uped` matches `secret` requests against rules in order on first match (`confirm` and `message` requests are never cached). Cache hits return before dispatching to serves, frontends, or `[hook]`, and record `channel = "cache"` in history and audit logs. Running `upe cache clear` (subject to the same UID and frontend cgroup admission checks) immediately wipes the cache.

```toml
[daemon]
max_pending_secs = 1800
audit_log = "~/.local/state/upe/audit.jsonl"

[[cache]]
match = { source = "pinentry" }
key = ["source", "gpg.keygrip"]
ttl_secs = 600
max_uses = 20
```

- **Rules and Key Isolation**: `match` supports `source`, `kind`, `polkit_action`, and `unit` (the latter two support globs). Rules are isolated from one another; if any `key` field is missing or invalid, caching is skipped. GnuPG pinentry must explicitly send `OPTION allow-external-password-cache`, only accepts 40-hex-digit keygrips prefixed with `n/` or `s/` from `SETKEYINFO` (case-normalized, keeping `n/` vs `s/` and source distinct), and skips both prompts of a `SETREPEAT` transaction. `polkit` additionally isolates by authenticating identity (`title`) and exact PAM prompt. Generic rules isolate by kernel-observed requester executable, direct caller, and source.
- **Invalidation and Lifecycle**: Protocol error prompts (such as pinentry `SETERROR` or polkit error messages) immediately wipe matching cache entries and bypass cache hits for that request. Entries are actively wiped by a background timer upon `ttl_secs` expiry, and immediately zeroized when `max_uses` is exhausted or `upe cache clear` is run. Secrets are only cached after the reply is successfully written back to the requester, and re-insertion is blocked during clear, retry, or daemon shutdown.
- **Locked Memory and Dump Protection**: When caching is enabled, `uped` sets `PR_SET_DUMPABLE=0` and stores cached secrets in a dedicated pre-allocated, page-aligned anonymous `mmap` arena (up to 64 entries × 8 KiB = 512 KiB) marked `MADV_DONTDUMP` and `MADV_DONTFORK` and locked with `mlock`; entries are volatile-zeroized before invalidation, clear, exit, and `munlock`. `systemd/uped.service` sets `LimitMEMLOCK=1M` and `LimitCORE=0`. If locked memory initialization fails (e.g., `RLIMIT_MEMLOCK` is too low), `uped` logs a secret-free diagnostic and disables caching without falling back to unlocked memory, leaving normal request routing unaffected.
- **Optional Audit Log**: No file is written unless `[daemon].audit_log` is configured. `~/` expands `$HOME` (must be an absolute path or `~/...` and must not point to a symlink). Each completed request records only four fields: `id`, `source`, `result`, and `channel` (never secrets, prompts, or sensitive context), written asynchronously via a bounded channel by a dedicated thread and flushed on exit without blocking `uped`'s event loop.
