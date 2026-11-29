"""Exercise shell hooks and foreground prompts with real controlling PTYs."""
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time

UPE = Path(sys.argv[1]).resolve()
TIMEOUT = 4


class Terminal:
    def __init__(self, argv, env, *, rows=30, cols=110, ignore_signals=()):
        self.output = bytearray()
        self.pid, self.master = pty.fork()
        if self.pid == 0:
            for sig in ignore_signals:
                signal.signal(sig, signal.SIG_IGN)
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            os.execve(argv[0], argv, env)
        self.closed = False

    def send(self, data):
        os.write(self.master, data)

    def drain(self, wait=0.15):
        time.sleep(wait)
        while True:
            ready, _, _ = select.select([self.master], [], [], 0.02)
            if not ready:
                break
            try:
                chunk = os.read(self.master, 4096)
            except OSError as error:
                if error.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            self.output.extend(chunk)
        seen = bytes(self.output)
        self.output.clear()
        return seen

    def until(self, marker, timeout=TIMEOUT):
        deadline = time.monotonic() + timeout
        while marker not in self.output:
            ready, _, _ = select.select([self.master], [], [], max(0, deadline - time.monotonic()))
            if not ready:
                raise AssertionError((marker, bytes(self.output)))
            try:
                chunk = os.read(self.master, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                chunk = b""
            if not chunk:
                raise AssertionError((marker, bytes(self.output), "PTY closed"))
            self.output.extend(chunk)
        end = self.output.index(marker) + len(marker)
        seen = bytes(self.output[:end])
        del self.output[:end]
        return seen

    def finish(self, expected=0):
        deadline = time.monotonic() + TIMEOUT
        while True:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid == self.pid:
                self.closed = True
                assert os.waitstatus_to_exitcode(status) == expected, status
                return
            assert time.monotonic() < deadline, f"PTY process {self.pid} did not exit"
            time.sleep(.015)

    def close(self):
        os.close(self.master)
        if not self.closed:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(self.pid, 0)


class Fixture:
    def __init__(self, root):
        os.chmod(root, 0o700)
        self.root = root
        self.env = dict(os.environ, XDG_RUNTIME_DIR=str(root), XDG_CONFIG_HOME=str(root / "cfg"),
                        HOME=str(root), ZDOTDIR=str(root), TERM="xterm-256color",
                        HISTFILE="/dev/null", PS1="upe-test> ",
                        SSH_CONNECTION="192.0.2.1 1234 192.0.2.2 22")
        self.terminals = []
        self.children = []

    def spawn(self, *args):
        child = subprocess.Popen([UPE, *args], env=self.env, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.children.append(child)
        return child

    def run(self, *args, data=None):
        result = subprocess.run([UPE, *args], env=self.env, capture_output=True, input=data,
                                check=True, timeout=TIMEOUT)
        return result.stdout

    def state(self):
        return json.loads(self.run("state", "--json"))

    def wait(self, condition):
        deadline = time.monotonic() + TIMEOUT
        while not condition():
            assert time.monotonic() < deadline, "timed out waiting for daemon state"
            time.sleep(.015)

    def shell(self, name, *, setup=None, ssh=True, register=True, redirect_init=False,
              rows=30, ignore_signals=()):
        executable = shutil.which(name)
        if executable is None:
            print(f"skipping {name} PTYs because it is unavailable", file=sys.stderr)
            return None
        args = ["--norc", "--noprofile", "-i"] if name == "bash" else ["-f", "-i"]
        env = self.env.copy()
        if not ssh:
            env.pop("SSH_CONNECTION")
            env.pop("SSH_TTY", None)
        terminal = Terminal([executable, *args], env, rows=rows, ignore_signals=ignore_signals)
        self.terminals.append(terminal)
        terminal.until(b"upe-test> ")
        if setup is not None:
            terminal.send(setup + b"\r")
            terminal.until(b"upe-test> ")
        redir = " >/dev/null 2>&1" if redirect_init else ""
        terminal.send(f'eval "$("{UPE}" shell-init {name})"{redir}\r'.encode())
        initialization = terminal.until(b"upe-test> ")
        registry = self.root / "upe" / "ttys"
        assert bool(list(registry.glob(f"{terminal.pid}-*"))) == (ssh and register), (
            name, initialization
        )
        return terminal

    def close(self):
        for terminal in self.terminals:
            terminal.close()
        for child in reversed(self.children):
            if child.poll() is None:
                child.kill()
            child.wait(timeout=TIMEOUT)


def check_shells(fixture):
    setup = b"""trap 'printf "exit-%s\\n" kept' EXIT"""
    shells = {name: shell for name in ("bash", "zsh")
              if (shell := fixture.shell(name, setup=setup + (b"; setopt TRAPS_ASYNC" if name == "zsh" else b""))) is not None}
    if not shells:
        return
    registry = fixture.root / "upe" / "ttys"
    assert registry.stat().st_mode & 0o777 == 0o700
    assert len(list(registry.iterdir())) == len(shells)

    original_modes = [termios.tcgetattr(shell.master) for shell in shells.values()]
    request = fixture.spawn("ask", "first-dummy-password")
    for shell in shells.values():
        announcement = shell.until(b"first-dummy-password")
        assert b"upe: cli" in announcement and b"\x07" in announcement, announcement
        shell.until(b"n to deny")
    fixture.wait(lambda: fixture.state()["online_frontends"] == len(shells))
    next(iter(shells.values())).send(b"\r")
    next(iter(shells.values())).until(b"Password: ")
    next(iter(shells.values())).send(b"\x1b[200~not-a-real-password\x1b[201~\r")
    output, error = request.communicate(timeout=TIMEOUT)
    assert (request.returncode, output) == (0, b"not-a-real-password\n"), error
    assert fixture.state()["history"][0]["channel"] == "prompt"
    fixture.wait(lambda: fixture.state()["online_frontends"] == 0)
    for shell, mode in zip(shells.values(), original_modes):
        end = shell.until(b"\x1b[?1049l")
        assert b"not-a-real-password" not in end, end
        fixture.wait(lambda: termios.tcgetattr(shell.master) == mode)

    for name, shell in shells.items():
        command = b"printf 'restored-%s\\n' edit"
        shell.send(command[:16])
        shell.until(command[:16])
        prompt = f"while-editing-{name}"
        job = fixture.spawn("ask", "--kind", "confirm", prompt)
        for terminal in shells.values():
            terminal.until(prompt.encode())
            terminal.until(b"n to deny")
        shell.send(b"\x03")
        shell.until(b"\x1b[?1049l")
        if name == "zsh":
            shell.until(command[:16])
        shell.send(command[16:] + b"\r")
        shell.until(b"restored-edit")
        shell.until(b"upe-test> ")
        pending = next(item for item in fixture.state()["pending"] if item["prompt"] == prompt)
        fixture.run("answer", pending["id"], "--yes")
        assert job.wait(timeout=TIMEOUT) == 0
        for terminal in shells.values():
            if terminal is not shell:
                terminal.until(b"\x1b[?1049l")

    for name, shell in shells.items():
        shell.send(b"sh -c 'printf \"job-%s\\n\" active; sleep .65; printf \"job-%s\\n\" done'\r")
        shell.until(b"job-active")
        first_prompt = f"foreground-job-1-{name}"
        second_prompt = f"foreground-job-2-{name}"
        first_req = fixture.spawn("ask", "--kind", "confirm", first_prompt)
        fixture.wait(lambda: any(item["prompt"] == first_prompt for item in fixture.state()["pending"]))
        second_req = fixture.spawn("ask", "--kind", "confirm", second_prompt)
        shell.until(b"\x07")
        done_output = shell.until(b"job-done")
        assert first_prompt.encode() not in done_output
        assert second_prompt.encode() not in done_output
        for terminal in shells.values():
            terminal.until(first_prompt.encode())
            terminal.until(b"n to deny")
        shell.send(b"n")
        assert first_req.wait(timeout=TIMEOUT) != 0
        for terminal in shells.values():
            terminal.until(second_prompt.encode())
            terminal.until(b"n to deny")
        shell.send(b"\r")
        assert second_req.wait(timeout=TIMEOUT) == 0
        for terminal in shells.values():
            terminal.until(b"\x1b[?1049l")
        if name == "bash":
            shell.until(b"upe-test> ")
        fixture.wait(lambda: fixture.state()["online_frontends"] == 0)

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as requester:
        requester.settimeout(TIMEOUT)
        requester.connect(str(fixture.root / "upe" / "request.sock"))
        requester.sendall(json.dumps({
            "version": 1,
            "body": {"kind": "secret", "source": "sysagent", "title": "",
                     "prompt": "forwarded-secret-question", "description": "unannounced details",
                     "error": "", "context": {"ask_password": {
                         "pid": 4242, "unit": "dummy-\u202eforwarded.service",
                         "exe": "/dummy/requester\u001b[31m", "silent": True}}},
        }).encode() + b"\n")
        for shell in shells.values():
            shell.until(b"upe: sysagent")
            notice = shell.until(b"\x07")
            assert b"/dummy/requester" in notice, notice
            assert b"dummy-\\u{202e}forwarded.service" in notice, notice
            assert b"\x1b[31m" not in notice and b"unannounced details" not in notice, notice
            details = shell.until(b"forwarded-secret-question")
            assert b"requester PID 4242" in details and b"/dummy/requester[31m" in details, details
            shell.until(b"n to deny")
        next(iter(shells.values())).send(b"n")
        with requester.makefile("rb") as replies:
            assert json.loads(replies.readline())["body"]["outcome"]["status"] == "denied"
        for shell in shells.values():
            shell.until(b"\x1b[?1049l")

    for shell in shells.values():
        shell.send(b"exit\r")
        shell.until(b"exit-kept")
        shell.finish()
    assert list(registry.iterdir()) == []

    if (bottom_bash := fixture.shell("bash", rows=10)) is not None:
        bottom_bash.send(b"seq 1 20\r")
        bottom_bash.until(b"upe-test> ")
        bottom_bash.send(b"printf 'bot-%s\\n' edit")
        bottom_bash.until(b"edit")
        req = fixture.spawn("ask", "--kind", "confirm", "bottom-row-bash")
        bottom_bash.until(b"bottom-row-bash")
        bottom_bash.until(b"n to deny")
        bottom_bash.send(b"\x03")
        bottom_bash.until(b"\x1b[?1049l")
        bottom_bash.send(b"\x7f\x7f\x7f\x7fkept\r")
        bottom_bash.until(b"bot-kept")
        bottom_bash.until(b"upe-test> ")
        pending = next(item for item in fixture.state()["pending"] if item["prompt"] == "bottom-row-bash")
        fixture.run("deny", pending["id"])
        assert req.wait(timeout=TIMEOUT) != 0
        bottom_bash.send(b"exit\r")
        bottom_bash.finish()


def check_registration_safety(fixture):
    registry = fixture.root / "upe" / "ttys"
    unchanged = fixture.root / "outside"
    unchanged.write_text("keep")
    for name in ("bash", "zsh"):
        local = fixture.shell(name, ssh=False)
        if local is None:
            continue
        local.send(b"exit\r")
        local.finish()

        configured = fixture.shell(
            name, setup=b"""trap 'printf "user-%s\\n" usr1' USR1""", register=False
        )
        configured.send(b"kill -USR1 $$\r")
        configured.until(b"user-usr1")
        configured.send(b"exit\r")
        configured.finish()

        shell = fixture.shell(name, redirect_init=(name == "bash"))
        registration, = registry.glob(f"{shell.pid}-*")
        stale = registry / f"{shell.pid}-0"
        stale.write_bytes(registration.read_bytes())
        stale.chmod(0o600)
        try:
            fixture.run("signal-ttys")
            assert not stale.exists()
            shell.until(b"\x07")
            fixture.wait(lambda: fixture.state()["online_frontends"] == 0)
        finally:
            stale.unlink(missing_ok=True)

        shell.send(b"builtin trap - USR1\r")
        shell.until(b"upe-test> ")
        fixture.run("signal-ttys")
        fixture.wait(lambda: not registration.exists())
        fixture.run("signal-ttys")
        shell.send(b"printf 'kept-%s\\n' alive\r")
        shell.until(b"kept-alive")
        shell.until(b"upe-test> ")

        registration.symlink_to(unchanged)
        fixture.run("signal-ttys")
        assert unchanged.read_text() == "keep"
        assert not registration.is_symlink()
        shell.send(b"exit\r")
        shell.finish()

    if shutil.which("zsh"):
        fn_zsh = fixture.shell("zsh", setup=b"""TRAPUSR1() { printf 'fn-%s\\n' usr1; }""", register=False)
        fn_zsh.send(b"kill -USR1 $$\r")
        fn_zsh.until(b"fn-usr1")
        fn_zsh.send(b"exit\r")
        fn_zsh.finish()

        # Default NO_TRAPS_ASYNC Zsh defers prompt until foreground job finishes.
        no_async_zsh = fixture.shell("zsh", setup=b"setopt NO_TRAPS_ASYNC")
        no_async_zsh.send(b"sh -c 'printf \"zjob-%s\\n\" active; sleep .5; printf \"zjob-%s\\n\" done'\r")
        no_async_zsh.until(b"zjob-active")
        req = fixture.spawn("ask", "--kind", "confirm", "zsh-no-async-fg")
        no_async_zsh.until(b"\x07")
        assert b"zsh-no-async-fg" not in no_async_zsh.until(b"zjob-done")
        no_async_zsh.until(b"zsh-no-async-fg")
        no_async_zsh.until(b"n to deny")
        no_async_zsh.send(b"n")
        assert req.wait(timeout=TIMEOUT) != 0
        no_async_zsh.until(b"\x1b[?1049l")
        no_async_zsh.send(b"exit\r")
        no_async_zsh.finish()

    signal_script = UPE.parent.parent.parent / "scripts" / "upe-signal"
    if not signal_script.exists():
        signal_script = Path(__file__).resolve().parent.parent / "scripts" / "upe-signal"
    if (script_shell := fixture.shell("bash")) is not None:
        script_env = dict(fixture.env, PATH=f"{UPE.parent}:{fixture.env['PATH']}", UPE_SOURCE="cli",
                          UPE_REQUESTER_EXE="/dummy/signal-script")
        subprocess.run([str(signal_script)], env=script_env, check=True, timeout=TIMEOUT)
        notice = script_shell.until(b"\x07")
        assert b"upe: cli /dummy/signal-script" in notice, notice
        script_shell.send(b"exit\r")
        script_shell.finish()

    if shutil.which("bash"):
        # Replacing USR1 after registration must unregister cleanly without running prompt.
        replaced = fixture.shell("bash")
        reg, = registry.glob(f"{replaced.pid}-*")
        replaced.send(b"""trap 'printf "replaced-%s\\n" usr1' USR1\r""")
        replaced.until(b"upe-test> ")
        fixture.run("signal-ttys")
        fixture.wait(lambda: not reg.exists())
        replaced.send(b"kill -USR1 $$\r")
        replaced.until(b"replaced-usr1")
        replaced.send(b"exit\r")
        replaced.finish()

        # Removing URG directly must be detected before signaling or writing.
        no_urg = fixture.shell("bash")
        reg, = registry.glob(f"{no_urg.pid}-*")
        no_urg.send(b"builtin trap - URG\r")
        no_urg.until(b"upe-test> ")
        fixture.run("signal-ttys")
        assert not reg.exists()
        assert b"\x07" not in no_urg.drain(0.1)
        no_urg.send(b"exit\r")
        no_urg.finish()

        # Inherited SIG_IGN on SIGURG must fail check cleanly without dangling traps.
        ign_urg = fixture.shell("bash", register=False, ignore_signals=(signal.SIGURG,))
        ign_urg.send(b"""printf 'traps:[%s]\\n' "$(builtin trap -p)"\r""")
        ign_urg.until(b"traps:[trap -- '' SIGURG]")
        ign_urg.send(b"exit\r")
        ign_urg.finish()

        # Preexisting WINCH handler must be preserved and run on idle wake.
        custom_winch = fixture.shell("bash", setup=b"""trap 'printf "winch-%s\\n" kept' WINCH""")
        req = fixture.spawn("ask", "--kind", "confirm", "custom-winch-prompt")
        custom_winch.until(b"custom-winch-prompt")
        custom_winch.until(b"n to deny")
        custom_winch.send(b"n")
        assert req.wait(timeout=TIMEOUT) != 0
        custom_winch.until(b"\x1b[?1049l")
        custom_winch.until(b"winch-kept")
        custom_winch.send(b"exit\r")
        custom_winch.finish()

        # Pre-existing EXIT trap + trap - USR1 + re-init must not recurse on exit.
        reinit = fixture.shell("bash", setup=b"""trap 'printf "exit-%s\\n" restored' EXIT""")
        reg, = registry.glob(f"{reinit.pid}-*")
        reinit.send(b"builtin trap - USR1\r")
        reinit.until(b"upe-test> ")
        fixture.run("signal-ttys")
        fixture.wait(lambda: not reg.exists())
        reinit.send(f'eval "$("{UPE}" shell-init bash)"\r'.encode())
        reinit.until(b"upe-test> ")
        assert list(registry.glob(f"{reinit.pid}-*"))
        reinit.send(b"exit\r")
        reinit.until(b"exit-restored")
        reinit.finish()
        assert not list(registry.glob(f"{reinit.pid}-*"))

        # Explicitly ignored WINCH is preserved and defers idle prompt until next input.
        ign_winch = fixture.shell("bash", setup=b"""trap '' WINCH""")
        req = fixture.spawn("ask", "--kind", "confirm", "deferred-winch-prompt")
        ign_winch.until(b"\x07")
        assert b"n to deny" not in ign_winch.drain(0.3)
        ign_winch.send(b"true\r")
        ign_winch.until(b"deferred-winch-prompt")
        ign_winch.until(b"n to deny")
        ign_winch.send(b"\r")
        assert req.wait(timeout=TIMEOUT) == 0
        ign_winch.until(b"\x1b[?1049l")
        ign_winch.send(b"exit\r")
        ign_winch.finish()


def check_direct_prompt(fixture, daemon):
    if (bg := shutil.which("bash")):
        bg_shell = Terminal([bg, "--norc", "--noprofile", "-i"], fixture.env)
        fixture.terminals.append(bg_shell)
        bg_shell.until(b"upe-test> ")
        bg_shell.send(f'set -m; "{UPE}" prompt --tty & wait\r'.encode())
        bg_shell.until(b"foreground controlling terminal")
        bg_shell.until(b"upe-test> ")
        bg_shell.send(b"exit\r")
        bg_shell.finish()

    # Large prompt metadata (>12 KiB) must write reliably on an O_NONBLOCK PTY.
    big_title = "T" * 4000
    big_desc = "D" * 4000
    big_prompt = "P" * 4000
    big_req = fixture.spawn("ask", "--kind", "confirm", "--title", big_title,
                            "--description", big_desc, big_prompt)
    fixture.wait(lambda: any(item["prompt"] == big_prompt for item in fixture.state()["pending"]))
    big_term = Terminal([str(UPE), "prompt", "--tty"], fixture.env)
    fixture.terminals.append(big_term)
    big_term.until(b"P" * 200)
    big_term.until(b"n to deny")
    big_term.send(b"\r")
    assert big_req.wait(timeout=TIMEOUT) == 0
    big_term.until(b"\x1b[?1049l")
    big_term.finish()

    with tempfile.TemporaryDirectory(prefix="upe-ssh-deny-") as deny_tmp:
        deny_root = Path(deny_tmp)
        os.chmod(deny_root, 0o700)
        cfg_dir = deny_root / "cfg" / "upe"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "config.toml").write_text('[frontend]\ndeny_cgroups = ["*"]\n')
        deny_env = dict(fixture.env, XDG_RUNTIME_DIR=str(deny_root), XDG_CONFIG_HOME=str(deny_root / "cfg"))
        deny_daemon = subprocess.Popen([UPE, "uped"], env=deny_env, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            fixture.wait(lambda: (deny_root / "upe" / "frontend.sock").exists())
            denied_term = Terminal([str(UPE), "prompt", "--tty"], deny_env)
            denied_term.until(b"frontend cgroup is not allowed")
            denied_term.finish(expected=1)
            denied_term.close()
        finally:
            deny_daemon.kill()
            deny_daemon.wait(timeout=TIMEOUT)

    request = fixture.spawn("ask", "draft-that-will-expire")
    fixture.wait(lambda: any(item["prompt"] == "draft-that-will-expire"
                             for item in fixture.state()["pending"]))
    next_request = fixture.spawn("ask", "--kind", "confirm", "next-needs-fresh-input")
    fixture.wait(lambda: len(fixture.state()["pending"]) == 2)
    first, second = fixture.state()["pending"]
    terminal = Terminal([str(UPE)], fixture.env)
    fixture.terminals.append(terminal)
    terminal.until(b"draft-that-will-expire")
    terminal.until(b"n to deny")
    terminal.send(b"\r")
    terminal.until(b"Password: ")
    terminal.send(b"uncommitted-test-draft")
    os.kill(terminal.pid, signal.SIGSTOP)
    _, stopped = os.waitpid(terminal.pid, os.WUNTRACED)
    assert os.WIFSTOPPED(stopped)
    fixture.run("answer", first["id"], data=b"other-frontend-dummy")
    terminal.send(b"\r" * 12)
    os.kill(terminal.pid, signal.SIGCONT)
    seen = terminal.until(b"next-needs-fresh-input")
    assert b"uncommitted-test-draft" not in seen
    terminal.until(b"n to deny")
    assert {request["id"] for request in fixture.state()["pending"]} == {second["id"]}
    terminal.send(b"\x1b")
    terminal.finish()
    assert fixture.state()["pending"][0]["id"] == second["id"]
    assert request.communicate(timeout=TIMEOUT)[0] == b"other-frontend-dummy\n"

    terminal = Terminal([str(UPE), "prompt", "--tty"], fixture.env)
    fixture.terminals.append(terminal)
    terminal.until(b"n to deny")
    assert not termios.tcgetattr(terminal.master)[3] & termios.ECHO
    os.kill(terminal.pid, signal.SIGTERM)
    terminal.until(b"\x1b[?1049l")
    terminal.finish()
    assert termios.tcgetattr(terminal.master)[3] & termios.ECHO
    assert fixture.state()["pending"][0]["id"] == second["id"]
    fixture.run("deny", second["id"])
    assert next_request.wait(timeout=TIMEOUT) != 0

    for ending in ("expire", "daemon-disconnect"):
        children = ["ask", "--kind", "confirm"]
        if ending == "expire":
            children += ["--timeout", "1"]
        requester = fixture.spawn(*children, ending)
        fixture.wait(lambda: fixture.state()["pending"])
        terminal = Terminal([str(UPE), "prompt", "--tty"], fixture.env)
        fixture.terminals.append(terminal)
        terminal.until(b"n to deny")
        if ending == "daemon-disconnect":
            daemon.kill()
            daemon.wait(timeout=TIMEOUT)
        terminal.until(b"\x1b[?1049l")
        terminal.finish(expected=1 if ending == "daemon-disconnect" else 0)
        assert termios.tcgetattr(terminal.master)[3] & termios.ECHO
        assert requester.wait(timeout=TIMEOUT) != 0


with tempfile.TemporaryDirectory(prefix="upe-ssh-pty-") as tmp:
    fixture = Fixture(Path(tmp))
    try:
        daemon = fixture.spawn("uped")
        fixture.wait(lambda: (fixture.root / "upe" / "frontend.sock").exists())
        check_shells(fixture)
        check_registration_safety(fixture)
        check_direct_prompt(fixture, daemon)
    finally:
        fixture.close()
