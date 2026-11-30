use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Daemon {
    dir: tempfile::TempDir,
    child: Child,
}

impl Daemon {
    fn start() -> Self {
        Self::with_config(tempfile::tempdir().unwrap(), None)
    }

    fn with_config(dir: tempfile::TempDir, config: Option<&str>) -> Self {
        Self::with_config_and_command(dir, config, |_| {})
    }

    fn with_config_and_command(
        dir: tempfile::TempDir,
        config: Option<&str>,
        configure: impl FnOnce(&mut Command),
    ) -> Self {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        if let Some(config) = config {
            let path = dir.path().join("config/upe");
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("config.toml"), config).unwrap();
        }
        let mut command = Self::command_at(dir.path().into());
        command.arg("uped").env_remove("UPE_MAX_PENDING_SECS");
        if config.is_none() {
            command.args(["--max-pending-secs", "4"]);
        }
        configure(&mut command);
        let child = command.spawn().unwrap();
        let mut daemon = Self { dir, child };
        let until = Instant::now() + Duration::from_secs(3);
        while !daemon.run(&["state"]).status.success() {
            assert_eq!(
                daemon.child.try_wait().unwrap(),
                None,
                "uped exited during startup"
            );
            assert!(Instant::now() < until, "uped failed to start");
            thread::sleep(Duration::from_millis(20));
        }
        daemon
    }

    fn command_at(dir: PathBuf) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_upe"));
        command
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_RUNTIME_DIR", dir);
        command
    }

    fn command(&self) -> Command {
        Self::command_at(self.dir.path().into())
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }

    fn ask(&self, args: &[&str]) -> Child {
        self.command()
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn request(&self, prompt: &str) -> Value {
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            let output = self.run(&["list", "--json"]);
            assert!(output.status.success());
            let requests: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
            if let Some(request) = requests.into_iter().find(|req| req["prompt"] == prompt) {
                return request;
            }
            assert!(Instant::now() < until, "missing request {prompt}");
            thread::sleep(Duration::from_millis(15));
        }
    }

    fn answer(&self, id: &str, secret: &[u8]) -> Output {
        let mut child = self
            .command()
            .args(["answer", id])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(secret).unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn secret_goes_only_to_requester_and_can_be_answered_once() {
    let daemon = Daemon::start();
    let requester = daemon.ask(&["ask", "test secret"]);
    let request = daemon.request("test secret");
    assert_eq!(request["source"], "cli");
    assert_eq!(request["origin"]["pid"], requester.id());
    let id = request["id"].as_str().unwrap();
    assert!(daemon.answer(&id[..8], b"sample%\r\n").status.success());
    assert!(!daemon.answer(id, b"another\n").status.success());
    let output = requester.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"sample%\n");
    let state = daemon.run(&["state", "--json"]);
    assert!(
        !state
            .stdout
            .windows(b"sample%".len())
            .any(|b| b == b"sample%")
    );
}

#[test]
fn deny_expiry_and_disconnect_remove_pending_requests() {
    let daemon = Daemon::start();
    let requester = daemon.ask(&["ask", "--kind", "confirm", "test deny"]);
    let request = daemon.request("test deny");
    let id = request["id"].as_str().unwrap();
    assert!(daemon.run(&["deny", id]).status.success());
    assert!(!requester.wait_with_output().unwrap().status.success());

    let requester = daemon.ask(&["ask", "--timeout", "1", "test expiry"]);
    daemon.request("test expiry");
    let output = requester.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("expired"));

    let mut requester = daemon.ask(&["ask", "test disconnect"]);
    let request = daemon.request("test disconnect");
    requester.kill().unwrap();
    requester.wait().unwrap();
    let id = request["id"].as_str().unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        let output = daemon.run(&["list", "--json"]);
        assert!(output.status.success());
        if !String::from_utf8_lossy(&output.stdout).contains(id) {
            break;
        }
        assert!(
            Instant::now() < until,
            "disconnected request remained pending"
        );
        thread::sleep(Duration::from_millis(15));
    }
}

#[test]
fn askpass_links_dispatch_secret_and_openssh_confirmation() {
    let daemon = Daemon::start();
    let link = daemon.dir.path().join("upe-askpass");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_upe"), &link).unwrap();
    let ask = |prompt, hint: Option<&str>| {
        let mut cmd = Command::new(&link);
        cmd.env("XDG_RUNTIME_DIR", daemon.dir.path())
            .env_remove("SSH_ASKPASS_PROMPT")
            .arg(prompt)
            .stdout(Stdio::piped());
        if let Some(hint) = hint {
            cmd.env("SSH_ASKPASS_PROMPT", hint);
        }
        cmd.spawn().unwrap()
    };

    let child = ask("ssh passphrase", None);
    let request = daemon.request("ssh passphrase");
    assert_eq!(request["kind"], "secret");
    let id = request["id"].as_str().unwrap();
    assert!(!daemon.answer(id, b"one\ntwo").status.success());
    assert!(daemon.answer(id, b"example\n").status.success());
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"example\n");

    let child = ask("approve ssh key", Some("confirm"));
    let request = daemon.request("approve ssh key");
    assert_eq!(request["kind"], "confirm");
    let id = request["id"].as_str().unwrap();
    assert!(daemon.run(&["answer", id, "--yes"]).status.success());
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn pinentry_handles_metadata_escaping_and_denied_confirmation() {
    let daemon = Daemon::start();
    let mut child = daemon
        .command()
        .arg("pinentry")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"OPTION ttyname=/dev/pts/14\nSETDESC line%0Atwo\nSETKEYINFO n/test\nSETPROMPT Pin%3A\nGETPIN\n").unwrap();
    let request = daemon.request("Pin:");
    assert_eq!(request["source"], "pinentry");
    assert_eq!(request["description"], "line\ntwo");
    assert_eq!(request["context"]["keyinfo"], "n/test");
    assert_eq!(request["context"]["gpg_tty"], "/dev/pts/14");
    assert!(
        daemon
            .answer(request["id"].as_str().unwrap(), b"abc%\ndef")
            .status
            .success()
    );
    input
        .write_all(b"RESET\nGETINFO flavor\nSETDESC confirm me\nCONFIRM\nBYE\n")
        .unwrap();
    let request = daemon.request("Confirm request");
    assert_eq!(request["description"], "confirm me");
    assert!(request["context"]["keyinfo"].is_null());
    assert!(
        daemon
            .run(&["deny", request["id"].as_str().unwrap()])
            .status
            .success()
    );
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(output.contains("D abc%25%0Adef\nOK\n"));
    assert!(output.contains("D upe\nOK\n"));
    assert!(output.contains("ERR 83886194 Not confirmed"));
}

#[test]
fn concurrent_frontends_can_resolve_a_message_only_once() {
    let daemon = Daemon::start();
    let requester = daemon.ask(&["ask", "--kind", "message", "test message"]);
    let request = daemon.request("test message");
    let id = request["id"].as_str().unwrap();
    let approval = daemon.ask(&["answer", id, "--yes"]);
    let denial = daemon.ask(&["deny", id]);
    let approved = approval.wait_with_output().unwrap().status.success();
    let denied = denial.wait_with_output().unwrap().status.success();
    assert_ne!(approved, denied);
    let output = requester.wait_with_output().unwrap();
    assert_eq!(output.status.success(), approved);
    assert!(output.stdout.is_empty());
}

#[test]
fn stale_sockets_recover_and_a_second_daemon_cannot_replace_live_sockets() {
    let mut daemon = Daemon::start();
    assert!(!daemon.run(&["uped"]).status.success());
    assert!(daemon.run(&["state"]).status.success());

    daemon.child.kill().unwrap();
    daemon.child.wait().unwrap();
    assert!(daemon.dir.path().join("upe/request.sock").exists());
    daemon.child = daemon.command().arg("uped").spawn().unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while !daemon.run(&["state"]).status.success() {
        assert!(
            Instant::now() < until,
            "daemon did not recover stale sockets"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn an_answer_fails_when_the_requester_cannot_receive_it() {
    let daemon = Daemon::start();
    let mut requester =
        std::os::unix::net::UnixStream::connect(daemon.dir.path().join("upe/request.sock"))
            .unwrap();
    requester
        .write_all(
            b"{\"version\":1,\"body\":{\"kind\":\"secret\",\"source\":\"cli\",\"prompt\":\"closed reader\",\"description\":\"\",\"title\":\"\",\"error\":\"\",\"context\":{}}}\n",
        )
        .unwrap();
    let request = daemon.request("closed reader");
    let id = request["id"].as_str().unwrap();
    requester.shutdown(std::net::Shutdown::Read).unwrap();
    assert!(!daemon.answer(id, b"undeliverable").status.success());
    let output = daemon.run(&["state", "--json"]);
    let state: Value = serde_json::from_slice(&output.stdout).unwrap();
    let history = &state["history"][0];
    assert_eq!(history["id"], id);
    assert_eq!(history["status"], "cancelled");
    assert!(history["channel"].is_null());
}

fn read_reply(stream: &mut BufReader<std::os::unix::net::UnixStream>) -> Value {
    let mut line = String::new();
    stream.read_line(&mut line).unwrap();
    serde_json::from_str::<Value>(&line).unwrap()["body"].clone()
}

fn frontend(daemon: &Daemon, body: Value) -> BufReader<std::os::unix::net::UnixStream> {
    let mut stream =
        std::os::unix::net::UnixStream::connect(daemon.dir.path().join("upe/frontend.sock"))
            .unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    writeln!(stream, "{}", serde_json::json!({"version":1, "body":body})).unwrap();
    BufReader::new(stream)
}

#[test]
fn gui_answers_and_denials_are_recorded_on_the_gui_channel() {
    let daemon = Daemon::start();
    let answered = daemon.ask(&["ask", "gui secret"]);
    let id = daemon.request("gui secret")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reply = read_reply(&mut frontend(
        &daemon,
        serde_json::json!({"gui_answer":{"id":id,"secret":b"gui-dummy"}}),
    ));
    assert_eq!(reply, "ack");
    let output = answered.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"gui-dummy\n");

    let denied = daemon.ask(&["ask", "--kind", "confirm", "gui confirm"]);
    let denied_id = daemon.request("gui confirm")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reply = read_reply(&mut frontend(
        &daemon,
        serde_json::json!({"gui_deny":{"id":denied_id}}),
    ));
    assert_eq!(reply, "ack");
    assert!(!denied.wait_with_output().unwrap().status.success());

    let output = daemon.run(&["state", "--json"]);
    let state: Value = serde_json::from_slice(&output.stdout).unwrap();
    let history = state["history"].as_array().unwrap();
    for (expected_id, status) in [(&id, "answered"), (&denied_id, "denied")] {
        let entry = history
            .iter()
            .find(|entry| entry["id"] == expected_id.as_str())
            .unwrap();
        assert_eq!(entry["status"], status);
        assert_eq!(entry["channel"], "gui");
    }
}

#[test]
fn late_subscribers_share_pending_requests_and_only_the_first_valid_answer_wins() {
    let daemon = Daemon::start();
    let requester = daemon.ask(&["ask", "broadcast secret"]);
    let request = daemon.request("broadcast secret");
    let id = request["id"].as_str().unwrap();
    let mut first = frontend(&daemon, serde_json::json!({"subscribe":{}}));
    let snapshot = read_reply(&mut first);
    assert_eq!(snapshot["snapshot"]["snapshot"]["pending"][0]["id"], id);
    assert_eq!(snapshot["snapshot"]["snapshot"]["online_frontends"], 1);

    let mut second = frontend(
        &daemon,
        serde_json::json!({"subscribe":{"ssh_connection":"192.0.2.1 1234 192.0.2.2 22"}}),
    );
    let snapshot = read_reply(&mut second);
    assert_eq!(snapshot["snapshot"]["snapshot"]["online_frontends"], 2);
    assert_eq!(snapshot, read_reply(&mut first));
    assert_eq!(
        snapshot,
        read_reply(&mut frontend(&daemon, serde_json::json!("snapshot")))
    );

    let rejected = read_reply(&mut frontend(
        &daemon,
        serde_json::json!({"tui_answer":{"id":id,"secret":null}}),
    ));
    assert!(rejected.get("error").is_some());
    let answered = read_reply(&mut frontend(
        &daemon,
        serde_json::json!({"tui_answer":{"id":id,"secret":b"broadcast-result"}}),
    ));
    assert_eq!(answered, "ack");
    assert!(!daemon.run(&["deny", id]).status.success());
    for subscriber in [&mut first, &mut second] {
        assert_eq!(
            read_reply(subscriber)["snapshot"]["snapshot"]["pending"],
            serde_json::json!([])
        );
    }
    let output = requester.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"broadcast-result\n");

    drop(second);
    // The history update may arrive before the subscription closes.
    loop {
        if read_reply(&mut first)["snapshot"]["snapshot"]["online_frontends"] == 1 {
            break;
        }
    }
}

#[test]
fn frontend_commands_work_with_more_than_64_subscriptions() {
    let daemon = Daemon::start();
    let subscribers: Vec<_> = (1..=65)
        .map(|count| {
            let mut subscriber = frontend(&daemon, serde_json::json!({"subscribe": {}}));
            let reply = read_reply(&mut subscriber);
            assert_eq!(reply["snapshot"]["snapshot"]["online_frontends"], count);
            subscriber
        })
        .collect();

    let requester = daemon.ask(&["ask", "--kind", "confirm", "many subscriptions"]);
    let request = daemon.request("many subscriptions");
    let id = request["id"].as_str().unwrap();
    assert!(daemon.run(&["answer", id, "--yes"]).status.success());
    assert!(requester.wait_with_output().unwrap().status.success());
    drop(subscribers);
}

#[test]
fn all_serves_start_once_without_subscribers_and_first_serve_answer_wins() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("serve-events");
    let release = dir.path().join("release");
    let marker = dir.path().join("losing-serve-pid");
    let config = format!(
        r#"
[serve.first]
mode = "exec"
command = ["sh", "-c", '''
printf 'first\n' >> "$1"
while [ ! -e "$2" ]; do sleep 0.02; done
printf 'approve\nfirst-result\n'
''', "sh", "{}", "{}"]

[serve.second]
mode = "exec"
command = ["sh", "-c", '''
printf 'second\n' >> "$1"
trap '' TERM
printf '%s\n' "$$" > "$2"
exec sleep 60
''', "sh", "{}", "{}"]
"#,
        events.display(),
        release.display(),
        events.display(),
        marker.display(),
    );
    let bus = format!(
        "unix:path={}",
        dir.path().join("missing-system-bus").display()
    );
    let daemon = Daemon::with_config_and_command(dir, Some(&config), |command| {
        command.env("DBUS_SYSTEM_BUS_ADDRESS", bus);
    });
    let requester = daemon.ask(&["ask", "--timeout", "4", "parallel serves"]);
    wait_until("both serves did not start", || {
        std::fs::read_to_string(&events)
            .is_ok_and(|events| events.contains("first\n") && events.contains("second\n"))
    });
    let request = daemon.request("parallel serves");
    let mut subscriber = frontend(&daemon, serde_json::json!({"subscribe":{}}));
    assert_eq!(
        read_reply(&mut subscriber)["snapshot"]["snapshot"]["pending"][0]["id"],
        request["id"]
    );
    drop(subscriber);

    let loser = read_pid(&marker);
    std::fs::write(release, []).unwrap();
    let output = requester.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"first-result\n");
    wait_for_process_group_cleanup(loser);
    let events = std::fs::read_to_string(&events).unwrap();
    let mut starts: Vec<_> = events.lines().collect();
    starts.sort_unstable();
    assert_eq!(starts, ["first", "second"]);
    assert!(
        !daemon
            .run(&["deny", request["id"].as_str().unwrap()])
            .status
            .success()
    );
}

fn wait_until(message: &str, mut condition: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(3);
    while !condition() {
        assert!(Instant::now() < until, "{message}");
        thread::sleep(Duration::from_millis(15));
    }
}

#[test]
fn exec_receives_request_metadata_without_retaining_the_returned_secret() {
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[serve.example]
mode = "exec"
command = ["sh", "-c", 'if [ "$UPE_PROMPT" = "exec-deny" ]; then echo deny; exit 0; fi; IFS= read -r payload; case "$payload" in *exec-request*) ;; *) exit 20;; esac; test "$UPE_KIND|$UPE_SOURCE|$UPE_PROMPT|$UPE_DESC|$EXTRA" = "secret|cli|exec-request|example description|enabled" || exit 21; test -n "$UPE_ID" && test -n "$UPE_ORIGIN_EXE" || exit 22; printf "approve\r\nexec-result\r\n"']
env = { EXTRA = "enabled" }
"#,
        ),
    );
    let output = daemon.run(&[
        "ask",
        "--timeout",
        "2",
        "--description",
        "example description",
        "exec-request",
    ]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"exec-result\n");
    let output = daemon.run(&["state", "--json"]);
    let state: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(state["history"][0]["channel"], "serve");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("exec-result"));
    let denied = daemon.run(&["ask", "--timeout", "2", "--kind", "confirm", "exec-deny"]);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("denied"));
}

#[test]
fn malformed_output_and_startup_errors_leave_the_request_pending() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("attempts");
    let config = format!(
        r#"
[serve.malformed]
mode = "exec"
command = ["sh", "-c", 'printf "called\n" >> "$1"; printf "approve\ninvalid\000answer\n"', "sh", "{}"]
[serve.bad_pinentry]
mode = "pinentry"
command = ["sh", "-c", 'printf "called\n" >> "$1"; printf "malformed-greeting\n"', "sh", "{}"]
[serve.unavailable]
mode = "exec"
command = ["/nonexistent/upe-test-binary"]
"#,
        events.display(),
        events.display(),
    );
    let daemon = Daemon::with_config(dir, Some(&config));
    let requester = daemon.ask(&["ask", "--timeout", "2", "invalid serve output"]);
    let request = daemon.request("invalid serve output");
    wait_until("both invalid serves did not start", || {
        std::fs::read_to_string(&events).is_ok_and(|events| events == "called\ncalled\n")
    });
    let output = requester.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("expired"));
    wait_for_history(&daemon, request["id"].as_str().unwrap(), "expired");
}

#[test]
fn exec_without_an_explicit_verdict_leaves_the_request_to_other_channels() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("undecided");
    // A failed start, a crash, a signal, silence and an unknown verdict.
    let config = format!(
        r#"
[serve.failure]
mode = "exec"
command = ["sh", "-c", 'printf "failure\n" >> "$1"; exit 1', "sh", "{events}"]
[serve.signal]
mode = "exec"
command = ["sh", "-c", 'printf "signal\n" >> "$1"; kill -KILL $$', "sh", "{events}"]
[serve.silent]
mode = "exec"
command = ["sh", "-c", 'printf "silent\n" >> "$1"', "sh", "{events}"]
[serve.unknown]
mode = "exec"
command = ["sh", "-c", 'printf "unknown\n" >> "$1"; printf "maybe\n"', "sh", "{events}"]
"#,
        events = events.display(),
    );
    let daemon = Daemon::with_config(dir, Some(&config));
    let requester = daemon.ask(&["ask", "--kind", "confirm", "--timeout", "4", "no verdict"]);
    let request = daemon.request("no verdict");
    let id = request["id"].as_str().unwrap();
    wait_until("undecided serves did not all run", || {
        std::fs::read_to_string(&events).is_ok_and(|events| events.lines().count() == 4)
    });
    // Give uped time to act on the exits before checking it did nothing.
    thread::sleep(Duration::from_millis(200));
    let output = daemon.run(&["state", "--json"]);
    let state: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(state["pending"][0]["id"], id);

    assert!(daemon.run(&["answer", "--yes", id]).status.success());
    assert!(requester.wait_with_output().unwrap().status.success());
    wait_for_history(&daemon, id, "answered");
}

#[test]
fn hook_is_silent_and_runs_once_independently_of_the_request_result() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("hook-events");
    let stdin = dir.path().join("stdin");
    std::fs::write(&stdin, b"unexpected inherited stdin\n").unwrap();
    let stdout = dir.path().join("stdout");
    let stderr = dir.path().join("stderr");
    let release = dir.path().join("release");
    let config = format!(
        r#"
[hook]
on_request = ["sh", "-c", '''
printf '%s\n' "$UPE_ID" >> "$1"
if IFS= read -r line; then printf 'unexpected input\n' >> "$1"; fi
if [ "$UPE_KIND" = secret ]; then
    while [ ! -e "$2" ]; do sleep 0.02; done
fi
printf '%s\n' "$UPE_KIND|$UPE_SOURCE|$UPE_PROMPT|$UPE_DESC|$UPE_ORIGIN_EXE|$UPE_ORIGIN_UNIT|$UPE_POLKIT_ACTION" >> "$1"
printf '%s\n' "$UPE_PROMPT"
printf '%s\n' "$UPE_DESC" >&2
exit 8
''', "sh", "{}", "{}"]
"#,
        events.display(),
        release.display()
    );
    let daemon = Daemon::with_config_and_command(dir, Some(&config), |command| {
        command.stdin(std::fs::File::open(&stdin).unwrap());
        command.stdout(std::fs::File::create(&stdout).unwrap());
        command.stderr(std::fs::File::create(&stderr).unwrap());
    });

    let requester = daemon.ask(&[
        "ask",
        "--kind",
        "confirm",
        "--description",
        "private hook description",
        "private hook prompt",
    ]);
    let first = daemon.request("private hook prompt");
    let event_line = |request: &Value, kind: &str, action: &str| {
        format!(
            "{kind}|{}|{}|{}|{}|{}|{action}",
            request["source"].as_str().unwrap(),
            request["prompt"].as_str().unwrap().replace('\0', "�"),
            request["description"].as_str().unwrap(),
            request["origin"]["exe"].as_str().unwrap(),
            request["origin"]["unit"].as_str().unwrap_or(""),
        )
    };
    let first_event = event_line(&first, "confirm", "");
    wait_until("first hook did not finish", || {
        std::fs::read_to_string(&stderr)
            .unwrap()
            .contains("request hook failed")
    });
    let mut subscriber = frontend(&daemon, serde_json::json!({"subscribe":{}}));
    assert_eq!(
        read_reply(&mut subscriber)["snapshot"]["snapshot"]["pending"][0]["id"],
        first["id"]
    );
    drop(subscriber);
    assert!(
        daemon
            .run(&["answer", first["id"].as_str().unwrap(), "--yes"])
            .status
            .success()
    );
    assert!(requester.wait_with_output().unwrap().status.success());

    let mut raw_requester =
        std::os::unix::net::UnixStream::connect(daemon.dir.path().join("upe/request.sock"))
            .unwrap();
    raw_requester
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    writeln!(raw_requester, "{}", serde_json::json!({
        "version":1,
        "body":{
            "kind":"secret","source":"polkit","prompt":"hook\0prompt","description":"hook details",
            "title":"","error":"","context":{"polkit_action":"org.example.hook"}
        }
    })).unwrap();
    let second = daemon.request("hook\0prompt");
    assert!(
        daemon
            .answer(second["id"].as_str().unwrap(), b"test-hook-answer")
            .status
            .success()
    );
    let reply = read_reply(&mut BufReader::new(raw_requester));
    assert_eq!(reply["outcome"]["status"], "answered");
    std::fs::write(release, []).unwrap();

    let second_event = event_line(&second, "secret", "org.example.hook");
    wait_until("answered request stopped its hook", || {
        std::fs::read_to_string(&stderr)
            .unwrap()
            .matches("request hook failed")
            .count()
            == 2
    });
    assert_eq!(
        std::fs::read_to_string(&events)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        [
            first["id"].as_str().unwrap(),
            &first_event,
            second["id"].as_str().unwrap(),
            &second_event
        ],
    );
    assert!(std::fs::read_to_string(&stdout).unwrap().is_empty());
    assert_eq!(
        std::fs::read_to_string(&stderr).unwrap(),
        "upe: request hook failed\nupe: request hook failed\n"
    );
}

#[test]
fn pinentry_serve_decodes_assuan_data_and_preserves_metadata() {
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[serve.dialog]
mode = "pinentry"
command = ["sh", "-c", '''
printf 'OK mock ready\n'
while IFS= read -r line; do
    case "$line" in
        "SETDESC first%0Asecond%"*) desc=ok; printf 'OK\n';;
        "SETPROMPT pin") prompt=ok; printf 'OK\n';;
        GETPIN) [ "$desc$prompt" = okok ] || exit 1; printf 'D sample%%25%%0Abytes\nOK\n';;
        CONFIRM) printf 'ERR 83886194 Not confirmed\n';;
        MESSAGE) printf 'OK\n';;
        BYE) printf 'OK\n'; exit;;
        *) printf 'OK\n';;
    esac
done
''']
"#,
        ),
    );
    let output = daemon.run(&[
        "ask",
        "--timeout",
        "2",
        "--description",
        "first\nsecond%",
        "pin",
    ]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"sample%\nbytes\n");

    let output = daemon.run(&["ask", "--timeout", "2", "--kind", "confirm", "decline"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("denied"));

    let output = daemon.run(&["ask", "--timeout", "2", "--kind", "message", "dismiss"]);
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn frontend_policy_denies_matching_cgroup_even_when_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config/upe");
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(
        path.join("config.toml"),
        "[frontend]\nallow_cgroups = [\"/**\"]\ndeny_cgroups = [\"/**\"]\n",
    )
    .unwrap();
    let child = Daemon::command_at(dir.path().into())
        .args(["uped"])
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while !dir.path().join("upe/frontend.sock").exists() {
        assert!(
            Instant::now() < until,
            "daemon did not create frontend socket"
        );
        thread::sleep(Duration::from_millis(15));
    }

    let daemon = Daemon { dir, child };
    let denied_subscription =
        read_reply(&mut frontend(&daemon, serde_json::json!({"subscribe":{}})));
    assert!(
        denied_subscription["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cgroup")
    );
    let result = daemon.run(&["state", "--json"]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("cgroup"));
    let allowed = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some("[frontend]\nallow_cgroups = [\"/**\"]\n"),
    );
    assert!(allowed.run(&["state"]).status.success());
}

#[test]
fn finishing_a_request_terminates_its_serve_process_group() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("child-pid");
    let config = format!(
        r#"
[serve.test]
mode = "exec"
command = ["sh", "-c", '''
trap 'exit 1' TERM
sh -c 'trap "" TERM; echo "$$" > "$1"; exec sleep 60' sh "$1" &
wait
''', "sh", "{}"]
"#,
        marker.display()
    );
    let mut daemon = Daemon::with_config(dir, Some(&config));
    for ending in ["answer", "deny", "disconnect", "expiry", "shutdown"] {
        let mut requester = daemon.ask(&[
            "ask",
            "--kind",
            "confirm",
            "--timeout",
            if ending == "expiry" { "1" } else { "5" },
            "process cleanup",
        ]);
        let request = daemon.request("process cleanup");
        let id = request["id"].as_str().unwrap();
        let pid = read_pid(&marker);
        match ending {
            "answer" => assert!(daemon.run(&["answer", id, "--yes"]).status.success()),
            "deny" => assert!(daemon.run(&["deny", id]).status.success()),
            "disconnect" => requester.kill().unwrap(),
            "expiry" => {}
            "shutdown" => stop_daemon(&mut daemon),
            _ => unreachable!(),
        }
        assert_eq!(
            requester.wait_with_output().unwrap().status.success(),
            ending == "answer"
        );
        wait_for_process_group_cleanup(pid);
        std::fs::remove_file(&marker).unwrap();
    }
}

fn read_pid(marker: &std::path::Path) -> u32 {
    let mut pid = None;
    wait_until("child did not start", || {
        pid = std::fs::read_to_string(marker)
            .ok()
            .and_then(|line| line.trim().parse().ok());
        pid.is_some()
    });
    pid.unwrap()
}

fn wait_for_process_group_cleanup(pid: u32) {
    let proc_stat = format!("/proc/{pid}/stat");
    wait_until("descendant survived process group cleanup", || {
        std::fs::read_to_string(&proc_stat).map_or(true, |stat| {
            stat.rsplit_once(") ")
                .is_some_and(|(_, rest)| rest.starts_with('Z'))
        })
    });
}

fn stop_daemon(daemon: &mut Daemon) {
    use rustix::process::{Pid, Signal, kill_process};
    let pid = Pid::from_raw(daemon.child.id() as i32).unwrap();
    kill_process(pid, Signal::TERM).unwrap();
    wait_until("daemon did not stop cleanly", || {
        daemon
            .child
            .try_wait()
            .unwrap()
            .is_some_and(|status| status.success())
    });
}

#[test]
fn hook_deadline_and_daemon_shutdown_clean_up_descendants() {
    for ending in ["deadline", "shutdown"] {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("hook-pid");
        let timeout = if ending == "deadline" { 1 } else { 10 };
        let config = format!(
            r#"
[hook]
timeout_secs = {timeout}
on_request = ["sh", "-c", '''
trap 'exit 1' TERM
sh -c 'trap "" TERM; echo "$$" > "$1"; exec sleep 60' sh "$1" &
wait
''', "sh", "{}"]
"#,
            marker.display()
        );
        let mut daemon = Daemon::with_config(dir, Some(&config));
        let requester = daemon.ask(&["ask", "--kind", "message", "hook cleanup"]);
        let request = daemon.request("hook cleanup");
        let pid = read_pid(&marker);
        if ending == "shutdown" {
            stop_daemon(&mut daemon);
        }
        wait_for_process_group_cleanup(pid);
        if ending == "deadline" {
            assert!(
                daemon
                    .run(&["answer", request["id"].as_str().unwrap(), "--yes"])
                    .status
                    .success()
            );
        }
        assert_eq!(
            requester.wait_with_output().unwrap().status.success(),
            ending == "deadline"
        );
    }
}

#[test]
fn blocked_hook_logging_does_not_stop_frontend_commands_or_daemon_shutdown() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("failing-hook-pid");
    let config = format!(
        r#"
[hook]
on_request = ["sh", "-c", 'printf "%s\n" "$$" > "$1"; exit 8', "sh", "{}"]
"#,
        marker.display()
    );

    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer.set_nonblocking(true).unwrap();
    let filler = [b'x'; 4096];
    loop {
        match writer.write(&filler) {
            Ok(count) => assert!(count > 0),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("{error}"),
        }
    }
    writer.set_nonblocking(false).unwrap();

    let mut daemon = Daemon::with_config_and_command(dir, Some(&config), |command| {
        command.stderr(Stdio::from(OwnedFd::from(writer)));
    });
    let requester = daemon.ask(&["ask", "--kind", "confirm", "hook logging"]);
    let pid = read_pid(&marker);
    wait_for_process_group_cleanup(pid);

    let mut subscription = frontend(&daemon, serde_json::json!({"subscribe":{}}));
    let snapshot = read_reply(&mut subscription);
    let id = snapshot["snapshot"]["snapshot"]["pending"][0]["id"]
        .as_str()
        .unwrap();
    assert!(daemon.run(&["answer", id, "--yes"]).status.success());
    assert!(requester.wait_with_output().unwrap().status.success());

    stop_daemon(&mut daemon);
    drop(reader);
}

#[test]
fn hook_overload_keeps_the_request_without_a_hook_answerable() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("hook-starts");
    let stderr = dir.path().join("stderr");
    let config = format!(
        r#"
[hook]
timeout_secs = 20
on_request = ["sh", "-c", 'printf "%s\n" "$UPE_ID" >> "$1"; exec sleep 60', "sh", "{}"]
"#,
        events.display()
    );
    let mut daemon = Daemon::with_config_and_command(dir, Some(&config), |command| {
        command.stderr(std::fs::File::create(&stderr).unwrap());
    });
    let mut requesters = Vec::new();
    let mut ids = Vec::new();
    for index in 0..17 {
        let prompt = format!("queued hook {index}");
        requesters.push(daemon.ask(&["ask", "--kind", "confirm", &prompt]));
        ids.push(daemon.request(&prompt)["id"].as_str().unwrap().to_owned());
    }
    wait_until("hook pool did not start its jobs", || {
        std::fs::read_to_string(&events).is_ok_and(|events| events.lines().count() >= 16)
    });
    let events = std::fs::read_to_string(&events).unwrap();
    let skipped: Vec<_> = ids
        .iter()
        .enumerate()
        .filter(|(_, id)| !events.lines().any(|started| started == *id))
        .collect();
    let answered = skipped.first().map(|(index, id)| {
        let output = daemon.run(&["answer", id, "--yes"]);
        (*index, output.status.success())
    });
    stop_daemon(&mut daemon);
    for (index, requester) in requesters.into_iter().enumerate() {
        assert_eq!(
            requester.wait_with_output().unwrap().status.success(),
            answered == Some((index, true))
        );
    }
    assert_eq!(events.lines().count(), 16);
    assert_eq!(skipped.len(), 1);
    assert_eq!(answered, Some((skipped[0].0, true)));
    assert_eq!(
        std::fs::read_to_string(&stderr).unwrap(),
        "upe: request hook skipped because all slots are busy\n"
    );
}

#[test]
fn configured_request_limit_applies_at_daemon_entry_point() {
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[daemon]
max_pending_secs = 10
"#,
        ),
    );
    let requester = daemon.ask(&[
        "ask",
        "--kind",
        "message",
        "--timeout",
        "20",
        "request limit",
    ]);
    let request = daemon.request("request limit");
    assert_eq!(
        request["deadline_ms"].as_u64().unwrap() - request["created_ms"].as_u64().unwrap(),
        10_000
    );
    assert!(
        daemon
            .run(&["deny", request["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert!(!requester.wait_with_output().unwrap().status.success());
}

#[test]
fn pinentry_confirmation_and_message_display_the_full_request_body() {
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[serve.dialog]
mode = "pinentry"
command = ["sh", "-c", '''
printf 'OK fixture ready\n'
while IFS= read -r line; do
    case "$line" in
        "SETDESC "*) displayed="${line#SETDESC }";;
        CONFIRM)
            [ "$displayed" = "Approve the operation" ] || exit 1;;
        MESSAGE)
            case "$UPE_PROMPT" in
                "Read the notice") [ "$displayed" = "Read the notice" ] || exit 1;;
                "Review the details") [ "$displayed" = "Review the details%0A%0AThe service will restart." ] || exit 1;;
                *) exit 1;;
            esac;;
        BYE) printf 'OK\n'; exit;;
    esac
    printf 'OK\n'
done
''']
"#,
        ),
    );

    for (kind, prompt, description) in [
        ("confirm", "Approve the operation", ""),
        ("message", "Read the notice", ""),
        ("message", "Review the details", "The service will restart."),
    ] {
        let output = daemon.run(&[
            "ask",
            "--timeout",
            "1",
            "--kind",
            kind,
            "--description",
            description,
            prompt,
        ]);
        assert!(
            output.status.success(),
            "{kind}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn pinentry_does_not_present_a_prompt_whose_escaped_suffix_does_not_fit() {
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[serve.dialog]
mode = "pinentry"
command = ["sh", "-c", '''
printf 'OK fixture ready\n'
while IFS= read -r line; do
    case "$line" in
        GETPIN) printf 'D incorrect-truncated-answer\nOK\n';;
        BYE) printf 'OK\n'; exit;;
        *) printf 'OK\n';;
    esac
done
''']
"#,
        ),
    );
    let prompt = format!("{} confirm the production service", "%".repeat(350));
    let requester = daemon.ask(&["ask", "--timeout", "2", &prompt]);
    let request = daemon.request(&prompt);
    assert_eq!(request["prompt"], prompt);
    let mut tui = frontend(&daemon, serde_json::json!({"subscribe":{}}));
    let snapshot = read_reply(&mut tui);
    assert_eq!(
        snapshot["snapshot"]["snapshot"]["pending"][0]["prompt"],
        prompt
    );
    let output = requester.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("expired"));
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct AskQuery {
    file: PathBuf,
    socket_path: PathBuf,
    socket: std::os::unix::net::UnixDatagram,
}

impl AskQuery {
    fn new(dir: &std::path::Path, name: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let mut current = PathBuf::new();
        for component in dir.components() {
            current.push(component);
            if !current.exists() {
                std::fs::create_dir(&current).unwrap();
                std::fs::set_permissions(&current, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let socket_path = dir.join(format!("sck.{name}"));
        let socket = std::os::unix::net::UnixDatagram::bind(&socket_path).unwrap();
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        Self {
            file: dir.join(format!("ask.{name}")),
            socket_path,
            socket,
        }
    }

    fn publish(&self, pid: u32, deadline: u64, message: &str) {
        use std::os::unix::fs::PermissionsExt;
        let temporary = self.file.with_extension("tmp");
        std::fs::write(
            &temporary,
            format!(
                "[Ask]\nPID={pid}\nSocket={}\nNotAfter={deadline}\nEcho=0\nSilent=1\nAcceptCached=0\nId=test:{}\nMessage={message}\nFutureKey=1\n",
                self.socket_path.display(),
                self.file.file_name().unwrap().to_string_lossy(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::rename(temporary, &self.file).unwrap();
    }

    fn receive(&self) -> Vec<u8> {
        let mut bytes = [0; 128];
        let read = self.socket.recv(&mut bytes).unwrap();
        bytes[..read].to_vec()
    }

    fn try_receive(&self, timeout: Duration) -> std::io::Result<Vec<u8>> {
        self.socket.set_read_timeout(Some(timeout)).unwrap();
        let mut bytes = [0; 128];
        let result = self
            .socket
            .recv(&mut bytes)
            .map(|read| bytes[..read].to_vec());
        self.socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        result
    }
}

fn monotonic_now_usec() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    assert_eq!(rc, 0);
    (ts.tv_sec as u64) * 1_000_000 + (ts.tv_nsec as u64) / 1_000
}

fn wait_for_history(daemon: &Daemon, id: &str, expected_status: &str) {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let state = daemon.run(&["state", "--json"]);
        assert!(state.status.success());
        let snapshot: Value = serde_json::from_slice(&state.stdout).unwrap();
        if snapshot["history"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == id && entry["status"] == expected_status)
        {
            return;
        }
        assert!(
            Instant::now() < until,
            "request {id} did not reach status {expected_status}; history: {}",
            snapshot["history"]
        );
        thread::sleep(Duration::from_millis(15));
    }
}

#[test]
fn systemd_password_agent_scans_existing_queries_and_watches_new_ones() {
    let daemon = Daemon::start();
    let dir = daemon.dir.path().join("systemd/ask-password");
    let existing = AskQuery::new(&dir, "existing");
    existing.publish(std::process::id(), 0, "existing systemd query");
    let link = daemon.dir.path().join("upe-ask-password-agent");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_upe"), &link).unwrap();
    let _agent = ChildGuard(
        Command::new(&link)
            .env("XDG_RUNTIME_DIR", daemon.dir.path())
            .spawn()
            .unwrap(),
    );
    let request = daemon.request("existing systemd query");
    assert_eq!(request["source"], "ask-password");
    assert_eq!(
        request["context"]["ask_password"]["pid"],
        std::process::id()
    );
    assert_eq!(
        request["context"]["ask_password"]["id"],
        "test:ask.existing"
    );
    assert_eq!(request["context"]["ask_password"]["silent"], true);
    assert!(
        !daemon
            .answer(request["id"].as_str().unwrap(), &vec![b'x'; 2049])
            .status
            .success()
    );
    assert!(
        daemon
            .answer(request["id"].as_str().unwrap(), b"dummy answer")
            .status
            .success()
    );
    assert_eq!(existing.receive(), b"+dummy answer");

    let new = AskQuery::new(&dir, "new");
    new.publish(std::process::id(), 0, "new systemd query");
    let request = daemon.request("new systemd query");
    assert!(
        daemon
            .run(&["deny", request["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(new.receive(), b"-");
}

#[test]
fn systemd_password_agent_drops_removed_queries_and_rejects_untrusted_metadata() {
    use std::os::unix::fs::PermissionsExt;
    let daemon = Daemon::start();
    let dir = daemon.dir.path().join("systemd/ask-password");
    let expired = AskQuery::new(&dir, "expired");
    expired.publish(std::process::id(), 1, "expired query");
    let duplicate = AskQuery::new(&dir, "duplicate");
    duplicate.publish(std::process::id(), 0, "duplicate field\nNotAfter=0");
    let group_writable = AskQuery::new(&dir, "writable");
    group_writable.publish(std::process::id(), 0, "group writable query");
    std::fs::set_permissions(&group_writable.file, std::fs::Permissions::from_mode(0o664)).unwrap();
    let loose_socket = AskQuery::new(&dir, "loose-socket");
    std::fs::set_permissions(
        &loose_socket.socket_path,
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    loose_socket.publish(std::process::id(), 0, "loose socket query");
    let symlink = AskQuery::new(&dir, "socket-link");
    let different_socket = AskQuery::new(&dir, "other");
    std::fs::remove_file(&symlink.socket_path).unwrap();
    std::os::unix::fs::symlink(&different_socket.socket_path, &symlink.socket_path).unwrap();
    symlink.publish(std::process::id(), 0, "symlink socket");
    let unexpected_path = AskQuery::new(daemon.dir.path(), "outside");
    let outside_ask = dir.join("ask.outside");
    std::fs::write(
        &outside_ask,
        format!(
            "[Ask]\nPID={}\nSocket={}\nNotAfter=0\nMessage=outside socket\n",
            std::process::id(),
            unexpected_path.socket_path.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&outside_ask, std::fs::Permissions::from_mode(0o644)).unwrap();
    let valid = AskQuery::new(&dir, "valid");
    valid.publish(std::process::id(), 0, "remove this query");
    let _agent = ChildGuard(daemon.command().arg("ask-password-agent").spawn().unwrap());
    let request = daemon.request("remove this query");
    std::thread::sleep(Duration::from_millis(150));
    let state = daemon.run(&["list", "--json"]);
    let pending: Vec<Value> = serde_json::from_slice(&state.stdout).unwrap();
    assert_eq!(pending.len(), 1);
    std::fs::remove_file(&valid.file).unwrap();
    wait_for_history(&daemon, request["id"].as_str().unwrap(), "cancelled");
}

#[test]
fn systemd_password_agent_expires_on_not_after_and_cancels_on_requester_exit() {
    let daemon = Daemon::start();
    let dir = daemon.dir.path().join("systemd/ask-password");
    let expiring = AskQuery::new(&dir, "expiring");
    let _agent = ChildGuard(daemon.command().arg("ask-password-agent").spawn().unwrap());

    let deadline = monotonic_now_usec() + 500_000;
    expiring.publish(std::process::id(), deadline, "monotonic expiring query");
    let request = daemon.request("monotonic expiring query");
    wait_for_history(&daemon, request["id"].as_str().unwrap(), "expired");
    assert!(
        expiring.try_receive(Duration::from_millis(150)).is_err(),
        "expired query should not receive a cancel datagram"
    );

    let mut requester = ChildGuard(Command::new("sleep").arg("30").spawn().unwrap());
    let exiting = AskQuery::new(&dir, "exiting");
    exiting.publish(requester.0.id(), 0, "requester exit query");
    let request = daemon.request("requester exit query");
    requester.0.kill().unwrap();
    requester.0.wait().unwrap();
    // Leave ask.* on disk to prove cancellation comes from requester PID exit.
    assert!(exiting.file.exists());
    wait_for_history(&daemon, request["id"].as_str().unwrap(), "cancelled");
    assert!(
        exiting.try_receive(Duration::from_millis(150)).is_err(),
        "exited requester query should not receive a cancel datagram"
    );
}

#[test]
fn systemd_password_applets_validate_arguments_and_sysagent_privilege() {
    let daemon = Daemon::start();
    assert!(
        !daemon
            .run(&["ask-password-agent", "--unexpected"])
            .status
            .success()
    );
    assert!(
        !daemon
            .run(&["sysagent-worker", "--unexpected"])
            .status
            .success()
    );
    let worker = daemon.run(&["sysagent-worker"]);
    assert!(!worker.status.success());
    assert!(
        String::from_utf8_lossy(&worker.stderr).contains("requires dropped credentials"),
        "unexpected worker stderr: {}",
        String::from_utf8_lossy(&worker.stderr)
    );
    let sysagent = daemon.run(&["upe-sysagent"]);
    if unsafe { libc::geteuid() } != 0 {
        assert!(!sysagent.status.success());
        assert!(
            String::from_utf8_lossy(&sysagent.stderr).contains("must run as root"),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&sysagent.stderr)
        );
    }
}

#[test]
fn invalid_pam_answers_leave_the_request_pending() {
    let daemon = Daemon::start();
    let mut requester =
        std::os::unix::net::UnixStream::connect(daemon.dir.path().join("upe/request.sock"))
            .unwrap();
    requester
        .write_all(
            b"{\"version\":1,\"body\":{\"kind\":\"secret\",\"source\":\"polkit\",\"prompt\":\"test PAM answer\",\"description\":\"\",\"title\":\"\",\"error\":\"\",\"context\":{}}}\n",
        )
        .unwrap();
    let request = daemon.request("test PAM answer");
    let id = request["id"].as_str().unwrap();
    assert!(!daemon.answer(id, b"one\ntwo").status.success());
    assert!(!daemon.answer(id, &vec![b'a'; 511]).status.success());
    assert!(daemon.answer(id, &vec![b'a'; 510]).status.success());
}

#[test]
fn serve_receives_polkit_action_and_ask_password_source() {
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[serve.test]
mode = "exec"
command = ["sh", "-c", '''
case "$UPE_SOURCE|$UPE_POLKIT_ACTION" in
    "polkit|org.freedesktop.systemd1.manage-units") printf "approve\npolkit-pass\n";;
    "ask-password|") printf "approve\nsystemd-pass\n";;
    *) exit 12;;
esac
''']
"#,
        ),
    );

    let mut polkit_req =
        std::os::unix::net::UnixStream::connect(daemon.dir.path().join("upe/request.sock"))
            .unwrap();
    polkit_req
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    polkit_req
        .write_all(
            b"{\"version\":1,\"body\":{\"kind\":\"secret\",\"source\":\"polkit\",\"prompt\":\"Password:\",\"description\":\"Manage units\",\"title\":\"\",\"error\":\"\",\"context\":{\"polkit_action\":\"org.freedesktop.systemd1.manage-units\"}}}\n",
        )
        .unwrap();
    let mut reader = BufReader::new(polkit_req);
    let reply = read_reply(&mut reader);
    assert_eq!(reply["outcome"]["status"], "answered");
    let secret_bytes: Vec<u8> = reply["outcome"]["secret"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    assert_eq!(secret_bytes, b"polkit-pass");

    let dir = daemon.dir.path().join("systemd/ask-password");
    let query = AskQuery::new(&dir, "served");
    query.publish(std::process::id(), 0, "served systemd query");
    let _agent = ChildGuard(daemon.command().arg("ask-password-agent").spawn().unwrap());
    assert_eq!(query.receive(), b"+systemd-pass");
}

fn send_pinentry_session(
    daemon: &Daemon,
    script: &[u8],
    expected_prompt: Option<&str>,
    before_action: impl FnOnce(),
    action: Option<Result<&[u8], ()>>,
) -> String {
    let mut child = daemon
        .command()
        .arg("pinentry")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(script).unwrap();
    drop(input);
    if let (Some(prompt), Some(act)) = (expected_prompt, action) {
        let request = daemon.request(prompt);
        before_action();
        let id = request["id"].as_str().unwrap();
        match act {
            Ok(secret) => assert!(daemon.answer(id, secret).status.success()),
            Err(()) => assert!(daemon.run(&["deny", id]).status.success()),
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn pinentry_cache_honors_permission_keygrip_setrepeat_seterror_and_skips_serves_and_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let serve_events = dir.path().join("serve-events");
    let hook_events = dir.path().join("hook-events");
    let config = format!(
        r#"
[[cache]]
match = {{ source = "pinentry" }}
key = ["source", "gpg.keygrip"]
ttl_secs = 60
max_uses = 2

[serve.slow]
mode = "exec"
command = ["sh", "-c", 'printf "serve\n" >> "$1"; sleep 5', "sh", "{}"]

[hook]
on_request = ["sh", "-c", 'printf "hook\n" >> "$1"', "sh", "{}"]
"#,
        serve_events.display(),
        hook_events.display(),
    );
    let daemon = Daemon::with_config(dir, Some(&config));
    let upper = "0123456789ABCDEF0123456789ABCDEF01234567";
    let lower = "0123456789abcdef0123456789abcdef01234567";
    let wait_dispatch = |count: usize| {
        wait_until("hook/serve did not start on cache miss", || {
            std::fs::read_to_string(&serve_events).is_ok_and(|s| s.lines().count() == count)
                && std::fs::read_to_string(&hook_events).is_ok_and(|s| s.lines().count() == count)
        });
    };

    // 1. Missing OPTION allow-external-password-cache must neither store nor reuse.
    let out = send_pinentry_session(
        &daemon,
        format!("SETKEYINFO n/{upper}\nSETPROMPT Pin:\nGETPIN\nBYE\n").as_bytes(),
        Some("Pin:"),
        || wait_dispatch(1),
        Some(Ok(b"no-perm-secret\n")),
    );
    assert!(out.contains("D no-perm-secret\nOK\n"));

    // 2. With permission now set, prior unpermitted answer was not stored -> still misses.
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETKEYINFO n/{upper}\nSETPROMPT Pin:\nGETPIN\nBYE\n"
        )
        .as_bytes(),
        Some("Pin:"),
        || wait_dispatch(2),
        Some(Ok(b"gpg-cached-secret\n")),
    );
    assert!(out.contains("D gpg-cached-secret\nOK\n"));

    // 3. Another session lacking allow-external-password-cache cannot reuse the cached entry.
    let out = send_pinentry_session(
        &daemon,
        format!("SETKEYINFO n/{lower}\nSETPROMPT Pin:\nGETPIN\nBYE\n").as_bytes(),
        Some("Pin:"),
        || wait_dispatch(3),
        Some(Err(())),
    );
    assert!(out.contains("ERR 83886179"));

    // 4. Case-normalized keygrip hits BEFORE serve/hook/publish and records channel=cache.
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETDESC Different op\nSETKEYINFO n/{lower}\nSETPROMPT Pin:\nGETPIN\nBYE\n"
        )
        .as_bytes(),
        None,
        || {},
        None,
    );
    assert!(out.contains("D gpg-cached-secret\nOK\n"));
    assert_eq!(
        std::fs::read_to_string(&serve_events)
            .unwrap()
            .lines()
            .count(),
        3
    );
    assert_eq!(
        std::fs::read_to_string(&hook_events)
            .unwrap()
            .lines()
            .count(),
        3
    );
    let state: Value = serde_json::from_slice(&daemon.run(&["state", "--json"]).stdout).unwrap();
    assert_eq!(state["history"][0]["channel"], "cache");
    assert!(
        !String::from_utf8_lossy(&daemon.run(&["state", "--json"]).stdout)
            .contains("gpg-cached-secret")
    );

    // 5. `s/` keygrip stays isolated from `n/` keygrip, and malformed keygrip bypasses cache.
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETKEYINFO s/{lower}\nSETPROMPT Pin:\nGETPIN\nBYE\n"
        )
        .as_bytes(),
        Some("Pin:"),
        || {},
        Some(Err(())),
    );
    assert!(out.contains("ERR 83886179"));
    let out = send_pinentry_session(
        &daemon,
        b"OPTION allow-external-password-cache\nSETKEYINFO n/short\nSETPROMPT Pin:\nGETPIN\nBYE\n",
        Some("Pin:"),
        || {},
        Some(Err(())),
    );
    assert!(out.contains("ERR 83886179"));

    // 6. SETREPEAT bypasses cache for both prompts and does not overwrite existing cached entry.
    let mut repeat_child = daemon
        .command()
        .arg("pinentry")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    repeat_child
        .stdin
        .take()
        .unwrap()
        .write_all(
            format!(
                "OPTION allow-external-password-cache\nSETKEYINFO n/{lower}\nSETREPEAT Confirm:\nSETPROMPT NewPin:\nGETPIN\nBYE\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let req1 = daemon.request("NewPin:");
    assert!(
        daemon
            .answer(req1["id"].as_str().unwrap(), b"repeat-pw\n")
            .status
            .success()
    );
    let req2 = daemon.request("Confirm:");
    assert!(
        daemon
            .answer(req2["id"].as_str().unwrap(), b"repeat-pw\n")
            .status
            .success()
    );
    let repeat_out = String::from_utf8(repeat_child.wait_with_output().unwrap().stdout).unwrap();
    assert!(repeat_out.contains("S PIN_REPEATED\nD repeat-pw\nOK\n"));

    // 7. Second hit succeeds (proving SETREPEAT left original entry untouched) and exhausts max_uses=2.
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETKEYINFO n/{lower}\nSETPROMPT Pin:\nGETPIN\nBYE\n"
        )
        .as_bytes(),
        None,
        || {},
        None,
    );
    assert!(out.contains("D gpg-cached-secret\nOK\n"));

    // 8. Exhausted entry misses; store "gpg-second".
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETKEYINFO n/{lower}\nSETPROMPT Pin:\nGETPIN\nBYE\n"
        )
        .as_bytes(),
        Some("Pin:"),
        || {},
        Some(Ok(b"gpg-second\n")),
    );
    assert!(out.contains("D gpg-second\nOK\n"));

    // 9. SETERROR invalidates cached entry and bypasses cache, even when denied,
    //    and a valid retry answer replaces the invalidated entry cleanly.
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETKEYINFO n/{lower}\nSETERROR Bad passphrase\nSETPROMPT Pin:\nGETPIN\nBYE\n"
        )
        .as_bytes(),
        Some("Pin:"),
        || {},
        Some(Err(())),
    );
    assert!(out.contains("ERR 83886179"));
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETKEYINFO n/{lower}\nSETPROMPT Pin:\nGETPIN\nBYE\n"
        )
        .as_bytes(),
        Some("Pin:"),
        || {},
        Some(Ok(b"gpg-third\n")),
    );
    assert!(out.contains("D gpg-third\nOK\n"));
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETKEYINFO n/{lower}\nSETERROR Bad passphrase\nSETPROMPT Pin:\nGETPIN\nBYE\n"
        )
        .as_bytes(),
        Some("Pin:"),
        || {},
        Some(Ok(b"gpg-fourth\n")),
    );
    assert!(out.contains("D gpg-fourth\nOK\n"));
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETKEYINFO n/{lower}\nSETPROMPT Pin:\nGETPIN\nBYE\n"
        )
        .as_bytes(),
        None,
        || {},
        None,
    );
    assert!(out.contains("D gpg-fourth\nOK\n"));

    // 10. CONFIRM and MESSAGE never cache.
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETKEYINFO n/{lower}\nSETDESC Confirm op\nCONFIRM\nBYE\n"
        )
        .as_bytes(),
        Some("Confirm request"),
        || {},
        Some(Err(())),
    );
    assert!(out.contains("ERR 83886194"));
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETKEYINFO n/{lower}\nSETDESC Notice op\nMESSAGE\nBYE\n"
        )
        .as_bytes(),
        Some("Acknowledge message"),
        || {},
        Some(Err(())),
    );
    assert!(out.contains("ERR 83886179"));

    // 11. `upe cache clear` clears cached entry.
    assert!(daemon.run(&["cache", "clear"]).status.success());
    let out = send_pinentry_session(
        &daemon,
        format!(
            "OPTION allow-external-password-cache\nSETKEYINFO n/{lower}\nSETPROMPT Pin:\nGETPIN\nBYE\n"
        )
        .as_bytes(),
        Some("Pin:"),
        || {},
        Some(Err(())),
    );
    assert!(out.contains("ERR 83886179"));
}

#[test]
fn cache_and_audit_are_disabled_by_default() {
    let daemon = Daemon::start();
    let first = daemon.ask(&["ask", "opt-in check"]);
    let r1 = daemon.request("opt-in check");
    assert!(
        daemon
            .answer(r1["id"].as_str().unwrap(), b"not-cached\n")
            .status
            .success()
    );
    assert_eq!(first.wait_with_output().unwrap().stdout, b"not-cached\n");

    let second = daemon.ask(&["ask", "--timeout", "1", "opt-in check"]);
    let r2 = daemon.request("opt-in check");
    assert!(
        daemon
            .run(&["deny", r2["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert!(!second.wait_with_output().unwrap().status.success());
    assert!(daemon.run(&["cache", "clear"]).status.success());
    assert!(!daemon.dir.path().join("state").exists());
}

#[test]
fn cache_ttl_expiry_and_clear_cgroup_authorization() {
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[[cache]]
match = { source = "cli" }
key = ["source", "prompt"]
ttl_secs = 1
max_uses = 5
"#,
        ),
    );
    let requester = daemon.ask(&["ask", "ttl prompt"]);
    let req = daemon.request("ttl prompt");
    assert!(
        daemon
            .answer(req["id"].as_str().unwrap(), b"ttl-secret\n")
            .status
            .success()
    );
    let out = requester.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"ttl-secret\n");

    // Immediate hit within TTL.
    let hit = daemon.run(&["ask", "--timeout", "1", "ttl prompt"]);
    assert!(hit.status.success());
    assert_eq!(hit.stdout, b"ttl-secret\n");

    // Wait past TTL and confirm entry expired and was wiped.
    thread::sleep(Duration::from_millis(1200));
    let miss = daemon.ask(&["ask", "--timeout", "1", "ttl prompt"]);
    let req2 = daemon.request("ttl prompt");
    assert!(
        daemon
            .run(&["deny", req2["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert!(!miss.wait_with_output().unwrap().status.success());

    // Frontend cgroup denial also blocks `upe cache clear`.
    use std::os::unix::fs::PermissionsExt;
    let denied_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(denied_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_dir = denied_dir.path().join("config/upe");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::write(
        cfg_dir.join("config.toml"),
        "[frontend]\nallow_cgroups = [\"/**\"]\ndeny_cgroups = [\"/**\"]\n\n[[cache]]\nmatch = { source = \"cli\" }\nkey = [\"source\", \"prompt\"]\nttl_secs = 60\nmax_uses = 5\n",
    )
    .unwrap();
    let child = Daemon::command_at(denied_dir.path().into())
        .args(["uped"])
        .spawn()
        .unwrap();
    wait_until("denied daemon did not create frontend socket", || {
        denied_dir.path().join("upe/frontend.sock").exists()
    });
    let denied = Daemon {
        dir: denied_dir,
        child,
    };
    let clear = denied.run(&["cache", "clear"]);
    assert!(!clear.status.success());
    assert!(String::from_utf8_lossy(&clear.stderr).contains("cgroup"));
}

#[test]
fn cache_polkit_partitions_identity_prompt_and_invalidates_on_error_text() {
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[[cache]]
match = { source = "polkit", polkit_action = "org.example.*" }
key = ["source", "polkit_action"]
ttl_secs = 60
max_uses = 5
"#,
        ),
    );

    let submit_polkit = |title: &str, prompt: &str, error: &str| {
        let mut stream =
            std::os::unix::net::UnixStream::connect(daemon.dir.path().join("upe/request.sock"))
                .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let frame = serde_json::json!({
            "version": 1,
            "body": {
                "kind": "secret",
                "source": "polkit",
                "prompt": prompt,
                "description": "Manage service",
                "title": title,
                "error": error,
                "context": { "polkit_action": "org.example.manage" }
            }
        });
        writeln!(stream, "{frame}").unwrap();
        stream
    };

    // Populate alice / Password:
    let s1 = submit_polkit("Authentication as alice", "Password:", "");
    let r1 = daemon.request("Password:");
    assert!(
        daemon
            .answer(r1["id"].as_str().unwrap(), b"alice-pw\n")
            .status
            .success()
    );
    let rep1 = read_reply(&mut BufReader::new(s1));
    assert_eq!(rep1["outcome"]["status"], "answered");

    // Same identity & prompt hits cache.
    let s_hit = submit_polkit("Authentication as alice", "Password:", "");
    let rep_hit = read_reply(&mut BufReader::new(s_hit));
    assert_eq!(rep_hit["outcome"]["status"], "answered");
    let got: Vec<u8> = rep_hit["outcome"]["secret"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    assert_eq!(got, b"alice-pw");

    // Different PAM prompt (e.g. OTP Code 2:) does NOT hit Password: entry.
    let s_otp = submit_polkit("Authentication as alice", "Code 2:", "");
    let r_otp = daemon.request("Code 2:");
    assert!(
        daemon
            .run(&["deny", r_otp["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(
        read_reply(&mut BufReader::new(s_otp))["outcome"]["status"],
        "denied"
    );

    // Different authentication identity (bob) does NOT hit alice's entry.
    let s_bob = submit_polkit("Authentication as bob", "Password:", "");
    let r_bob = daemon.request("Password:");
    assert!(
        daemon
            .run(&["deny", r_bob["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(
        read_reply(&mut BufReader::new(s_bob))["outcome"]["status"],
        "denied"
    );

    // Protocol error text invalidates alice's entry and bypasses cache.
    let s_err = submit_polkit(
        "Authentication as alice",
        "Password:",
        "Authentication failure",
    );
    let r_err = daemon.request("Password:");
    assert!(
        daemon
            .run(&["deny", r_err["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(
        read_reply(&mut BufReader::new(s_err))["outcome"]["status"],
        "denied"
    );

    let s_after = submit_polkit("Authentication as alice", "Password:", "");
    let r_after = daemon.request("Password:");
    assert!(
        daemon
            .run(&["deny", r_after["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(
        read_reply(&mut BufReader::new(s_after))["outcome"]["status"],
        "denied"
    );
}

#[test]
fn cache_normal_rules_partition_by_immediate_caller_and_isolate_ordered_rules() {
    let dir = tempfile::tempdir().unwrap();
    let config = r#"
[[cache]]
match = { source = "askpass" }
key = ["source", "prompt"]
ttl_secs = 60
max_uses = 5

[[cache]]
match = { source = "cli" }
key = ["source", "prompt"]
ttl_secs = 60
max_uses = 1

[[cache]]
match = { source = "cli" }
key = ["source", "prompt"]
ttl_secs = 60
max_uses = 5
"#;
    let daemon = Daemon::with_config(dir, Some(config));
    let link = daemon.dir.path().join("upe-askpass");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_upe"), &link).unwrap();

    // Populate askpass cache via `sh` as immediate caller (disable implicit exec).
    let child = Command::new("sh")
        .args(["-c", r#""$1" "$2"; rc=$?; exit "$rc""#, "sh"])
        .arg(&link)
        .arg("shared-prompt")
        .env("XDG_RUNTIME_DIR", daemon.dir.path())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let req = daemon.request("shared-prompt");
    assert!(
        daemon
            .answer(req["id"].as_str().unwrap(), b"sh-caller-pw\n")
            .status
            .success()
    );
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"sh-caller-pw\n");

    // Same immediate caller (`sh`) hits cache.
    let hit = Command::new("sh")
        .args(["-c", r#""$1" "$2"; rc=$?; exit "$rc""#, "sh"])
        .arg(&link)
        .arg("shared-prompt")
        .env("XDG_RUNTIME_DIR", daemon.dir.path())
        .output()
        .unwrap();
    assert!(hit.status.success());
    assert_eq!(hit.stdout, b"sh-caller-pw\n");

    // Direct call from test binary has different immediate caller -> misses!
    let other_caller = Command::new(&link)
        .arg("shared-prompt")
        .env("XDG_RUNTIME_DIR", daemon.dir.path())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let req_direct = daemon.request("shared-prompt");
    assert!(
        daemon
            .run(&["deny", req_direct["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert!(!other_caller.wait_with_output().unwrap().status.success());

    // CLI matches first CLI rule (max_uses = 1, not the second CLI rule's max_uses = 5).
    let cli_req = daemon.ask(&["ask", "ordered-cli"]);
    let r_cli = daemon.request("ordered-cli");
    assert!(
        daemon
            .answer(r_cli["id"].as_str().unwrap(), b"cli-pw\n")
            .status
            .success()
    );
    assert_eq!(cli_req.wait_with_output().unwrap().stdout, b"cli-pw\n");
    assert_eq!(daemon.run(&["ask", "ordered-cli"]).stdout, b"cli-pw\n");
    let cli_miss = daemon.ask(&["ask", "--timeout", "1", "ordered-cli"]);
    let r_miss = daemon.request("ordered-cli");
    assert!(
        daemon
            .run(&["deny", r_miss["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert!(!cli_miss.wait_with_output().unwrap().status.success());
}

#[test]
fn cache_sets_dumpable_and_vmlck_and_disables_cleanly_when_memlock_is_too_low() {
    // 1. Enabled cache sets PR_SET_DUMPABLE=0 and locks >= 512 kB.
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[[cache]]
match = { source = "pinentry" }
key = ["source", "gpg.keygrip"]
ttl_secs = 60
max_uses = 5
"#,
        ),
    );
    let pid = daemon.child.id();
    let maps_err = std::fs::File::open(format!("/proc/{pid}/maps")).unwrap_err();
    assert_eq!(maps_err.kind(), std::io::ErrorKind::PermissionDenied);
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let vmlck_kb: usize = status
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap();
    assert!(vmlck_kb >= 512, "expected >= 512 kB VmLck, got {vmlck_kb}");

    // 2. Low RLIMIT_MEMLOCK disables cache cleanly without falling back to unlocked memory.
    use std::os::unix::process::CommandExt;
    let dir = tempfile::tempdir().unwrap();
    let stderr = dir.path().join("uped-stderr");
    let stderr_file = std::fs::File::create(&stderr).unwrap();
    let low_memlock_daemon = Daemon::with_config_and_command(
        dir,
        Some(
            r#"
[[cache]]
match = { source = "cli" }
key = ["source", "prompt"]
ttl_secs = 60
max_uses = 5
"#,
        ),
        move |command| {
            command.stderr(stderr_file);
            // SAFETY: setrlimit is async-signal-safe and caps only the child daemon's RLIMIT_MEMLOCK.
            unsafe {
                command.pre_exec(|| {
                    let limit = libc::rlimit {
                        rlim_cur: 4096,
                        rlim_max: 4096,
                    };
                    if libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        },
    );
    let log = std::fs::read_to_string(&stderr).unwrap();
    assert!(
        log.contains("password cache disabled"),
        "unexpected stderr: {log}"
    );
    let low_status =
        std::fs::read_to_string(format!("/proc/{}/status", low_memlock_daemon.child.id())).unwrap();
    let low_vmlck_kb: usize = low_status
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap();
    assert_eq!(low_vmlck_kb, 0);

    // Normal dispatch still works, and secrets are never cached in unlocked memory.
    let first = low_memlock_daemon.ask(&["ask", "fallback-check"]);
    let r1 = low_memlock_daemon.request("fallback-check");
    assert!(
        low_memlock_daemon
            .answer(r1["id"].as_str().unwrap(), b"no-unlocked-cache\n")
            .status
            .success()
    );
    assert_eq!(
        first.wait_with_output().unwrap().stdout,
        b"no-unlocked-cache\n"
    );

    let second = low_memlock_daemon.ask(&["ask", "--timeout", "1", "fallback-check"]);
    let r2 = low_memlock_daemon.request("fallback-check");
    assert!(
        low_memlock_daemon
            .run(&["deny", r2["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert!(!second.wait_with_output().unwrap().status.success());
}

#[test]
fn audit_log_expands_tilde_records_minimal_jsonl_without_secrets_and_flushes_on_shutdown() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let config = r#"
[daemon]
audit_log = "~/state/upe/audit.jsonl"

[[cache]]
match = { source = "cli" }
key = ["source", "prompt"]
ttl_secs = 60
max_uses = 5
"#;
    let mut daemon = Daemon::with_config_and_command(dir, Some(config), |command| {
        command.env("HOME", &home);
    });

    // 1. Answered via CLI
    let ask1 = daemon.ask(&["ask", "sensitive-prompt-text"]);
    let r1 = daemon.request("sensitive-prompt-text");
    assert!(
        daemon
            .answer(r1["id"].as_str().unwrap(), b"super-secret-dummy-value\n")
            .status
            .success()
    );
    assert_eq!(
        ask1.wait_with_output().unwrap().stdout,
        b"super-secret-dummy-value\n"
    );

    // 2. Answered via cache
    let ask2 = daemon.run(&["ask", "sensitive-prompt-text"]);
    assert!(ask2.status.success());
    assert_eq!(ask2.stdout, b"super-secret-dummy-value\n");

    // 3. Denied via CLI
    let ask3 = daemon.ask(&["ask", "--kind", "confirm", "audit-deny"]);
    let r3 = daemon.request("audit-deny");
    assert!(
        daemon
            .run(&["deny", r3["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert!(!ask3.wait_with_output().unwrap().status.success());

    // 4. Expired
    let ask4 = daemon.ask(&["ask", "--timeout", "1", "audit-expire"]);
    daemon.request("audit-expire");
    assert!(!ask4.wait_with_output().unwrap().status.success());

    // 5. Cancelled on disconnect
    let mut ask5 = daemon.ask(&["ask", "audit-cancel"]);
    let r5 = daemon.request("audit-cancel");
    ask5.kill().unwrap();
    ask5.wait().unwrap();
    wait_for_history(&daemon, r5["id"].as_str().unwrap(), "cancelled");

    stop_daemon(&mut daemon);

    let audit_path = home.join("state/upe/audit.jsonl");
    assert!(audit_path.is_file());
    assert_eq!(
        std::fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let raw = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!raw.contains("super-secret-dummy-value"));
    assert!(!raw.contains("sensitive-prompt-text"));
    let lines: Vec<Value> = raw
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 5);
    for entry in &lines {
        let keys: std::collections::BTreeSet<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            std::collections::BTreeSet::from(["id", "source", "result", "channel"])
        );
    }
    assert_eq!(
        (&lines[0]["result"], &lines[0]["channel"]),
        (&Value::from("answered"), &Value::from("cli"))
    );
    assert_eq!(
        (&lines[1]["result"], &lines[1]["channel"]),
        (&Value::from("answered"), &Value::from("cache"))
    );
    assert_eq!(
        (&lines[2]["result"], &lines[2]["channel"]),
        (&Value::from("denied"), &Value::from("cli"))
    );
    assert_eq!(
        (&lines[3]["result"], &lines[3]["channel"]),
        (&Value::from("expired"), &Value::Null)
    );
    assert_eq!(
        (&lines[4]["result"], &lines[4]["channel"]),
        (&Value::from("cancelled"), &Value::Null)
    );
}

#[test]
fn default_hook_runs_under_cache_dumpable_and_skips_on_cache_hit() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let stderr = dir.path().join("uped-stderr");
    let stderr_file = std::fs::File::create(&stderr).unwrap();
    let config = r#"
[[cache]]
match = { source = "cli" }
key = ["source", "prompt"]
ttl_secs = 60
max_uses = 5
"#;
    let mut daemon = Daemon::with_config_and_command(dir, Some(config), move |command| {
        command.stderr(stderr_file);
    });
    let maps_err = std::fs::File::open(format!("/proc/{}/maps", daemon.child.id())).unwrap_err();
    assert_eq!(maps_err.kind(), std::io::ErrorKind::PermissionDenied);

    let ttys = daemon.dir.path().join("upe/ttys");
    std::fs::create_dir(&ttys).unwrap();
    std::fs::set_permissions(&ttys, std::fs::Permissions::from_mode(0o700)).unwrap();
    let miss_marker = ttys.join("999999999-1");
    std::fs::write(&miss_marker, b"{}").unwrap();
    std::fs::set_permissions(&miss_marker, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Cache miss must invoke default_hook (`upe signal-ttys`) cleanly under PR_SET_DUMPABLE=0.
    let miss = daemon.ask(&["ask", "cross-task-secret"]);
    let req = daemon.request("cross-task-secret");
    wait_until(
        "default_hook did not run or failed under PR_SET_DUMPABLE=0",
        || !miss_marker.exists(),
    );
    assert!(
        daemon
            .answer(req["id"].as_str().unwrap(), b"cross-secret-value\n")
            .status
            .success()
    );
    let out = miss.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"cross-secret-value\n");

    // Cache hit must NOT invoke default_hook.
    let hit_marker = ttys.join("999999998-1");
    std::fs::write(&hit_marker, b"{}").unwrap();
    std::fs::set_permissions(&hit_marker, std::fs::Permissions::from_mode(0o600)).unwrap();
    let hit = daemon.run(&["ask", "cross-task-secret"]);
    assert!(hit.status.success());
    assert_eq!(hit.stdout, b"cross-secret-value\n");
    let state: Value = serde_json::from_slice(&daemon.run(&["state", "--json"]).stdout).unwrap();
    assert_eq!(state["history"][0]["channel"], "cache");
    thread::sleep(Duration::from_millis(150));
    assert!(
        hit_marker.exists(),
        "default_hook ran on a cache hit instead of skipping dispatch"
    );

    stop_daemon(&mut daemon);
    assert!(
        std::fs::read_to_string(&stderr).unwrap().is_empty(),
        "unexpected stderr from uped: {}",
        std::fs::read_to_string(&stderr).unwrap()
    );
}
