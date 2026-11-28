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
        let dir = tempfile::tempdir().unwrap();
        Self::with_config(dir, None)
    }

    fn with_config(dir: tempfile::TempDir, config: Option<&str>) -> Self {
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
        let child = command.spawn().unwrap();
        let daemon = Self { dir, child };
        let until = Instant::now() + Duration::from_secs(3);
        while !daemon.run(&["state"]).status.success() {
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
fn first_matching_route_controls_tui_visibility_and_resolution() {
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[[route]]
match = { kind = "confirm", state = "!away && (tui.attached || !idle)" }
to = []

[[route]]
match = {}
to = ["tui"]
"#,
        ),
    );
    let requester = daemon.ask(&["ask", "--kind", "confirm", "routed confirm"]);
    let request = daemon.request("routed confirm");
    let id = request["id"].as_str().unwrap();
    let mut subscription = frontend(&daemon, serde_json::json!({"subscribe":{}}));
    let snapshot = read_reply(&mut subscription);
    assert_eq!(
        snapshot["snapshot"]["snapshot"]["pending"],
        serde_json::json!([])
    );
    let rejected = read_reply(&mut frontend(
        &daemon,
        serde_json::json!({"tui_answer":{"id":id,"secret":null}}),
    ));
    assert!(rejected.get("error").is_some());
    assert!(daemon.run(&["away", "on"]).status.success());
    let snapshot = read_reply(&mut subscription);
    assert_eq!(snapshot["snapshot"]["snapshot"]["pending"][0]["id"], id);
    assert!(daemon.run(&["answer", id, "--yes"]).status.success());
    assert!(requester.wait_with_output().unwrap().status.success());
}

#[test]
fn exec_receives_request_metadata_without_retaining_the_returned_secret() {
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[serve.example]
mode = "exec"
command = ["sh", "-c", 'if [ "$UPE_PROMPT" = "exec-deny" ]; then exit 17; fi; IFS= read -r payload; case "$payload" in *exec-request*) ;; *) exit 20;; esac; test "$UPE_KIND|$UPE_SOURCE|$UPE_PROMPT|$UPE_DESC|$EXTRA" = "secret|cli|exec-request|example description|enabled" || exit 21; test -n "$UPE_ID" && test -n "$UPE_ORIGIN_EXE" || exit 22; printf "exec-result\r\n"']
env = { EXTRA = "enabled" }
when = "!away"

[[route]]
match = { source = "cli" }
to = ["serve:example"]
"#,
        ),
    );
    let output = daemon.run(&[
        "ask",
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
    let denied = daemon.run(&["ask", "--kind", "confirm", "exec-deny"]);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("denied"));
}

#[test]
fn notify_starts_once_and_does_not_resolve_request() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("notify");
    let config = format!(
        r#"
[serve.test]
mode = "notify"
command = ["sh", "-c", 'printf "%s\n" "$UPE_PROMPT" >> "$1"', "sh", "{}"]
[[route]]
match = {{ state = "tui.attached || away" }}
to = ["tui"]
[[route]]
to = ["serve:test"]
"#,
        events.display()
    );
    let daemon = Daemon::with_config(dir, Some(&config));
    let requester = daemon.ask(&["ask", "--kind", "message", "notify request"]);
    let request = daemon.request("notify request");
    let until = Instant::now() + Duration::from_secs(2);
    while std::fs::read_to_string(&events)
        .unwrap_or_default()
        .is_empty()
    {
        assert!(Instant::now() < until, "notification did not run");
        thread::sleep(Duration::from_millis(15));
    }
    let mut subscriber = frontend(&daemon, serde_json::json!({"subscribe":{}}));
    assert_eq!(
        read_reply(&mut subscriber)["snapshot"]["snapshot"]["pending"][0]["id"],
        request["id"]
    );
    assert!(daemon.run(&["away", "on"]).status.success());
    drop(subscriber);
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        let output = daemon.run(&["state", "--json"]);
        let state: Value = serde_json::from_slice(&output.stdout).unwrap();
        if state["tui"]["attached"] == false {
            break;
        }
        assert!(Instant::now() < until, "frontend remained attached");
        thread::sleep(Duration::from_millis(15));
    }
    assert!(daemon.run(&["away", "off"]).status.success());
    thread::sleep(Duration::from_millis(100));
    assert_eq!(std::fs::read_to_string(events).unwrap(), "notify request\n");
    assert!(
        daemon
            .run(&["answer", request["id"].as_str().unwrap(), "--yes"])
            .status
            .success()
    );
    assert!(requester.wait_with_output().unwrap().status.success());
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
[[route]]
to = ["serve:dialog"]
"#,
        ),
    );
    let output = daemon.run(&["ask", "--description", "first\nsecond%", "pin"]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"sample%\nbytes\n");

    let output = daemon.run(&["ask", "--kind", "confirm", "decline"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("denied"));

    let output = daemon.run(&["ask", "--kind", "message", "dismiss"]);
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
fn removing_or_resolving_a_route_kills_its_serve_process_group() {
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
when = "!away"
[[route]]
to = ["serve:test", "tui"]
"#,
        marker.display()
    );
    let daemon = Daemon::with_config(dir, Some(&config));
    for remove_route in [true, false] {
        let requester = daemon.ask(&["ask", "--kind", "confirm", "process cleanup"]);
        let request = daemon.request("process cleanup");
        let id = request["id"].as_str().unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let pid = loop {
            if let Ok(marker) = std::fs::read_to_string(&marker)
                && let Ok(pid) = marker.trim().parse::<u32>()
            {
                break pid;
            }
            assert!(Instant::now() < until, "serve did not start");
            thread::sleep(Duration::from_millis(15));
        };
        if remove_route {
            assert!(daemon.run(&["away", "on"]).status.success());
        } else {
            assert!(daemon.run(&["answer", id, "--yes"]).status.success());
        }
        let proc_stat = format!("/proc/{pid}/stat");
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            if std::fs::read_to_string(&proc_stat).map_or(true, |stat| {
                stat.rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with('Z'))
            }) {
                break;
            }
            assert!(
                Instant::now() < until,
                "serve descendant survived cancellation"
            );
            thread::sleep(Duration::from_millis(15));
        }
        if remove_route {
            assert!(daemon.run(&["answer", id, "--yes"]).status.success());
            assert!(daemon.run(&["away", "off"]).status.success());
        }
        assert!(requester.wait_with_output().unwrap().status.success());
        std::fs::remove_file(&marker).unwrap();
    }
}

#[test]
fn configured_request_limit_and_deny_route_apply_at_daemon_entry_point() {
    let daemon = Daemon::with_config(
        tempfile::tempdir().unwrap(),
        Some(
            r#"
[daemon]
max_pending_secs = 10

[[route]]
match = { kind = "confirm" }
to = ["deny"]
"#,
        ),
    );
    let denied = daemon.run(&["ask", "--kind", "confirm", "deny policy"]);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("denied"));
    let output = daemon.run(&["state", "--json"]);
    let state: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(state["history"][0]["channel"], "route");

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
[[route]]
to = ["serve:dialog"]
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
[[route]]
to = ["serve:dialog", "tui"]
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
