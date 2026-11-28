use serde_json::Value;
use std::io::Write;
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
        let child = Self::command_at(dir.path().into())
            .args(["uped", "--max-pending-secs", "4"])
            .spawn()
            .unwrap();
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
        command.env("XDG_RUNTIME_DIR", dir);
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
