use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

#[test]
fn ssh_frontends_use_real_shell_ptys() {
    let result = Command::new("python3")
        .args([
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/ssh_pty.py"),
            env!("CARGO_BIN_EXE_upe"),
        ])
        .status();
    match result {
        Ok(status) => assert!(status.success(), "SSH PTY checks failed: {status}"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping SSH PTY checks because python3 is unavailable");
        }
        Err(error) => panic!("could not run SSH PTY checks: {error}"),
    }
}

#[test]
fn prompt_requires_a_foreground_controlling_terminal() {
    let runtime = tempfile::tempdir().unwrap();
    for arguments in [&[][..], &["prompt", "--tty"][..]] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_upe"));
        command
            .args(arguments)
            .env("XDG_RUNTIME_DIR", runtime.path())
            .stdin(Stdio::null());
        // Detach from the test runner's own controlling TTY when run interactively.
        // SAFETY: setsid is async-signal-safe and runs before exec in the child.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("foreground controlling terminal"), "{error}");
    }
}
