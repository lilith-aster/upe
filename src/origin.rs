use crate::protocol::Origin;
use std::fs;
use std::path::Path;

fn proc_text(pid: i32, name: &str) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/{name}")).ok()
}

fn parent(pid: i32) -> Option<i32> {
    let stat = proc_text(pid, "stat")?;
    let pid: i32 = stat
        .rsplit_once(") ")?
        .1
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    (pid > 0).then_some(pid)
}

fn exe(pid: i32) -> Option<String> {
    let path = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let path = path.to_string_lossy();
    if path.len() <= 4096 {
        Some(path.into_owned())
    } else {
        None
    }
}

fn cgroup(pid: i32) -> Option<String> {
    let groups = proc_text(pid, "cgroup")?;
    groups
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .or_else(|| {
            groups
                .lines()
                .find_map(|line| line.split_once(":name=systemd:").map(|(_, path)| path))
        })
        .filter(|path| path.len() <= 4096)
        .map(str::to_owned)
}

pub fn inspect(pid: Option<i32>) -> Origin {
    let cgroup = pid.and_then(cgroup);
    let unit = cgroup.as_deref().and_then(|path| {
        path.rsplit('/')
            .find(|unit| unit.ends_with(".service") || unit.ends_with(".scope"))
    });
    Origin {
        pid,
        exe: pid.and_then(exe),
        unit: unit.map(str::to_owned),
        cgroup,
        parent_exe: pid.and_then(parent).and_then(exe),
    }
}

fn session_scope(path: &str) -> Option<&str> {
    path.split('/')
        .find(|part| part.starts_with("session-") && part.ends_with(".scope"))
}

pub fn is_remote(origin: &Origin, ssh_connection: Option<&str>) -> bool {
    if ssh_connection.is_none_or(|connection| connection.split_whitespace().count() != 4) {
        return false;
    }
    let (Some(mut pid), Some(group)) = (origin.pid, &origin.cgroup) else {
        return false;
    };
    for _ in 0..32 {
        let Some(next) = parent(pid) else { break };
        pid = next;
        let Some(name) = proc_text(pid, "comm") else {
            continue;
        };
        if !matches!(
            name.trim_end(),
            "sshd" | "sshd-session" | "sshd-auth" | "dropbear"
        ) {
            continue;
        }
        // Prefer the executable when procfs permits reading it. Some sshd
        // descendants are non-dumpable even for the session's UID.
        if exe(pid).is_some_and(|path| {
            Path::new(&path)
                .file_name()
                .is_none_or(|file| file != name.trim_end())
        }) {
            continue;
        }
        if let Some(ancestor) = cgroup(pid) {
            let same_session =
                session_scope(group).is_some_and(|scope| session_scope(&ancestor) == Some(scope));
            if same_session || ancestor == *group {
                return true;
            }
        }
    }
    false
}
