use crate::protocol::Origin;
use std::fs;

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
