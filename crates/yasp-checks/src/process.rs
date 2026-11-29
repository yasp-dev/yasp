//! Process checks: count the processes on the probe's own host that match a name, and
//! compare with the expected range. Linux reads `/proc`; macOS asks `ps`. A probe in a
//! container sees only the container's processes unless it shares the host's PID namespace
//! (`pid: host`).

use std::time::{Duration, Instant};

use yasp_model::{ErrorKind, ProcessCheck};

use crate::attempt::Attempt;

/// Whether this build can list processes.
pub(crate) const fn available() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
}

/// One running process: its executable name and full command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Proc {
    pub(crate) name: String,
    pub(crate) cmdline: String,
}

/// Whether `p` matches the check.
pub(crate) fn matches(c: &ProcessCheck, p: &Proc) -> bool {
    let want = c.name.trim();
    if c.match_cmdline {
        return p.cmdline.contains(want);
    }
    // the kernel's name is cut to 15 bytes, so the first argument's file name counts too
    let argv0 = p
        .cmdline
        .split(' ')
        .next()
        .and_then(|a| a.rsplit('/').next())
        .unwrap_or("");
    p.name == want || argv0 == want
}

#[cfg(target_os = "linux")]
fn list() -> std::io::Result<Vec<Proc>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let Ok(entry) = entry else { continue };
        let file = entry.file_name();
        let Some(pid) = file
            .to_str()
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        // a process may exit between listing and reading: skip it
        let Ok(name) = std::fs::read_to_string(format!("/proc/{pid}/comm")) else {
            continue;
        };
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline"))
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .split('\0')
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        out.push(Proc {
            name: name.trim_end().to_owned(),
            cmdline,
        });
    }
    Ok(out)
}

#[cfg(target_os = "macos")]
fn list() -> std::io::Result<Vec<Proc>> {
    let out = std::process::Command::new("/bin/ps")
        .args(["-axww", "-o", "comm=", "-o", "args="])
        .output()?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            let (comm, args) = l.split_once(' ').unwrap_or((l, ""));
            let name = comm.rsplit('/').next()?.to_owned();
            Some(Proc {
                name,
                cmdline: args.trim().to_owned(),
            })
        })
        .collect())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn list() -> std::io::Result<Vec<Proc>> {
    Err(std::io::Error::other("process checks need Linux or macOS"))
}

/// One process check.
pub(crate) async fn attempt(c: &ProcessCheck, timeout: Duration) -> Attempt {
    let start = Instant::now();
    if !available() {
        return Attempt::fail(
            start.elapsed(),
            ErrorKind::Unsupported,
            "process checks need a probe on Linux or macOS",
        );
    }
    let listed = tokio::time::timeout(timeout, tokio::task::spawn_blocking(list)).await;
    let procs = match listed {
        Err(_) => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Timeout,
                "listing processes took too long",
            );
        }
        Ok(Err(e)) => return Attempt::fail(start.elapsed(), ErrorKind::Internal, e.to_string()),
        Ok(Ok(Err(e))) => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Internal,
                format!("could not list processes: {e}"),
            );
        }
        Ok(Ok(Ok(p))) => p,
    };
    let n = u32::try_from(procs.iter().filter(|p| matches(c, p)).count()).unwrap_or(u32::MAX);
    let what = if c.match_cmdline {
        format!("processes with {:?} in their command line", c.name)
    } else {
        format!("{:?} processes", c.name)
    };
    if n < c.min_count {
        let hint = if n == 0 && procs.len() < 5 {
            " (this probe sees only a few processes: in a container, share the host's PID namespace with pid: host)"
        } else {
            ""
        };
        return Attempt::fail(
            start.elapsed(),
            ErrorKind::Process,
            format!(
                "{n} {what} running, expected at least {}{hint}",
                c.min_count
            ),
        );
    }
    if let Some(max) = c.max_count.filter(|m| n > *m) {
        return Attempt::fail(
            start.elapsed(),
            ErrorKind::Process,
            format!("{n} {what} running, expected at most {max}"),
        );
    }
    Attempt::pass(start.elapsed())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn check(name: &str, cmd: bool) -> ProcessCheck {
        ProcessCheck {
            name: name.into(),
            match_cmdline: cmd,
            min_count: 1,
            max_count: None,
        }
    }

    #[test]
    fn names_and_command_lines() {
        let p = Proc {
            name: "gunicorn".into(),
            cmdline: "/usr/bin/python3 /srv/venv/bin/gunicorn app:server -w 4".into(),
        };
        assert!(matches(&check("gunicorn", false), &p));
        // the interpreter's name matches too: it is the process's first argument
        assert!(matches(&check("python3", false), &p));
        assert!(matches(&check("app:server", true), &p));
        assert!(!matches(&check("app:server", false), &p));
        // a name longer than the kernel's 15 bytes matches through the first argument
        let long = Proc {
            name: "very-long-daemo".into(),
            cmdline: "/opt/bin/very-long-daemon-name --flag".into(),
        };
        assert!(matches(&check("very-long-daemon-name", false), &long));
    }

    #[tokio::test]
    async fn finds_this_test_process() {
        if !available() {
            return;
        }
        let me = std::env::current_exe().unwrap_or_default();
        let name = me
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let a = attempt(&check(&name, false), Duration::from_secs(5)).await;
        assert!(a.ok, "{a:?}");
        let mut none = check("no-such-process-yasp", false);
        let a = attempt(&none, Duration::from_secs(5)).await;
        assert_eq!(a.error_kind, Some(ErrorKind::Process));
        none.min_count = 0;
        assert!(attempt(&none, Duration::from_secs(5)).await.ok);
        let mut capped = check(&name, false);
        capped.max_count = Some(0);
        capped.min_count = 0;
        assert_eq!(
            attempt(&capped, Duration::from_secs(5)).await.error_kind,
            Some(ErrorKind::Process)
        );
    }
}
