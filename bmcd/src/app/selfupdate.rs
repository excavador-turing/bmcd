// Copyright 2026 excavador
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! One runner for `tpi-selfupdate` and `osunstage`.
//!
//! Callers still choose three things, because they are not the same question:
//!
//! * whether the child is killed at a deadline ([`run`] with `Some`) or waited
//!   out ([`run`] with `None`, which is `Command::output`);
//! * whether a `{` line on stdout is trusted before the exit status
//!   ([`ExitRule`]);
//! * which stderr line is the reason ([`StderrReason`]).
//!
//! The update check uses [`ExitRule::StdoutFirst`] on purpose: a non-zero exit
//! with a parseable object is still an answer. The catalog uses
//! [`ExitRule::StatusFirst`] on purpose: an empty list is believed only from
//! a process that succeeded.

use crate::app::firmware_sources::SourceKind;
use std::process::Command;
use std::time::{Duration, Instant};

/// The updater. The firmware image ships it at this path.
pub const SELFUPDATE: &str = "/sbin/tpi-selfupdate";

/// `--repo` or `--url` for a remote source. A local source is not a
/// `tpi-selfupdate` argument: the caller installs that file itself.
pub fn location_flag(kind: &SourceKind) -> Option<&'static str> {
    match kind {
        SourceKind::Github => Some("--repo"),
        SourceKind::Http => Some("--url"),
        SourceKind::Local => None,
    }
}

/// When a `{` line is an answer, relative to the exit status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitRule {
    /// A non-zero exit is a failure even when stdout has a `{` line. A zero
    /// exit with no `{` line is also a failure. The catalog.
    StatusFirst,
    /// A `{` line is an answer even when the exit is non-zero. No `{` line
    /// is a failure, and the exit status is not part of that sentence. The
    /// update check.
    StdoutFirst,
    /// Stdout is not read. A zero exit succeeded. The install path.
    StatusOnly,
}

/// Which line of stderr a person is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StderrReason {
    /// `.lines().last()`, trimmed. No line at all yields `when_empty`. A
    /// blank last line stays blank. The install path and the update check.
    Trailing { when_empty: &'static str },
    /// The last non-empty line, with `prefix` removed when it is there, or
    /// `when_empty`. Unstage.
    NonEmpty {
        prefix: &'static str,
        when_empty: &'static str,
    },
    /// The last line when it says something, otherwise a sentence naming the
    /// exit code or the signal. The catalog.
    OrStatus { program: &'static str },
}

/// What [`classify`] made of one finished process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classified {
    /// The first stdout line that starts with `{`, after trimming the left.
    Json(String),
    /// The process ran and the rules say it failed.
    Failed(String),
    /// [`ExitRule::StatusOnly`] and a zero exit.
    Succeeded,
}

/// The reason a caller shows, from stderr and (for one rule) the exit code.
pub fn stderr_reason(stderr: &str, code: Option<i32>, rule: StderrReason) -> String {
    match rule {
        StderrReason::Trailing { when_empty } => stderr
            .lines()
            .last()
            .unwrap_or(when_empty)
            .trim()
            .to_string(),
        StderrReason::NonEmpty { prefix, when_empty } => stderr
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .map(|line| line.trim().trim_start_matches(prefix).to_string())
            .unwrap_or_else(|| when_empty.to_string()),
        StderrReason::OrStatus { program } => {
            let last = stderr.lines().last().unwrap_or_default().trim();
            if !last.is_empty() {
                return last.to_string();
            }
            match code {
                Some(code) => format!("{program} exited {code} without saying why"),
                None => format!("{program} was killed by a signal"),
            }
        }
    }
}

/// Applies [`ExitRule`] and [`StderrReason`] to a process that already finished.
pub fn classify(output: &std::process::Output, rule: ExitRule, stderr: StderrReason) -> Classified {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json = stdout
        .lines()
        .find(|line| line.trim_start().starts_with('{'))
        .map(str::to_string);
    let failed = || {
        Classified::Failed(stderr_reason(
            &String::from_utf8_lossy(&output.stderr),
            output.status.code(),
            stderr,
        ))
    };
    match rule {
        ExitRule::StdoutFirst => json.map(Classified::Json).unwrap_or_else(failed),
        ExitRule::StatusFirst => {
            if !output.status.success() {
                return failed();
            }
            json.map(Classified::Json).unwrap_or_else(failed)
        }
        ExitRule::StatusOnly => {
            if output.status.success() {
                Classified::Succeeded
            } else {
                failed()
            }
        }
    }
}

/// Why [`run_task`] did not produce a process result.
#[derive(Debug)]
pub enum TaskError {
    Spawn(std::io::Error),
    Join(tokio::task::JoinError),
}

impl std::fmt::Display for TaskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TaskError::Spawn(error) => write!(f, "{error}"),
            TaskError::Join(error) => write!(f, "{error}"),
        }
    }
}

/// Runs `command` on a blocking thread.
///
/// `deadline == None` waits with `Command::output`. `Some` uses
/// [`output_within`], and `Ok(None)` means the deadline passed.
pub async fn run_task(
    command: Command,
    deadline: Option<Duration>,
) -> Result<Option<std::process::Output>, TaskError> {
    match tokio::task::spawn_blocking(move || run(command, deadline)).await {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(error)) => Err(TaskError::Spawn(error)),
        Err(error) => Err(TaskError::Join(error)),
    }
}

/// [`run_task`] without the task. `Ok(None)` is a deadline, and only a deadline.
pub fn run(
    mut command: Command,
    deadline: Option<Duration>,
) -> std::io::Result<Option<std::process::Output>> {
    match deadline {
        Some(deadline) => output_within(command, deadline),
        None => command.output().map(Some),
    }
}

/// Runs `command` to completion like `Command::output`, but gives up at
/// `deadline`. `Ok(None)` means the deadline passed: the child's process
/// group has been sent SIGKILL and the child reaped.
///
/// `spawn_blocking` cannot be cancelled, so a deadline on the task alone would
/// leave the work behind: `tpi-selfupdate` is a shell script that runs `curl`,
/// and a `curl` that hangs would otherwise live on for as long as the TCP
/// connection does, one more for every refresh, on a board with 116 MB of RAM.
/// So the child is started in its own process group and the whole group is
/// killed on expiry -- killing only the script would leave its `curl` holding
/// the pipes.
///
/// The order matters in two places. The child is NOT reaped until both pipes
/// have reached end-of-file or the deadline has passed, because the pipes are
/// what a grandchild still running keeps open, and a reaped child's group id
/// can be reused: `killpg` is only ever sent while the child is still a
/// zombie, which keeps the id reserved. And everything after the pipes closes
/// is bounded by the same deadline.
///
/// What is not covered: a process that left the group on purpose (`setsid`)
/// and holds the pipes keeps the two reader threads alive until it lets go;
/// the caller does not wait for them.
pub(crate) fn output_within(
    mut command: Command,
    deadline: Duration,
) -> std::io::Result<Option<std::process::Output>> {
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::sync::mpsc::{channel, RecvTimeoutError};

    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = command.spawn()?;
    let started = Instant::now();
    let remaining = || deadline.saturating_sub(started.elapsed());

    // Drained on threads so a full pipe cannot stall the child, and each
    // reports once, at end-of-file, so the wait below has a timeout to use.
    let (done, finished) = channel::<(bool, Vec<u8>)>();
    fn drain<R: Read + Send + 'static>(
        is_stdout: bool,
        pipe: Option<R>,
        done: std::sync::mpsc::Sender<(bool, Vec<u8>)>,
    ) {
        std::thread::spawn(move || {
            let mut buffer = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut buffer);
            }
            let _ = done.send((is_stdout, buffer));
        });
    }
    drain(true, child.stdout.take(), done.clone());
    drain(false, child.stderr.take(), done);

    // The group id is the child's pid (`process_group(0)`). Sent while the
    // child is unreaped; `kill` and `wait` on the child itself follow whatever
    // `killpg` said, so nothing is left as a zombie.
    let kill = |child: &mut std::process::Child| {
        let group = nix::unistd::Pid::from_raw(child.id() as i32);
        let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
        let _ = child.kill();
        let _ = child.wait();
    };

    let (mut stdout, mut stderr) = (None, None);
    while stdout.is_none() || stderr.is_none() {
        match finished.recv_timeout(remaining()) {
            Ok((true, bytes)) => stdout = Some(bytes),
            Ok((false, bytes)) => stderr = Some(bytes),
            Err(RecvTimeoutError::Timeout) => {
                kill(&mut child);
                return Ok(None);
            }
            Err(RecvTimeoutError::Disconnected) => {
                kill(&mut child);
                return Err(std::io::Error::other(
                    "a reader of the child's output ended without a result",
                ));
            }
        }
    }

    // Both pipes are closed: the child is finished or about to be.
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(Some(std::process::Output {
                    status,
                    stdout: stdout.unwrap_or_default(),
                    stderr: stderr.unwrap_or_default(),
                }));
            }
            Ok(None) if remaining().is_zero() => {
                kill(&mut child);
                return Ok(None);
            }
            Ok(None) => std::thread::sleep(remaining().min(Duration::from_millis(50))),
            Err(e) => {
                kill(&mut child);
                return Err(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_remote_source_is_a_flag_and_a_local_one_is_not() {
        assert_eq!(location_flag(&SourceKind::Github), Some("--repo"));
        assert_eq!(location_flag(&SourceKind::Http), Some("--url"));
        assert_eq!(location_flag(&SourceKind::Local), None);
    }

    #[test]
    fn the_three_stderr_rules_pick_different_lines() {
        let stderr = "first\nosunstage: the reason\n\n";
        assert_eq!(
            stderr_reason(
                stderr,
                Some(1),
                StderrReason::Trailing {
                    when_empty: "no output"
                }
            ),
            ""
        );
        assert_eq!(
            stderr_reason(
                stderr,
                Some(1),
                StderrReason::NonEmpty {
                    prefix: "osunstage: ",
                    when_empty: "no output",
                },
            ),
            "the reason"
        );
        assert_eq!(
            stderr_reason(
                "tpi-selfupdate: cannot reach the GitHub API\ncurl: (6) Could not resolve host: api.github.com\n",
                Some(6),
                StderrReason::OrStatus { program: SELFUPDATE },
            ),
            "curl: (6) Could not resolve host: api.github.com"
        );
        assert_eq!(
            stderr_reason(
                "",
                Some(2),
                StderrReason::OrStatus {
                    program: SELFUPDATE
                }
            ),
            "/sbin/tpi-selfupdate exited 2 without saying why"
        );
        assert!(stderr_reason(
            "",
            None,
            StderrReason::OrStatus {
                program: SELFUPDATE
            }
        )
        .contains("signal"));
        assert_eq!(
            stderr_reason(
                "",
                Some(1),
                StderrReason::Trailing {
                    when_empty: "no output"
                }
            ),
            "no output"
        );
        assert_eq!(
            stderr_reason(
                "",
                None,
                StderrReason::NonEmpty {
                    prefix: "osunstage: ",
                    when_empty: "no output",
                },
            ),
            "no output"
        );
    }

    fn sh(script: &str, deadline: Option<Duration>) -> std::process::Output {
        let mut command = Command::new("sh");
        command.arg("-c").arg(script);
        run(command, deadline)
            .expect("spawns")
            .expect("no deadline, or it finished")
    }

    #[test]
    fn stdout_first_trusts_a_json_line_from_a_failed_process() {
        let output = sh("echo '{\"ok\":true}'; echo refused >&2; exit 1", None);
        let line = r#"{"ok":true}"#;
        assert_eq!(
            classify(
                &output,
                ExitRule::StdoutFirst,
                StderrReason::Trailing {
                    when_empty: "no output"
                }
            ),
            Classified::Json(line.to_string())
        );
        assert_eq!(
            classify(
                &output,
                ExitRule::StatusFirst,
                StderrReason::Trailing {
                    when_empty: "no output"
                },
            ),
            Classified::Failed("refused".to_string())
        );
        assert_eq!(
            classify(
                &output,
                ExitRule::StatusOnly,
                StderrReason::Trailing {
                    when_empty: "no output"
                }
            ),
            Classified::Failed("refused".to_string())
        );
    }

    #[test]
    fn a_zero_exit_with_no_json_line_is_success_only_when_stdout_is_ignored() {
        let output = sh("echo not-json; exit 0", None);
        assert_eq!(
            classify(
                &output,
                ExitRule::StatusOnly,
                StderrReason::Trailing {
                    when_empty: "no output"
                }
            ),
            Classified::Succeeded
        );
        assert!(matches!(
            classify(
                &output,
                ExitRule::StatusFirst,
                StderrReason::OrStatus {
                    program: SELFUPDATE
                },
            ),
            Classified::Failed(_)
        ));
    }

    /// The pid a shell wrote, waiting (bounded) for it to be there.
    fn pid_written_to(pidfile: &std::path::Path) -> i32 {
        for _ in 0..100 {
            if let Some(pid) = std::fs::read_to_string(pidfile)
                .ok()
                .and_then(|text| text.trim().parse().ok())
            {
                return pid;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the shell never wrote {}", pidfile.display());
    }

    /// Dead means gone, or a zombie waiting for an init that has not got to it
    /// yet (a container's pid 1 may never). Gives the kernel a moment.
    fn is_gone(pid: i32) -> bool {
        let running = |pid: i32| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| {
                    stat.rsplit_once(')')
                        .and_then(|(_, rest)| rest.trim_start().chars().next())
                })
                .is_some_and(|state| state != 'Z' && state != 'X')
        };
        for _ in 0..50 {
            if !running(pid) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }

    /// The child, not just the wait, ends at the deadline. A shell that runs a
    /// long `sleep` is the shape of `tpi-selfupdate` running `curl`: killing
    /// only the shell would leave the `sleep` holding the pipes.
    #[test]
    fn a_hung_child_and_its_children_are_killed_at_the_deadline() {
        let marker = tempfile::TempDir::with_prefix("hung").expect("tempdir");
        let pidfile = marker.path().join("pid");
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg(format!("sleep 30 & echo $! > {}; wait", pidfile.display()));

        let started = Instant::now();
        let out = output_within(command, Duration::from_secs(2)).expect("spawns");
        assert!(out.is_none(), "it should have timed out");
        assert!(started.elapsed() < Duration::from_secs(10));

        assert!(
            is_gone(pid_written_to(&pidfile)),
            "the grandchild is still running"
        );
    }

    /// The script exits at once and leaves its `curl` holding the pipes. The
    /// output is not complete until they close, so the wait is bounded by the
    /// deadline, not by the grandchild, and the group is still killed -- which
    /// only works because the exited script has not been reaped yet.
    #[test]
    fn a_grandchild_holding_the_pipes_after_the_child_exits_is_bounded_and_killed() {
        let marker = tempfile::TempDir::with_prefix("holder").expect("tempdir");
        let pidfile = marker.path().join("pid");
        let mut command = Command::new("sh");
        command.arg("-c").arg(format!(
            "sleep 30 & echo $! > {}; exit 0",
            pidfile.display()
        ));

        let started = Instant::now();
        let out = output_within(command, Duration::from_secs(2)).expect("spawns");
        assert!(out.is_none(), "the pipes never closed, so it timed out");
        assert!(started.elapsed() < Duration::from_secs(10));

        assert!(
            is_gone(pid_written_to(&pidfile)),
            "the grandchild is still running"
        );
    }

    #[test]
    fn a_child_that_finishes_in_time_returns_its_output() {
        let mut command = Command::new("sh");
        command.arg("-c").arg("echo out; echo err >&2; exit 3");
        let out = output_within(command, Duration::from_secs(10))
            .expect("spawns")
            .expect("finishes");
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "out\n");
        assert_eq!(String::from_utf8_lossy(&out.stderr), "err\n");
    }
}
