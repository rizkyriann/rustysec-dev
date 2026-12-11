//! Allowlisted shell templates (D2-4): read-only Git only, argument-array
//! execution, no shell interpolation anywhere. This is the ONLY module in
//! the codebase that spawns a process (grep gate, AC-3).

use crate::envelope::{Counts, ErrorCode};
use crate::{
    PreparedCall, RateLimitClass, ScopeCheck, Tool, ToolContext, ToolError, ToolOutcome, ToolSpec,
};
use rustysec_core::{Mode, RiskClass};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct ShellTemplate;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ShellArgs {
    template: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    staged: bool,
    #[serde(default = "default_max_count")]
    max_count: u64,
}
fn default_max_count() -> u64 {
    20
}

const TEMPLATES: [&str; 3] = ["git_status", "git_diff", "git_log"];

impl Tool for ShellTemplate {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "shell_template",
            description: "Run an allowlisted read-only Git template (git_status, git_diff, git_log) in a confined root.",
            parameters: json!({"type":"object","properties":{
                "template":{"type":"string","enum":["git_status","git_diff","git_log"]},
                "path":{"type":"string"},
                "staged":{"type":"boolean","default":false},
                "max_count":{"type":"integer","minimum":1,"maximum":50,"default":20}},
                "required":["template"],"additionalProperties":false}),
            risk_class: RiskClass::ShellTemplate,
            allowed_modes: &[Mode::Lab, Mode::BugBounty, Mode::Audit],
            timeout_default: Duration::from_secs(30),
            timeout_max: Duration::from_secs(300),
            rate_limit_class: RateLimitClass::Local,
        }
    }

    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: ShellArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if !TEMPLATES.contains(&a.template.as_str()) {
            return Err(ToolError::validation(format!(
                "template must be one of {}; arbitrary commands do not exist",
                TEMPLATES.join("|")
            )));
        }
        if !(1..=50).contains(&a.max_count) {
            return Err(ToolError::validation("max_count must be in 1..=50"));
        }
        if a.staged && a.template != "git_diff" {
            return Err(ToolError::validation("staged is only valid for git_diff"));
        }
        let path = a.path.clone().unwrap_or_else(|| ".".to_string());
        if path.trim().is_empty() || path.contains('\0') {
            return Err(ToolError::validation("path must be a non-empty string"));
        }
        let target = path.clone();
        Ok(PreparedCall {
            tool: "shell_template".into(),
            risk_class: RiskClass::ShellTemplate,
            target: Some(target),
            canonical_args: args.to_string(),
            normalized_args: json!({
                "template": a.template,
                "path": path,
                "staged": a.staged,
                "max_count": a.max_count,
            }),
            args_redacted: args.clone(),
            scope_check: ScopeCheck::Filesystem(vec![path]),
            cache_extra: Vec::new(),
            revalidate: false,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |ctx, resolved| run_template(&a, ctx, &resolved[0])),
        })
    }
}

pub(crate) fn git_worktree_root(start: &Path, roots: &[PathBuf]) -> Option<PathBuf> {
    let mut cur = if start.is_dir() {
        start.to_path_buf()
    } else {
        start.parent()?.to_path_buf()
    };
    loop {
        if cur.join(".git").exists() {
            return Some(cur);
        }
        if roots.iter().any(|r| &cur == r) {
            return None;
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn run_template(args: &ShellArgs, ctx: &ToolContext, resolved: &Path) -> ToolOutcome {
    if !resolved.exists() {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("path does not exist: {}", resolved.display()),
        );
    }
    let Some(worktree) = git_worktree_root(resolved, &ctx.roots) else {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            "not inside a git worktree under the configured roots",
        );
    };
    // Pathspec relative to the worktree, passed after `--` as one argv item.
    let pathspec: Option<String> = if resolved == worktree {
        None
    } else {
        resolved
            .strip_prefix(&worktree)
            .ok()
            .map(|p| p.to_string_lossy().to_string())
    };

    let mut argv: Vec<String> = vec![
        "--no-optional-locks".into(),
        "-C".into(),
        worktree.to_string_lossy().to_string(),
        "-c".into(),
        "core.pager=cat".into(),
        "-c".into(),
        "core.fsmonitor=false".into(),
        "-c".into(),
        "diff.external=".into(),
    ];
    match args.template.as_str() {
        "git_status" => {
            argv.extend(["status".into(), "--porcelain=v1".into(), "--branch".into()]);
        }
        "git_diff" => {
            argv.extend([
                "diff".into(),
                "--no-ext-diff".into(),
                "--no-textconv".into(),
            ]);
            if args.staged {
                argv.push("--staged".into());
            }
        }
        "git_log" => {
            argv.extend([
                "log".into(),
                "--oneline".into(),
                "--no-decorate".into(),
                "-n".into(),
                args.max_count.to_string(),
            ]);
        }
        _ => unreachable!("template validated in prepare"),
    }
    if let Some(spec) = &pathspec {
        argv.push("--".into());
        argv.push(spec.clone());
    }

    let mut command = Command::new("git");
    command
        .args(&argv)
        .current_dir(&worktree)
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )
        .env(
            "HOME",
            std::env::var("HOME").unwrap_or_else(|_| "/nonexistent".into()),
        )
        .env("LANG", "C.UTF-8")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("PAGER", "cat")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return ToolOutcome::error(
                ErrorCode::ToolMissing,
                "git executable not found on PATH; install git to use shell templates",
            );
        }
        Err(e) => {
            return ToolOutcome::error(ErrorCode::ToolFailed, format!("cannot start git: {e}"));
        }
    };

    let cap = ctx.capture_cap_bytes;
    let stdout_thread = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut truncated = false;
            loop {
                match out.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len() < cap {
                            let take = (cap - buf.len()).min(n);
                            buf.extend_from_slice(&chunk[..take]);
                            if take < n {
                                truncated = true;
                            }
                        } else {
                            truncated = true;
                        }
                    }
                    Err(_) => break,
                }
            }
            (buf, truncated)
        })
    });
    let stderr_thread = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.by_ref().take(64 * 1024).read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + ctx.timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if ctx.cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return ToolOutcome::error(ErrorCode::Timeout, "cancelled by user");
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let mut outcome = ToolOutcome::error(
                        ErrorCode::Timeout,
                        format!(
                            "{} timed out after {}s and was killed",
                            args.template,
                            ctx.timeout.as_secs()
                        ),
                    );
                    outcome.exit_status = None;
                    return outcome;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                return ToolOutcome::error(
                    ErrorCode::ToolFailed,
                    format!("cannot wait for git: {e}"),
                );
            }
        }
    };
    let exit_status = status.and_then(|s| s.code()).map(|c| c as i64);
    let (stdout, truncated) = stdout_thread
        .and_then(|t| t.join().ok())
        .unwrap_or_default();
    let stderr = stderr_thread
        .and_then(|t| t.join().ok())
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&stdout).to_string();
    let secret = crate::contains_secret_patterns(&text);
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len() as u64;

    let mut raw = stdout.clone();
    if !stderr.is_empty() {
        raw.extend_from_slice(b"\n[stderr]\n");
        raw.extend_from_slice(&stderr);
    }
    let raw_truncated = truncated || raw.len() > cap;
    raw.truncate(cap);

    if exit_status != Some(0) {
        let mut outcome = ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!(
                "{} exited with status {}: {}",
                args.template,
                exit_status
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".into()),
                rustysec_core::redact::truncate(&String::from_utf8_lossy(&stderr), 200)
            ),
        );
        outcome.raw = raw;
        outcome.raw_truncated = raw_truncated;
        outcome.exit_status = exit_status;
        outcome.contains_secret_patterns = secret;
        return outcome;
    }

    // Filtering depth (plan §8): per-template deterministic shaping;
    // full output stays in evidence raw.
    let clean = |l: &str, cap: usize| {
        rustysec_core::redact::truncate(&rustysec_core::redact::redact(l), cap)
    };
    let (summary, data, counts) = match args.template.as_str() {
        "git_status" => {
            let mut branch: Option<String> = None;
            let mut by_state: std::collections::BTreeMap<&str, u64> = Default::default();
            let mut paths: Vec<Value> = Vec::new();
            let mut changed: u64 = 0;
            for line in &lines {
                if let Some(rest) = line.strip_prefix("## ") {
                    branch = Some(clean(rest, 120));
                    continue;
                }
                if line.len() < 3 {
                    continue;
                }
                changed += 1;
                let (x, y) = (line.as_bytes()[0] as char, line.as_bytes()[1] as char);
                let state = if x == '?' && y == '?' {
                    "untracked"
                } else if x == 'U' || y == 'U' || (x == 'A' && y == 'A') || (x == 'D' && y == 'D') {
                    "conflicted"
                } else if x == 'R' || y == 'R' {
                    "renamed"
                } else if x == 'A' || y == 'A' {
                    "added"
                } else if x == 'D' || y == 'D' {
                    "deleted"
                } else {
                    "modified"
                };
                *by_state.entry(state).or_default() += 1;
                if paths.len() < 20 {
                    paths.push(json!({"state": state, "path": clean(&line[3..], 200)}));
                }
            }
            let shown = paths.len() as u64;
            (
                if changed == 0 {
                    "git status: clean tree".to_string()
                } else {
                    format!("git status: {changed} changed path(s)")
                },
                json!({
                    "template": "git_status",
                    "branch": branch,
                    "counts_by_state": by_state,
                    "paths": paths,
                }),
                Counts::new(changed, shown),
            )
        }
        "git_diff" => {
            let mut files: Vec<Value> = Vec::new();
            let mut current: Option<(String, u64, u64)> = None;
            let mut added_total: u64 = 0;
            let mut removed_total: u64 = 0;
            let mut files_total: u64 = 0;
            let mut hunks: Vec<String> = Vec::new();
            for line in &lines {
                if let Some(rest) = line.strip_prefix("diff --git ") {
                    files_total += 1;
                    if let Some((path, a, r)) = current.take()
                        && files.len() < 20
                    {
                        files.push(json!({"path": path, "added": a, "removed": r}));
                    }
                    // "a/<path> b/<path>": report the b-side path.
                    let path = rest.rsplit(" b/").next().unwrap_or(rest).to_string();
                    current = Some((clean(&path, 200), 0, 0));
                    continue;
                }
                if line.starts_with('+') && !line.starts_with("+++") {
                    added_total += 1;
                    if let Some((_, a, _)) = &mut current {
                        *a += 1;
                    }
                } else if line.starts_with('-') && !line.starts_with("---") {
                    removed_total += 1;
                    if let Some((_, _, r)) = &mut current {
                        *r += 1;
                    }
                }
                if (line.starts_with('+') || line.starts_with('-') || line.starts_with("@@"))
                    && hunks.len() < 40
                {
                    hunks.push(clean(line, 200));
                }
            }
            if let Some((path, a, r)) = current.take()
                && files.len() < 20
            {
                files.push(json!({"path": path, "added": a, "removed": r}));
            }
            let shown = hunks.len() as u64;
            (
                format!("git diff: +{added_total} -{removed_total} lines in {files_total} file(s)"),
                json!({
                    "template": "git_diff",
                    "added": added_total,
                    "removed": removed_total,
                    "files": files,
                    "files_total": files_total,
                    "hunks": hunks,
                }),
                Counts::new(added_total + removed_total, shown),
            )
        }
        _ => {
            // git_log: subject lines only, capped (plan §8). The
            // template already requests --oneline; split hash/subject
            // and truncate subjects so bodies can never leak in.
            let cap = (args.max_count as usize).min(20);
            let commits: Vec<Value> = lines
                .iter()
                .take(cap)
                .map(|line| {
                    let (hash, subject) = line.split_once(' ').unwrap_or((line, ""));
                    json!({"hash": hash, "subject": clean(subject, 120)})
                })
                .collect();
            let shown = commits.len() as u64;
            (
                format!("git log: {total} commit(s)"),
                json!({"template": "git_log", "commits": commits}),
                Counts::new(total, shown),
            )
        }
    };
    let mut outcome = ToolOutcome::ok(summary, data, counts, raw);
    outcome.raw_truncated = raw_truncated;
    outcome.contains_secret_patterns = secret;
    outcome.exit_status = exit_status;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_tools::tests::gate_for;
    use crate::policy::{ApprovalDecision, ApprovalHandler, ApprovalRequest, DenyAll};
    use rustysec_core::Mode;

    struct ApproveOnce;
    impl ApprovalHandler for ApproveOnce {
        fn request(&mut self, _r: &ApprovalRequest) -> ApprovalDecision {
            ApprovalDecision::Once
        }
    }

    fn git(args: &[&str], dir: &Path) {
        let ok = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(ok, "git {args:?} failed in test setup");
    }

    #[test]
    fn git_templates_require_approval_and_run_argv_only() {
        if Command::new("git").arg("--version").output().is_err() {
            return; // git absent: tool-missing path covered by spawn error
        }
        let dir = tempfile::tempdir().unwrap();
        git(&["init", "-q"], dir.path());
        std::fs::write(dir.path().join("a.txt"), "hello\n").unwrap();
        git(&["add", "a.txt"], dir.path());
        git(&["commit", "-qm", "init"], dir.path());
        std::fs::write(dir.path().join("a.txt"), "hello\nworld\n").unwrap();

        let mut gate = gate_for(dir.path(), Mode::Audit);
        gate.set_task("task_TEST");
        // Assisted + shell-template: denial blocks, nothing executes.
        let mut deny = DenyAll;
        let out = gate.process(
            "shell_template",
            r#"{"template":"git_status"}"#,
            &mut deny,
            0,
        );
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        assert_eq!(out.envelope.error_code, Some(ErrorCode::ApprovalDenied));

        let mut approve = ApproveOnce;
        let out = gate.process(
            "shell_template",
            r#"{"template":"git_status"}"#,
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert!(out.envelope.summary.contains("1 changed"));
        let out = gate.process(
            "shell_template",
            r#"{"template":"git_log","max_count":5}"#,
            &mut approve,
            0,
        );
        assert_eq!(out.envelope.status, crate::Status::Ok);
        assert!(out.envelope.data.to_string().contains("init"));
    }

    #[test]
    fn template_injection_attempts_are_inert() {
        let dir = tempfile::tempdir().unwrap();
        let mut gate = gate_for(dir.path(), Mode::Audit);
        gate.set_task("task_TEST");
        let mut approve = ApproveOnce;
        for args in [
            r#"{"template":"git_status; rm -rf /"}"#,
            r#"{"template":"$(id)"}"#,
            r#"{"template":"git_log","max_count":99999}"#,
            r#"{"template":"git_diff","path":"--upload-pack=touch pwned"}"#,
            r#"{"template":"git_status","path":"../../etc"}"#,
            r#"{"template":"git_status","command":"id"}"#,
        ] {
            let out = gate.process("shell_template", args, &mut approve, 0);
            assert_ne!(
                out.envelope.status,
                crate::Status::Ok,
                "injection must not succeed: {args} -> {}",
                out.envelope.summary
            );
        }
        assert!(!dir.path().join("pwned").exists());
    }
    #[test]
    fn git_filtering_depth_large_outputs() {
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        git(&["init", "-q"], dir.path());
        std::fs::write(dir.path().join("tracked.txt"), "seed\n").unwrap();
        git(&["add", "tracked.txt"], dir.path());
        git(&["commit", "-qm", "seed subject"], dir.path());
        for i in 0..25 {
            git(
                &[
                    "commit",
                    "-q",
                    "--allow-empty",
                    "-m",
                    &format!("subject {i}"),
                ],
                dir.path(),
            );
        }
        for i in 0..60 {
            std::fs::write(dir.path().join(format!("untracked{i:02}.txt")), "x").unwrap();
        }
        let big: String = (0..400).map(|i| format!("changed line {i}\n")).collect();
        std::fs::write(dir.path().join("tracked.txt"), big).unwrap();

        let mut gate = gate_for(dir.path(), Mode::Audit);
        gate.set_task("task_TEST");
        let mut approve = ApproveOnce;

        let out = gate.process(
            "shell_template",
            r#"{"template":"git_status"}"#,
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["counts_by_state"]["untracked"], 60);
        assert_eq!(out.envelope.data["counts_by_state"]["modified"], 1);
        assert!(out.envelope.data["paths"].as_array().unwrap().len() <= 20);
        assert!(out.envelope.counts.truncated);
        let est = rustysec_token::estimate_tokens(&out.envelope.data.to_string());
        assert!(
            est <= 450,
            "git_status data estimate {est} over ~300 target"
        );

        let out = gate.process(
            "shell_template",
            r#"{"template":"git_diff"}"#,
            &mut approve,
            0,
        );
        assert_eq!(out.envelope.data["added"], 400);
        assert_eq!(out.envelope.data["files"][0]["path"], "tracked.txt");
        assert_eq!(out.envelope.data["files"][0]["added"], 400);
        assert!(out.envelope.data["hunks"].as_array().unwrap().len() <= 40);
        let est = rustysec_token::estimate_tokens(&out.envelope.data.to_string());
        assert!(est <= 900, "git_diff data estimate {est} over ~600 target");

        let out = gate.process(
            "shell_template",
            r#"{"template":"git_log","max_count":50}"#,
            &mut approve,
            0,
        );
        let commits = out.envelope.data["commits"].as_array().unwrap();
        assert!(commits.len() <= 20, "subject-only cap");
        assert!(
            commits[0]["subject"]
                .as_str()
                .unwrap()
                .starts_with("subject")
        );
        assert!(out.envelope.counts.truncated);
        let est = rustysec_token::estimate_tokens(&out.envelope.data.to_string());
        assert!(est <= 450, "git_log data estimate {est} over ~300 target");
    }
}
