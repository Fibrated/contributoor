//! Deterministic local PR preflight gate (git hygiene, diff safety, anti-slop prose,
//! and opt-in confined guardrail script execution).

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::brand::schema_id;
use crate::contract::{
    LoadedLocalContract, conventional_title_re, is_single_scope, issue_link_re, load_local_contract,
};
use crate::error::AppError;
use crate::sanitize::{
    resolve_confined_path, strip_windows_verbatim, validate_relative_path_syntax,
};

const BINARY_WARN_BYTES: u64 = 100 * 1024;
const BINARY_FAIL_BYTES: u64 = 512 * 1024;

const SLOP_PHRASES: &[&str] = &[
    "comprehensive",
    "robust",
    "seamlessly",
    "leverages",
    "streamlines",
    "enhances overall",
    "delves into",
    "it is worth noting",
    "in order to facilitate",
    "this pull request aims to",
    "key improvements",
    "executive summary",
    "holistic",
    "cutting-edge",
    "ensuring seamless",
    "maintaining backwards compatibility across the board",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Pass,
    Warn,
    Fail,
}

impl Severity {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightFinding {
    pub check: String,
    pub severity: Severity,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightCounts {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub schema: String,
    pub status: String,
    pub passed: bool,
    pub strict: bool,
    pub repo_root: Option<String>,
    pub base_ref: Option<String>,
    pub contract_source: String,
    pub counts: PreflightCounts,
    pub findings: Vec<PreflightFinding>,
}

impl PreflightReport {
    pub fn new(
        findings: Vec<PreflightFinding>,
        strict: bool,
        repo_root: Option<String>,
        base_ref: Option<String>,
        contract_source: String,
    ) -> Self {
        let pass = findings
            .iter()
            .filter(|f| f.severity == Severity::Pass)
            .count();
        let warn = findings
            .iter()
            .filter(|f| f.severity == Severity::Warn)
            .count();
        let fail = findings
            .iter()
            .filter(|f| f.severity == Severity::Fail)
            .count();
        let passed = fail == 0 && (!strict || warn == 0);
        let status = if passed {
            "READY".to_string()
        } else {
            "BLOCKED".to_string()
        };
        Self {
            schema: schema_id("preflight"),
            status,
            passed,
            strict,
            repo_root,
            base_ref,
            contract_source,
            counts: PreflightCounts { pass, warn, fail },
            findings,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PreflightRequest {
    pub repo_path: Option<PathBuf>,
    pub base_ref: Option<String>,
    pub contract_path: Option<PathBuf>,
    pub title: Option<String>,
    pub body: Option<String>,
    pub require_issue: Option<bool>,
    pub single_scope: Option<bool>,
    pub allow_long: bool,
    pub allow_changesets: Option<bool>,
    pub allow_detached: bool,
    pub forbid_terms: Vec<String>,
    pub max_lines: Option<usize>,
    pub max_files: Option<usize>,
    pub max_body_words: Option<usize>,
    pub check_identity: bool,
    pub run_guardrails: bool,
    pub guardrails_timeout_secs: u64,
    pub strict: bool,
}

pub fn run_preflight(req: &PreflightRequest) -> Result<PreflightReport, AppError> {
    let has_text_inputs = req.title.is_some() || req.body.is_some();

    let resolved_git = if let Some(ref explicit) = req.repo_path {
        Some(discover_git_context(explicit)?)
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| AppError::Io(format!("Couldn't determine current directory: {e}")))?;
        match discover_git_context(&cwd) {
            Ok(ctx) => Some(ctx),
            Err(err) => {
                if has_text_inputs {
                    None
                } else {
                    return Err(err);
                }
            }
        }
    };

    let contract = if let Some((ref root, _)) = resolved_git {
        load_local_contract(root, req.contract_path.as_deref())?
    } else if let Some(ref explicit_contract) = req.contract_path {
        load_local_contract(Path::new("."), Some(explicit_contract.as_path()))?
    } else {
        LoadedLocalContract::default()
    };

    let max_lines = req.max_lines.unwrap_or(contract.max_lines);
    let max_files = req.max_files.unwrap_or(contract.max_files);
    let max_body_words = req.max_body_words.unwrap_or(contract.max_body_words);
    let single_scope = req.single_scope.unwrap_or(contract.single_scope);
    let allow_changesets = req.allow_changesets.unwrap_or(contract.allow_changesets);
    let require_issue = req.require_issue.or(contract.require_linked_issue);
    let conventional_titles = contract.conventional_titles;

    let mut forbid_terms = contract.forbid_terms.clone();
    for term in &req.forbid_terms {
        if !forbid_terms.iter().any(|t| t.eq_ignore_ascii_case(term)) {
            forbid_terms.push(term.clone());
        }
    }

    let mut findings = Vec::new();
    let mut used_base_ref = None;

    if let Some((ref root, ref branch)) = resolved_git {
        let (base_ref, git_findings) = check_git_repo(
            root,
            branch,
            req.base_ref.as_deref(),
            contract.base_branch.as_deref(),
            &GitCheckOptions {
                forbid_terms: &forbid_terms,
                ignore_diff_paths: &contract.ignore_diff_paths,
                guardrails_scripts: &contract.guardrails_scripts,
                allow_changesets,
                allow_detached: req.allow_detached,
                max_lines,
                max_files,
                check_identity: req.check_identity,
                run_guardrails: req.run_guardrails,
                guardrails_timeout_secs: req.guardrails_timeout_secs.clamp(5, 3600),
            },
        )?;
        used_base_ref = Some(base_ref);
        findings.extend(git_findings);
    }

    if let Some(ref title) = req.title {
        findings.extend(check_title(title, conventional_titles, single_scope));
    }

    if let Some(ref body) = req.body {
        findings.extend(check_body(
            body,
            req.title.as_deref(),
            require_issue,
            req.allow_long,
            max_body_words,
            &forbid_terms,
        ));
    }

    if findings.is_empty() {
        return Err(AppError::Usage(
            "Nothing to check; run inside a git repository or pass --repo, --title, or --body-file."
                .into(),
        ));
    }

    Ok(PreflightReport::new(
        findings,
        req.strict,
        resolved_git.map(|(p, _)| p.display().to_string()),
        used_base_ref,
        contract.source,
    ))
}

struct GitCheckOptions<'a> {
    forbid_terms: &'a [String],
    ignore_diff_paths: &'a [String],
    guardrails_scripts: &'a [String],
    allow_changesets: bool,
    allow_detached: bool,
    max_lines: usize,
    max_files: usize,
    check_identity: bool,
    run_guardrails: bool,
    guardrails_timeout_secs: u64,
}

fn has_git_marker_in_ancestors(start: &Path) -> bool {
    if std::env::var_os("GIT_DIR").is_some() {
        return true;
    }
    let abs = start.canonicalize().unwrap_or_else(|_| start.to_path_buf());
    abs.ancestors().any(|dir| dir.join(".git").exists())
}

fn discover_git_context(start: &Path) -> Result<(PathBuf, String), AppError> {
    if !start.exists() {
        return Err(AppError::Git(format!(
            "Couldn't find directory '{}'; verify the path passed to --repo.",
            start.display()
        )));
    }
    if !has_git_marker_in_ancestors(start) {
        return Err(AppError::Git(format!(
            "Couldn't find a git repository at '{}'; run inside a checkout or pass --repo <path>.",
            start.display()
        )));
    }
    // Single subprocess fetches both the worktree/repo root and current branch name.
    let out = git_cmd(
        start,
        &["rev-parse", "--show-toplevel", "--abbrev-ref", "HEAD"],
    )?;
    if !out.success {
        return Err(AppError::Git(format!(
            "Couldn't find a git repository at '{}'; run inside a checkout or pass --repo <path>.",
            start.display()
        )));
    }
    let mut lines = out.stdout.lines();
    let root = lines.next().unwrap_or("").trim();
    if root.is_empty() {
        return Err(AppError::Git(format!(
            "Couldn't determine git repository root at '{}'.",
            start.display()
        )));
    }
    let branch = lines.next().unwrap_or("HEAD").trim().to_string();
    Ok((PathBuf::from(root), branch))
}

struct CmdOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

fn git_cmd(repo_root: &Path, args: &[&str]) -> Result<CmdOutput, AppError> {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo_root)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            AppError::Git(format!(
                "Couldn't run `git` ({e}); ensure git is installed and on PATH."
            ))
        })?;
    Ok(CmdOutput {
        success: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

pub fn validate_git_ref(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::Usage(
            "Base ref cannot be empty; pass a branch or ref like --base origin/main.".into(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(AppError::Security(format!(
            "Refused git ref '{trimmed}'; refs cannot start with '-'."
        )));
    }
    if trimmed.contains("..")
        || trimmed.contains("@{")
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::Security(format!(
            "Refused unsafe git ref '{trimmed}'."
        )));
    }
    Ok(trimmed.to_string())
}

fn resolve_base_ref(
    repo_root: &Path,
    explicit_base: Option<&str>,
    contract_base: Option<&str>,
    current_branch: &str,
) -> Result<String, AppError> {
    if let Some(raw) = explicit_base {
        return validate_git_ref(raw);
    }

    // One `for-each-ref` call replaces up to a dozen sequential `rev-parse` spawns.
    let refs_out = git_cmd(
        repo_root,
        &[
            "for-each-ref",
            "--format=%(refname)%09%(refname:short)%09%(symref:short)",
            "refs/heads",
            "refs/remotes",
        ],
    )?;

    let mut available_refs = BTreeSet::new();
    let mut upstream_head = None;
    let mut origin_head = None;

    for line in refs_out.stdout.lines() {
        let mut parts = line.split('\t');
        let full = parts.next().unwrap_or("").trim();
        let short = parts.next().unwrap_or("").trim();
        let symref = parts.next().unwrap_or("").trim();
        if symref.is_empty() {
            if !short.is_empty() {
                available_refs.insert(short.to_string());
            }
            if !full.is_empty() {
                available_refs.insert(full.to_string());
            }
        }
        if full == "refs/remotes/upstream/HEAD" && !symref.is_empty() {
            upstream_head = Some(symref.to_string());
        }
        if full == "refs/remotes/origin/HEAD" && !symref.is_empty() {
            origin_head = Some(symref.to_string());
        }
    }

    let mut candidates: Vec<String> = Vec::new();
    if let Some(cb) = contract_base
        && let Ok(valid) = validate_git_ref(cb)
    {
        if !valid.starts_with("upstream/")
            && !valid.starts_with("origin/")
            && !valid.starts_with("refs/")
        {
            candidates.push(format!("upstream/{valid}"));
            candidates.push(format!("origin/{valid}"));
        }
        candidates.push(valid);
    }

    if let Some(uh) = upstream_head {
        candidates.push(uh);
    }
    if let Some(oh) = origin_head {
        candidates.push(oh);
    }

    for fallback in [
        "upstream/main",
        "upstream/dev",
        "upstream/master",
        "origin/main",
        "origin/dev",
        "origin/master",
        "main",
        "dev",
        "master",
    ] {
        candidates.push(fallback.to_string());
    }

    let mut seen = BTreeSet::new();
    for cand in candidates {
        if !seen.insert(cand.clone())
            || cand == current_branch
            || cand.strip_prefix("refs/heads/") == Some(current_branch)
        {
            continue;
        }
        if available_refs.contains(&cand) {
            return Ok(cand);
        }
    }

    Err(AppError::Git(format!(
        "Couldn't auto-detect a base branch in '{}'; fetch your remote or pass --base <ref>.",
        repo_root.display()
    )))
}

fn check_git_repo(
    repo_root: &Path,
    branch: &str,
    explicit_base: Option<&str>,
    contract_base: Option<&str>,
    opts: &GitCheckOptions<'_>,
) -> Result<(String, Vec<PreflightFinding>), AppError> {
    let mut findings = Vec::new();

    // 1. Base ref resolution
    let base_ref = resolve_base_ref(repo_root, explicit_base, contract_base, branch)?;
    let range_two_dot = format!("{base_ref}..HEAD");
    let range_three_dot = format!("{base_ref}...HEAD");

    // 2. Branch check (rejects default base names as well as configured/resolved base branch)
    let is_configured_base = |cand: &str| {
        let bare = cand
            .strip_prefix("refs/heads/")
            .or_else(|| {
                cand.strip_prefix("refs/remotes/")
                    .and_then(|rest| rest.split_once('/').map(|(_, b)| b))
            })
            .or_else(|| cand.strip_prefix("origin/"))
            .or_else(|| cand.strip_prefix("upstream/"))
            .unwrap_or(cand);
        bare == branch
    };
    let on_base_branch = matches!(branch, "main" | "master" | "dev" | "HEAD")
        || is_configured_base(&base_ref)
        || contract_base.is_some_and(is_configured_base);

    if branch == "HEAD" && opts.allow_detached {
        findings.push(PreflightFinding {
            check: "git-branch".into(),
            severity: Severity::Pass,
            message: "Detached HEAD allowed (--allow-detached).".into(),
            details: Vec::new(),
        });
    } else if on_base_branch {
        findings.push(PreflightFinding {
            check: "git-branch".into(),
            severity: Severity::Fail,
            message: format!("Currently on `{branch}`. Open PRs from a dedicated topic branch."),
            details: Vec::new(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "git-branch".into(),
            severity: Severity::Pass,
            message: format!("On topic branch `{branch}`."),
            details: Vec::new(),
        });
    }

    // 3. Run read-only git queries concurrently to minimize subprocess wall-clock latency.
    let (status_res, log_res, diff_res, identity_cfg_res) = std::thread::scope(|scope| {
        let h_status = scope.spawn(|| git_cmd(repo_root, &["status", "--porcelain"]));
        let h_log = scope.spawn(|| {
            git_cmd(
                repo_root,
                &[
                    "-c",
                    "log.showSignature=false",
                    "log",
                    "--format=%P%x09%ae",
                    &range_two_dot,
                    "--",
                ],
            )
        });
        let h_diff = scope.spawn(|| {
            git_cmd(
                repo_root,
                &[
                    "-c",
                    "core.quotepath=false",
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                    "--no-renames",
                    "--numstat",
                    "-p",
                    "-U0",
                    "--no-color",
                    &range_three_dot,
                    "--",
                ],
            )
        });
        let h_id = opts.check_identity.then(|| {
            scope.spawn(|| {
                git_cmd(
                    repo_root,
                    &["config", "--get-regexp", r"^user\.(name|email)$"],
                )
            })
        });

        let status = h_status.join().expect("status thread panicked");
        let log = h_log.join().expect("log thread panicked");
        let diff = h_diff.join().expect("diff thread panicked");
        let id = h_id.map(|h| h.join().expect("identity thread panicked"));
        (status, log, diff, id)
    });

    let status_out = status_res?;
    if !status_out.success {
        return Err(AppError::Git(format!(
            "Couldn't inspect git working tree status in '{}': {}",
            repo_root.display(),
            status_out.stderr.trim()
        )));
    }
    let log_out = log_res?;
    if !log_out.success {
        return Err(AppError::Git(format!(
            "Couldn't find base ref '{base_ref}' in '{}'; fetch upstream or pass --base <ref>.",
            repo_root.display()
        )));
    }
    let diff_out = diff_res?;
    if !diff_out.success {
        return Err(AppError::Git(format!(
            "Couldn't compute git diff against '{base_ref}' in '{}' ({}); ensure the branches share history or pass --base <ref>.",
            repo_root.display(),
            diff_out.stderr.trim()
        )));
    }

    // Working tree cleanliness
    let dirty: Vec<String> = status_out
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    if dirty.is_empty() {
        findings.push(PreflightFinding {
            check: "git-clean".into(),
            severity: Severity::Pass,
            message: "Working tree is clean.".into(),
            details: Vec::new(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "git-clean".into(),
            severity: Severity::Warn,
            message: format!(
                "Working tree has {} uncommitted or untracked path(s).",
                dirty.len()
            ),
            details: dirty.into_iter().take(8).collect(),
        });
    }

    // Commits ahead, merge commits, and commit author emails from single `git log`.
    let mut commit_count = 0usize;
    let mut merge_count = 0usize;
    let mut commit_emails = BTreeSet::new();
    for line in log_out.stdout.lines() {
        if line.is_empty() {
            continue;
        }
        commit_count += 1;
        let (parents, email) = line.split_once('\t').unwrap_or((line, ""));
        if parents.split_whitespace().count() >= 2 {
            merge_count += 1;
        }
        let clean_email = email.trim().to_ascii_lowercase();
        if !clean_email.is_empty() {
            commit_emails.insert(clean_email);
        }
    }

    if commit_count == 0 {
        findings.push(PreflightFinding {
            check: "git-commits".into(),
            severity: Severity::Fail,
            message: format!("No commits ahead of `{base_ref}`."),
            details: Vec::new(),
        });
        return Ok((base_ref, findings));
    }

    if merge_count > 0 {
        findings.push(PreflightFinding {
            check: "git-rebase".into(),
            severity: Severity::Fail,
            message: format!(
                "Found {merge_count} merge commit(s) between `{base_ref}` and HEAD. Rebase cleanly instead."
            ),
            details: Vec::new(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "git-rebase".into(),
            severity: Severity::Pass,
            message: format!("{commit_count} clean non-merge commit(s) ahead of `{base_ref}`."),
            details: Vec::new(),
        });
    }

    // Optional git identity check
    if let Some(id_res) = identity_cfg_res {
        findings.push(check_git_identity_from_output(&id_res?, commit_emails));
    }

    // Split combined `--numstat -p` output into numstat section and unified patch section.
    // Track `in_hunk` explicitly so added lines starting with `++ b/...` or `++` can never
    // spoof `current_file` or be silently skipped as `+++` diff headers.
    let mut added_total = 0usize;
    let mut deleted_total = 0usize;
    let mut changed_files: Vec<String> = Vec::new();
    let mut binary_files: Vec<String> = Vec::new();
    let mut in_patch = false;
    let mut in_hunk = false;

    let forbid_regexes: Vec<(String, Regex)> = opts
        .forbid_terms
        .iter()
        .filter_map(|t| compile_forbid_regex(t).map(|r| (t.trim().to_string(), r)))
        .collect();

    let mut current_file = String::new();
    let mut debug_hits = Vec::new();
    let mut secret_hits = Vec::new();
    let mut local_path_hits = Vec::new();
    let mut forbid_hits = Vec::new();

    for line in diff_out.stdout.lines() {
        if !in_patch {
            if line.starts_with("diff --git ") {
                in_patch = true;
                in_hunk = false;
                current_file.clear();
                continue;
            }
            if line.trim().is_empty() {
                continue;
            }
            let mut parts = line.splitn(3, '\t');
            if let (Some(add_s), Some(del_s), Some(raw_path)) =
                (parts.next(), parts.next(), parts.next())
            {
                let path = unquote_git_path(raw_path);
                if add_s == "-" && del_s == "-" {
                    binary_files.push(path.clone());
                } else {
                    if let Ok(a) = add_s.parse::<usize>() {
                        added_total += a;
                    }
                    if let Ok(d) = del_s.parse::<usize>() {
                        deleted_total += d;
                    }
                }
                changed_files.push(path);
            }
            continue;
        }

        if line.starts_with("diff --git ") {
            in_hunk = false;
            current_file.clear();
            continue;
        }

        if !in_hunk {
            if let Some(raw_rhs) = line.strip_prefix("+++ ") {
                // Git appends a trailing tab when filenames contain spaces, and wraps paths
                // containing quotes/backslashes/control chars in C-style `"..."` quotes.
                let rhs = raw_rhs.trim_end_matches('\t');
                if rhs == "/dev/null" {
                    current_file.clear();
                } else {
                    let unquoted = unquote_git_path(rhs);
                    current_file = unquoted.strip_prefix("b/").unwrap_or(&unquoted).to_string();
                }
            } else if line.starts_with("@@ ") {
                in_hunk = true;
            }
            continue;
        }

        if line.starts_with("@@ ") {
            continue;
        }
        let Some(added) = line.strip_prefix('+') else {
            continue;
        };
        if is_ignored_path(&current_file, opts.ignore_diff_paths) {
            continue;
        }

        if let Some(label) = detect_debug_artifact(&current_file, added) {
            debug_hits.push(format!(
                "{current_file}: {label} -> {}",
                truncate_chars(added.trim(), 80)
            ));
        }
        if let Some((kind, redacted)) = detect_secret(added) {
            secret_hits.push(format!("{current_file}: {kind} ({redacted})"));
        }
        if let Some(leaked) = detect_local_path(added) {
            local_path_hits.push(format!("{current_file}: {leaked}"));
        }
        for (term, re) in &forbid_regexes {
            if re.is_match(added) {
                forbid_hits.push(format!(
                    "{current_file}: forbidden `{term}` -> {}",
                    truncate_chars(added.trim(), 80)
                ));
            }
        }
    }

    let total_lines = added_total + deleted_total;
    if changed_files.len() > opts.max_files || total_lines > opts.max_lines {
        findings.push(PreflightFinding {
            check: "diff-scope".into(),
            severity: Severity::Warn,
            message: format!(
                "Large diff (+{added_total}/-{deleted_total} across {} file(s); thresholds: <= {} lines, <= {} files).",
                changed_files.len(),
                opts.max_lines,
                opts.max_files
            ),
            details: changed_files.iter().take(12).cloned().collect(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "diff-scope".into(),
            severity: Severity::Pass,
            message: format!(
                "Focused diff: +{added_total}/-{deleted_total} across {} file(s).",
                changed_files.len()
            ),
            details: Vec::new(),
        });
    }

    // Unexpected .changeset/ files
    if !opts.allow_changesets {
        let changesets: Vec<String> = changed_files
            .iter()
            .filter(|f| f.starts_with(".changeset/"))
            .cloned()
            .collect();
        if !changesets.is_empty() {
            findings.push(PreflightFinding {
                check: "no-changesets".into(),
                severity: Severity::Fail,
                message: "Unexpected `.changeset/` file(s) added.".into(),
                details: changesets,
            });
        }
    }

    // Oversized binary audit
    if !binary_files.is_empty() {
        let mut fail_bins = Vec::new();
        let mut warn_bins = Vec::new();
        for bin_path in &binary_files {
            if let Some(size) = head_blob_size(repo_root, bin_path) {
                let kib = size / 1024;
                if size > BINARY_FAIL_BYTES {
                    fail_bins.push(format!("{bin_path} ({kib} KiB)"));
                } else if size > BINARY_WARN_BYTES {
                    warn_bins.push(format!("{bin_path} ({kib} KiB)"));
                }
            }
        }
        if !fail_bins.is_empty() {
            findings.push(PreflightFinding {
                check: "diff-binary-size".into(),
                severity: Severity::Fail,
                message: format!(
                    "Detected {} oversized binary file(s) (> {} KiB) in diff.",
                    fail_bins.len(),
                    BINARY_FAIL_BYTES / 1024
                ),
                details: fail_bins,
            });
        } else if !warn_bins.is_empty() {
            findings.push(PreflightFinding {
                check: "diff-binary-size".into(),
                severity: Severity::Warn,
                message: format!(
                    "Detected {} large binary file(s) (> {} KiB) in diff.",
                    warn_bins.len(),
                    BINARY_WARN_BYTES / 1024
                ),
                details: warn_bins,
            });
        }
    }

    // Lockfile churn check
    if let Some(lock_finding) = check_lockfile_churn(&changed_files) {
        findings.push(lock_finding);
    }

    if debug_hits.is_empty() {
        findings.push(PreflightFinding {
            check: "diff-debug-artifacts".into(),
            severity: Severity::Pass,
            message: "No stray debug prints or conflict markers in diff.".into(),
            details: Vec::new(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "diff-debug-artifacts".into(),
            severity: Severity::Fail,
            message: format!(
                "Detected {} stray debug statement(s) or merge conflict marker(s) in added lines.",
                debug_hits.len()
            ),
            details: debug_hits.into_iter().take(10).collect(),
        });
    }

    if secret_hits.is_empty() {
        findings.push(PreflightFinding {
            check: "diff-secrets".into(),
            severity: Severity::Pass,
            message: "No high-confidence secrets or private keys in diff.".into(),
            details: Vec::new(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "diff-secrets".into(),
            severity: Severity::Fail,
            message: format!(
                "Detected {} potential secret(s) or private key(s) in added lines.",
                secret_hits.len()
            ),
            details: secret_hits.into_iter().take(10).collect(),
        });
    }

    if local_path_hits.is_empty() {
        findings.push(PreflightFinding {
            check: "diff-local-paths".into(),
            severity: Severity::Pass,
            message: "No leaked local filesystem paths in diff.".into(),
            details: Vec::new(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "diff-local-paths".into(),
            severity: Severity::Fail,
            message: format!(
                "Detected {} leaked local user path(s) in added lines.",
                local_path_hits.len()
            ),
            details: local_path_hits.into_iter().take(10).collect(),
        });
    }

    if !forbid_hits.is_empty() {
        findings.push(PreflightFinding {
            check: "diff-forbidden-terms".into(),
            severity: Severity::Fail,
            message: format!(
                "Detected {} forbidden repo term(s) in added lines.",
                forbid_hits.len()
            ),
            details: forbid_hits.into_iter().take(10).collect(),
        });
    }

    // 8. Guardrails script detection / opt-in execution
    if let Some(guard_finding) = handle_guardrails(
        repo_root,
        opts.guardrails_scripts,
        opts.run_guardrails,
        opts.guardrails_timeout_secs,
    )? {
        findings.push(guard_finding);
    }

    Ok((base_ref, findings))
}

fn check_git_identity_from_output(
    cfg_out: &CmdOutput,
    emails: BTreeSet<String>,
) -> PreflightFinding {
    let mut cfg_name = String::new();
    let mut cfg_email = String::new();
    for line in cfg_out.stdout.lines() {
        if let Some(val) = line.strip_prefix("user.name ") {
            cfg_name = val.trim().to_string();
        } else if let Some(val) = line.strip_prefix("user.email ") {
            cfg_email = val.trim().to_string();
        }
    }

    if cfg_name.is_empty() || cfg_email.is_empty() || !cfg_email.contains('@') {
        return PreflightFinding {
            check: "git-identity".into(),
            severity: Severity::Fail,
            message:
                "Git user.name or user.email is missing or invalid; configure both before pushing."
                    .into(),
            details: Vec::new(),
        };
    }

    let bad_emails: Vec<String> = emails
        .iter()
        .filter(|e| {
            !e.contains('@')
                || e.ends_with(".local")
                || e.ends_with("@localhost")
                || e.contains("example.com")
        })
        .cloned()
        .collect();

    if !bad_emails.is_empty() {
        return PreflightFinding {
            check: "git-identity".into(),
            severity: Severity::Warn,
            message: "Commit history contains placeholder or local-only author email(s).".into(),
            details: bad_emails,
        };
    }

    if emails.len() > 1 {
        return PreflightFinding {
            check: "git-identity".into(),
            severity: Severity::Warn,
            message: format!(
                "Commits in this branch use {} different author email(s).",
                emails.len()
            ),
            details: emails.into_iter().collect(),
        };
    }

    PreflightFinding {
        check: "git-identity".into(),
        severity: Severity::Pass,
        message: format!("Git identity configured and consistent across commits ({cfg_name})."),
        details: Vec::new(),
    }
}

fn head_blob_size(repo_root: &Path, rel_path: &str) -> Option<u64> {
    let out = git_cmd(
        repo_root,
        &[
            "--literal-pathspecs",
            "ls-tree",
            "-l",
            "HEAD",
            "--",
            rel_path,
        ],
    )
    .ok()?;
    if !out.success {
        return None;
    }
    let line = out.stdout.lines().next()?;
    let meta = line.split('\t').next()?;
    meta.split_whitespace().nth(3)?.parse::<u64>().ok()
}

fn check_lockfile_churn(changed_files: &[String]) -> Option<PreflightFinding> {
    let pairs: &[(&str, &[&str])] = &[
        ("Cargo.lock", &["Cargo.toml"]),
        ("package-lock.json", &["package.json"]),
        ("pnpm-lock.yaml", &["package.json"]),
        ("yarn.lock", &["package.json"]),
        ("bun.lock", &["package.json"]),
        ("bun.lockb", &["package.json"]),
        ("uv.lock", &["pyproject.toml"]),
        ("poetry.lock", &["pyproject.toml"]),
        ("Pipfile.lock", &["Pipfile"]),
        ("Gemfile.lock", &["Gemfile"]),
        ("go.sum", &["go.mod"]),
    ];

    let mut stray = Vec::new();
    for file in changed_files {
        let base = Path::new(file)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(file);
        for (lock_name, manifests) in pairs {
            if base == *lock_name {
                let has_manifest = changed_files.iter().any(|other| {
                    let other_base = Path::new(other)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(other);
                    manifests.contains(&other_base)
                });
                if !has_manifest {
                    stray.push(file.clone());
                }
            }
        }
    }

    if stray.is_empty() {
        None
    } else {
        Some(PreflightFinding {
            check: "diff-lockfile-churn".into(),
            severity: Severity::Warn,
            message: "Lockfile modified without corresponding manifest changes; confirm this is intentional.".into(),
            details: stray,
        })
    }
}

fn handle_guardrails(
    repo_root: &Path,
    configured: &[String],
    run_guardrails: bool,
    timeout_secs: u64,
) -> Result<Option<PreflightFinding>, AppError> {
    let candidates: Vec<String> = if !configured.is_empty() {
        configured.to_vec()
    } else if cfg!(windows) {
        vec![
            "scripts/guardrails.ps1".into(),
            "scripts/guardrails.sh".into(),
        ]
    } else {
        vec![
            "scripts/guardrails.sh".into(),
            "scripts/guardrails.ps1".into(),
        ]
    };

    let mut chosen_rel: Option<String> = None;
    let mut chosen_canon: Option<PathBuf> = None;

    for rel in &candidates {
        // Validate path syntax unconditionally so traversal, root-relative, or Windows
        // drive-relative paths fail immediately even if the file does not exist.
        validate_relative_path_syntax(rel)?;
        let raw_check = repo_root.join(rel);
        if raw_check.exists() {
            let canon = resolve_confined_path(repo_root, rel)?;
            let ext = canon
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            // On Windows prefer `.ps1` if both exist; on Unix prefer `.sh`.
            if chosen_canon.is_none()
                || (cfg!(windows) && ext == "ps1")
                || (!cfg!(windows) && ext == "sh")
            {
                chosen_rel = Some(rel.clone());
                chosen_canon = Some(canon);
            }
        }
    }

    let (Some(rel), Some(canon)) = (chosen_rel, chosen_canon) else {
        return Ok(None);
    };

    if !run_guardrails {
        return Ok(Some(PreflightFinding {
            check: "repo-guardrails".into(),
            severity: Severity::Warn,
            message: format!(
                "Repo defines `{rel}` (not executed automatically). Inspect it and re-run with `--run-guardrails`."
            ),
            details: Vec::new(),
        }));
    }

    // Strip `\\?\` verbatim prefix after canonical confinement check so PowerShell
    // `$PSScriptRoot` and MSYS2 `bash` handle the path cleanly on Windows.
    let exec_path = strip_windows_verbatim(&canon);
    eprintln!("Running guardrails script: {}", exec_path.display());

    let ext = exec_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let (programs, args): (&[&str], Vec<String>) = match ext.as_str() {
        "ps1" => (
            &["pwsh", "powershell"],
            vec![
                "-NoProfile".into(),
                "-ExecutionPolicy".into(),
                "Bypass".into(),
                "-File".into(),
                exec_path.display().to_string(),
            ],
        ),
        "sh" => (
            &["bash", "sh"],
            vec!["--".into(), exec_path.display().to_string()],
        ),
        other => {
            return Err(AppError::Security(format!(
                "Refused guardrails script '{rel}' with unsupported extension '.{other}'; only .sh and .ps1 are allowed."
            )));
        }
    };

    let (success, timed_out, output_lines) = run_command_with_timeout(
        programs,
        &args,
        repo_root,
        Duration::from_secs(timeout_secs),
    )?;

    if timed_out {
        return Ok(Some(PreflightFinding {
            check: "repo-guardrails".into(),
            severity: Severity::Fail,
            message: format!("`{rel}` timed out after {timeout_secs}s and was terminated."),
            details: output_lines.into_iter().take(8).collect(),
        }));
    }

    if success {
        Ok(Some(PreflightFinding {
            check: "repo-guardrails".into(),
            severity: Severity::Pass,
            message: format!("`{rel}` passed."),
            details: Vec::new(),
        }))
    } else {
        Ok(Some(PreflightFinding {
            check: "repo-guardrails".into(),
            severity: Severity::Fail,
            message: format!("`{rel}` failed."),
            details: output_lines.into_iter().take(8).collect(),
        }))
    }
}

fn run_command_with_timeout(
    programs: &[&str],
    args: &[String],
    cwd: &Path,
    timeout: Duration,
) -> Result<(bool, bool, Vec<String>), AppError> {
    let mut child_opt = None;
    let mut last_err = None;
    for &program in programs {
        match Command::new(program)
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => {
                child_opt = Some(c);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                last_err = Some((program, e));
                continue;
            }
            Err(e) => {
                return Err(AppError::Io(format!(
                    "Couldn't launch guardrails runner `{program}`: {e}"
                )));
            }
        }
    }
    let mut child = match child_opt {
        Some(c) => c,
        None => {
            let (prog, err) = last_err.expect("programs slice is non-empty");
            return Err(AppError::Io(format!(
                "Couldn't launch guardrails runner `{prog}`: {err}"
            )));
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    // Use detached reader threads with channels and lossy UTF-8 decoding so neither
    // orphaned grandchildren holding pipe write-ends nor non-UTF-8 bytes drop diagnostics.
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut raw = Vec::new();
        if let Some(mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut raw);
        }
        let _ = out_tx.send(String::from_utf8_lossy(&raw).into_owned());
    });

    let (err_tx, err_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut raw = Vec::new();
        if let Some(mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut raw);
        }
        let _ = err_tx.send(String::from_utf8_lossy(&raw).into_owned());
    });

    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| AppError::Usage("Guardrails timeout value is too large.".into()))?;
    let mut timed_out = false;
    let mut success = false;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                success = status.success();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }

    let drain_wait = if timed_out {
        Duration::from_millis(100)
    } else {
        Duration::from_secs(2)
    };
    let stdout_text = out_rx.recv_timeout(drain_wait).unwrap_or_default();
    let stderr_text = err_rx.recv_timeout(drain_wait).unwrap_or_default();

    let combined = if !stderr_text.trim().is_empty() {
        stderr_text
    } else {
        stdout_text
    };
    let lines: Vec<String> = combined
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    Ok((success, timed_out, lines))
}

pub fn check_title(
    title: &str,
    require_conventional: bool,
    enforce_single_scope: bool,
) -> Vec<PreflightFinding> {
    let mut findings = Vec::new();
    let cleaned = title.trim();
    if cleaned.is_empty() {
        findings.push(PreflightFinding {
            check: "pr-title".into(),
            severity: Severity::Fail,
            message: "PR title is empty.".into(),
            details: Vec::new(),
        });
        return findings;
    }

    if vague_title_re().is_match(cleaned) {
        findings.push(PreflightFinding {
            check: "pr-title-clarity".into(),
            severity: Severity::Fail,
            message: format!("PR title is too vague: `{cleaned}`."),
            details: Vec::new(),
        });
    }

    if require_conventional {
        if let Some(caps) = conventional_title_re().captures(cleaned) {
            findings.push(PreflightFinding {
                check: "pr-title-format".into(),
                severity: Severity::Pass,
                message: format!("Conventional PR title valid: `{cleaned}`."),
                details: Vec::new(),
            });
            if enforce_single_scope
                && let Some(scope_m) = caps.get(3)
                && !is_single_scope(scope_m.as_str())
            {
                findings.push(PreflightFinding {
                    check: "pr-title-scope".into(),
                    severity: Severity::Fail,
                    message: format!(
                        "PR title scope `{}` contains multiple scopes; this repository expects a single scope.",
                        scope_m.as_str()
                    ),
                    details: Vec::new(),
                });
            }
        } else {
            findings.push(PreflightFinding {
                check: "pr-title-format".into(),
                severity: Severity::Fail,
                message: format!("PR title does not follow `type(scope): summary`: `{cleaned}`."),
                details: vec![
                    "Expected prefixes: feat, fix, docs, chore, refactor, test, perf, ci, build."
                        .into(),
                ],
            });
        }
    }

    if cleaned.ends_with('.') {
        findings.push(PreflightFinding {
            check: "pr-title-period".into(),
            severity: Severity::Warn,
            message: "Remove trailing period from PR title.".into(),
            details: Vec::new(),
        });
    }

    let char_len = cleaned.chars().count();
    if char_len > 100 {
        findings.push(PreflightFinding {
            check: "pr-title-length".into(),
            severity: Severity::Fail,
            message: format!("PR title is too long ({char_len} chars; keep <= 72)."),
            details: Vec::new(),
        });
    } else if char_len > 72 {
        findings.push(PreflightFinding {
            check: "pr-title-length".into(),
            severity: Severity::Warn,
            message: format!("PR title is slightly long ({char_len} chars; aim for <= 72)."),
            details: Vec::new(),
        });
    }

    findings
}

pub fn check_body(
    body: &str,
    title: Option<&str>,
    require_issue: Option<bool>,
    allow_long: bool,
    max_body_words: usize,
    forbid_terms: &[String],
) -> Vec<PreflightFinding> {
    let mut findings = Vec::new();
    let cleaned = body.trim();
    if cleaned.is_empty() {
        findings.push(PreflightFinding {
            check: "pr-body".into(),
            severity: Severity::Fail,
            message: "PR description is empty.".into(),
            details: Vec::new(),
        });
        return findings;
    }

    // Placeholders & leftover HTML comments
    let placeholders: Vec<String> = placeholder_re()
        .find_iter(cleaned)
        .map(|m| truncate_chars(m.as_str(), 80))
        .take(5)
        .collect();
    if placeholders.is_empty() {
        findings.push(PreflightFinding {
            check: "pr-placeholders".into(),
            severity: Severity::Pass,
            message: "No template placeholders or leftover HTML comments.".into(),
            details: Vec::new(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "pr-placeholders".into(),
            severity: Severity::Fail,
            message: "PR description still contains template placeholders or HTML comments.".into(),
            details: placeholders,
        });
    }

    // Unchecked checklist boxes
    let unchecked_count = unchecked_box_re().find_iter(cleaned).count();
    if unchecked_count > 0 {
        findings.push(PreflightFinding {
            check: "pr-checklist".into(),
            severity: Severity::Fail,
            message: format!(
                "Found {unchecked_count} unchecked checklist item(s) (`- [ ]`). Only include checks you actually ran."
            ),
            details: Vec::new(),
        });
    }

    // Linked issue requirement
    let should_require = match require_issue {
        Some(v) => v,
        None => title
            .map(|t| needs_issue_prefix_re().is_match(t.trim()))
            .unwrap_or(false),
    };
    let has_link = issue_link_re().is_match(cleaned);
    if should_require {
        if has_link {
            findings.push(PreflightFinding {
                check: "pr-linked-issue".into(),
                severity: Severity::Pass,
                message: "Closing issue reference found (`Fixes #N` / `Closes #N`).".into(),
                details: Vec::new(),
            });
        } else {
            findings.push(PreflightFinding {
                check: "pr-linked-issue".into(),
                severity: Severity::Fail,
                message:
                    "Missing closing issue reference (`Fixes #<number>` or `Closes #<number>`)."
                        .into(),
                details: Vec::new(),
            });
        }
    } else if has_link {
        findings.push(PreflightFinding {
            check: "pr-linked-issue".into(),
            severity: Severity::Pass,
            message: "Linked issue reference present.".into(),
            details: Vec::new(),
        });
    }

    // Word-count brevity gate
    let word_count = cleaned.split_whitespace().count();
    let fail_words = max_body_words.saturating_add(180).max(500);
    if !allow_long {
        if word_count > fail_words {
            findings.push(PreflightFinding {
                check: "pr-brevity".into(),
                severity: Severity::Fail,
                message: format!(
                    "PR description is too long ({word_count} words; keep under {max_body_words} words)."
                ),
                details: Vec::new(),
            });
        } else if word_count > max_body_words {
            findings.push(PreflightFinding {
                check: "pr-brevity".into(),
                severity: Severity::Warn,
                message: format!(
                    "PR description is {word_count} words (aim for <= {max_body_words} words)."
                ),
                details: Vec::new(),
            });
        } else {
            findings.push(PreflightFinding {
                check: "pr-brevity".into(),
                severity: Severity::Pass,
                message: format!("Concise PR description ({word_count} words)."),
                details: Vec::new(),
            });
        }
    }

    // Emoji headings
    if has_emoji_heading(cleaned) {
        findings.push(PreflightFinding {
            check: "anti-slop-emoji".into(),
            severity: Severity::Warn,
            message: "Remove emoji prefixes from PR headings.".into(),
            details: Vec::new(),
        });
    }

    // AI buzzwords
    let lower = cleaned.to_ascii_lowercase();
    let slop_hits: Vec<&str> = SLOP_PHRASES
        .iter()
        .copied()
        .filter(|p| lower.contains(*p))
        .collect();
    if slop_hits.len() >= 2 {
        findings.push(PreflightFinding {
            check: "anti-slop-prose".into(),
            severity: Severity::Fail,
            message: format!(
                "Detected AI-style buzzword fluff ({}). Rewrite plainly in concrete technical terms.",
                slop_hits.iter().take(5).copied().collect::<Vec<_>>().join(", ")
            ),
            details: Vec::new(),
        });
    } else if slop_hits.len() == 1 {
        findings.push(PreflightFinding {
            check: "anti-slop-prose".into(),
            severity: Severity::Warn,
            message: format!(
                "Consider replacing generic buzzword `{}` with concrete technical facts.",
                slop_hits[0]
            ),
            details: Vec::new(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "anti-slop-prose".into(),
            severity: Severity::Pass,
            message: "Prose is direct and free of common AI-slop phrasing.".into(),
            details: Vec::new(),
        });
    }

    // File-by-file narration detector
    let file_bullets = file_bullet_re().find_iter(cleaned).count();
    if file_bullets >= 5 {
        findings.push(PreflightFinding {
            check: "anti-slop-narration".into(),
            severity: Severity::Warn,
            message: format!(
                "Found {file_bullets} file-by-file bullets. Reviewers can read the diff; explain the root cause and why instead."
            ),
            details: Vec::new(),
        });
    }

    // Verification evidence check
    if verify_signal_re().is_match(cleaned) {
        findings.push(PreflightFinding {
            check: "pr-verification".into(),
            severity: Severity::Pass,
            message: "Verification evidence mentioned in PR description.".into(),
            details: Vec::new(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "pr-verification".into(),
            severity: Severity::Warn,
            message: "No clear verification evidence detected. State the exact commands or repro steps you ran.".into(),
            details: Vec::new(),
        });
    }

    // Forbidden repo terms in PR body
    for term in forbid_terms {
        let trimmed = term.trim();
        if let Some(re) = compile_forbid_regex(trimmed)
            && re.is_match(cleaned)
        {
            findings.push(PreflightFinding {
                check: "forbidden-term-body".into(),
                severity: Severity::Fail,
                message: format!("Forbidden repo term `{trimmed}` appears in PR description."),
                details: Vec::new(),
            });
        }
    }

    findings
}

/// Applies `\b` boundaries only on sides that start/end with word characters so
/// terms like `@acme/internal` or `C++` still match cleanly.
fn compile_forbid_regex(raw_term: &str) -> Option<Regex> {
    let trimmed = raw_term.trim();
    if trimmed.is_empty() {
        return None;
    }
    let starts_word = trimmed
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric() || c == '_');
    let ends_word = trimmed
        .chars()
        .last()
        .is_some_and(|c| c.is_alphanumeric() || c == '_');
    let prefix = if starts_word { r"\b" } else { "" };
    let suffix = if ends_word { r"\b" } else { "" };
    Regex::new(&format!("(?i){prefix}{}{suffix}", regex::escape(trimmed))).ok()
}

/// Detects high-confidence secrets/tokens/private keys with false-positive resistance.
/// Returns `(kind, redacted_preview)` so live secrets are never printed in full.
pub fn detect_secret(line: &str) -> Option<(&'static str, String)> {
    if pem_key_re().is_match(line) {
        return Some(("PEM private key", "-----BEGIN ... PRIVATE KEY-----".into()));
    }

    let patterns: &[(&str, &Regex)] = &[
        ("GitHub token", github_token_re()),
        ("AWS access key ID", aws_key_re()),
        ("Anthropic API key", anthropic_key_re()),
        ("OpenAI API key", openai_key_re()),
        ("Stripe live key", stripe_live_re()),
        ("Slack token", slack_token_re()),
        ("npm token", npm_token_re()),
        ("PyPI token", pypi_token_re()),
        ("crates.io token", crates_token_re()),
    ];

    for (kind, re) in patterns {
        for m in re.find_iter(line) {
            let matched = m.as_str();
            if is_placeholder_secret(matched) {
                continue;
            }
            return Some((*kind, redact_token(matched)));
        }
    }
    None
}

fn is_placeholder_secret(token: &str) -> bool {
    let upper = token.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "AKIAIOSFODNN7EXAMPLE" | "AKIAI44QH8DHBEXAMPLE"
    ) {
        return true;
    }
    if upper.contains("EXAMPLE")
        || upper.contains("PLACEHOLDER")
        || upper.contains("DUMMY")
        || upper.contains("REDACTED")
        || upper.contains("YOUR_TOKEN")
        || upper.contains("XXXX")
    {
        return true;
    }
    // Strip known static token prefixes from the front (not `rsplit_once`) so real
    // base64url secrets containing `_` or `-` near the end are not misclassified.
    let payload = strip_known_secret_prefix(token);
    let distinct: BTreeSet<char> = payload.chars().collect();
    distinct.len() <= 4
}

fn strip_known_secret_prefix(token: &str) -> &str {
    for prefix in [
        "github_pat_",
        "sk-ant-api03-",
        "sk-ant-",
        "sk-proj-",
        "sk_live_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "npm_",
        "pypi-",
        "xoxb-",
        "xoxa-",
        "xoxp-",
        "xoxr-",
        "xoxs-",
        "sk-",
        "AKIA",
        "ASIA",
        "cio",
    ] {
        if let Some(rest) = token.strip_prefix(prefix) {
            return rest;
        }
    }
    token
}

fn redact_token(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 10 {
        return "****".into();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}****...{suffix}")
}

/// Decodes Git's C-quoted path format (`"..."` with `\"`, `\\`, `\t`, `\n`, `\ooo` octal).
pub fn unquote_git_path(raw: &str) -> String {
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return raw.to_string();
    };
    let bytes = inner.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'"' => {
                    out.push(b'"');
                    i += 1;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 1;
                }
                b'a' => {
                    out.push(0x07);
                    i += 1;
                }
                b'b' => {
                    out.push(0x08);
                    i += 1;
                }
                b'f' => {
                    out.push(0x0C);
                    i += 1;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 1;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 1;
                }
                b't' => {
                    out.push(b'\t');
                    i += 1;
                }
                b'v' => {
                    out.push(0x0B);
                    i += 1;
                }
                b'0'..=b'7' => {
                    let mut val: u16 = 0;
                    let mut digits = 0usize;
                    while digits < 3 && i < bytes.len() && (b'0'..=b'7').contains(&bytes[i]) {
                        val = val * 8 + u16::from(bytes[i] - b'0');
                        i += 1;
                        digits += 1;
                    }
                    out.push((val & 0xFF) as u8);
                }
                other => {
                    out.push(other);
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Detects leaked local user filesystem paths while ignoring generic placeholders.
/// Uses an explicit byte cursor so adjacent paths (e.g. `PATH=/home/user:/home/<name>`)
/// never skip over shared delimiters, and space-containing Windows usernames only
/// match when closed by a path separator or quote.
pub fn detect_local_path(line: &str) -> Option<String> {
    if let Some(hit) = scan_windows_local_path(line) {
        return Some(hit);
    }
    scan_unix_local_path(line)
}

fn scan_windows_local_path(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i + 8 <= len {
        if bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            && let Some(after_sep1) = match_win_sep(bytes, i + 2)
            && after_sep1 + 5 <= len
            && bytes[after_sep1..after_sep1 + 5].eq_ignore_ascii_case(b"Users")
            && let Some(user_start) = match_win_sep(bytes, after_sep1 + 5)
        {
            let sep_byte = bytes[after_sep1 + 5];
            let open_quote = if i > 0 && matches!(bytes[i - 1], b'"' | b'\'' | b'`') {
                Some(bytes[i - 1])
            } else {
                None
            };
            if let Some((user_end, full_end)) =
                parse_windows_username(bytes, user_start, sep_byte, open_quote)
            {
                let user = &line[user_start..user_end];
                if !is_placeholder_username(user) {
                    return Some(line[i..full_end].to_string());
                }
                i = user_end;
                continue;
            }
            i = user_start;
            continue;
        }
        i += 1;
    }
    None
}

fn match_win_sep(bytes: &[u8], pos: usize) -> Option<usize> {
    if pos >= bytes.len() {
        return None;
    }
    if bytes[pos] == b'/' {
        Some(pos + 1)
    } else if bytes[pos] == b'\\' {
        if pos + 1 < bytes.len() && bytes[pos + 1] == b'\\' {
            Some(pos + 2)
        } else {
            Some(pos + 1)
        }
    } else {
        None
    }
}

fn is_path_user_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn is_win_end_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'\\' | b'/' | b'"' | b'\'' | b'`' | b')' | b',' | b';' | b':'
        )
}

fn parse_windows_username(
    bytes: &[u8],
    start: usize,
    sep_byte: u8,
    open_quote: Option<u8>,
) -> Option<(usize, usize)> {
    let len = bytes.len();
    if start >= len || !is_path_user_byte(bytes[start]) {
        return None;
    }
    // First token.
    let mut first_end = start;
    while first_end < len && is_path_user_byte(bytes[first_end]) {
        first_end += 1;
    }
    let first_word = std::str::from_utf8(&bytes[start..first_end]).unwrap_or("");
    let first_is_placeholder = is_placeholder_username(first_word);

    // Attempt multi-word Windows username (up to 3 words, e.g. `Jane Doe`) ONLY if
    // terminated by the same path separator style used after `Users` (so `/` in prose like
    // `Linux/macOS` cannot close a `\` path) or by the matching opening quote (when the
    // first token is not a placeholder, avoiding false positives on quoted prose sentences).
    let mut multi_end = first_end;
    let mut words = 1usize;
    let mut multi_valid = false;
    while words < 3
        && multi_end + 1 < len
        && bytes[multi_end] == b' '
        && is_path_user_byte(bytes[multi_end + 1])
    {
        multi_end += 1;
        while multi_end < len && is_path_user_byte(bytes[multi_end]) {
            multi_end += 1;
        }
        words += 1;
        if multi_end < len
            && (bytes[multi_end] == sep_byte
                || (!first_is_placeholder && open_quote.is_some_and(|q| bytes[multi_end] == q)))
        {
            multi_valid = true;
            break;
        }
    }
    if multi_valid {
        let full_end = match_win_sep(bytes, multi_end).unwrap_or(multi_end);
        return Some((multi_end, full_end));
    }

    // Single-token username terminated by separator, quote, punctuation, whitespace, or EOL.
    if first_end == len || is_win_end_delimiter(bytes[first_end]) {
        let full_end = match_win_sep(bytes, first_end).unwrap_or(first_end);
        return Some((first_end, full_end));
    }
    None
}

fn scan_unix_local_path(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i + 6 < len {
        if bytes[i] == b'/' {
            let valid_before = i == 0
                || bytes[i - 1].is_ascii_whitespace()
                || matches!(
                    bytes[i - 1],
                    b'\'' | b'"' | b'(' | b'=' | b':' | b',' | b'`' | b';'
                )
                || (i >= 7 && bytes[i - 7..i].eq_ignore_ascii_case(b"file://"));
            if valid_before {
                let user_start = if bytes[i..].starts_with(b"/Users/") {
                    Some(i + 7)
                } else if bytes[i..].starts_with(b"/home/") {
                    Some(i + 6)
                } else {
                    None
                };

                if let Some(u_start) = user_start
                    && u_start < len
                    && is_path_user_byte(bytes[u_start])
                {
                    let mut u_end = u_start;
                    while u_end < len && is_path_user_byte(bytes[u_end]) {
                        u_end += 1;
                    }
                    let valid_after = u_end == len
                        || bytes[u_end].is_ascii_whitespace()
                        || matches!(
                            bytes[u_end],
                            b'/' | b'\'' | b'"' | b'`' | b')' | b',' | b';' | b':'
                        );
                    if valid_after {
                        let user = &line[u_start..u_end];
                        if !is_placeholder_username(user) {
                            let full_end = if u_end < len && bytes[u_end] == b'/' {
                                u_end + 1
                            } else {
                                u_end
                            };
                            return Some(line[i..full_end].to_string());
                        }
                    }
                    // Advance to `u_end` without consuming the trailing delimiter so
                    // adjacent paths like `/home/user:/home/<name>` still match.
                    i = u_end;
                    continue;
                }
            }
        }
        i += 1;
    }
    None
}

fn is_placeholder_username(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "user"
            | "username"
            | "yourname"
            | "your-user"
            | "your_user"
            | "example"
            | "placeholder"
            | "public"
            | "default"
    )
}

fn is_prose_doc_path(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "md" | "markdown" | "txt" | "rst" | "adoc"
            )
        })
}

fn detect_debug_artifact(path: &str, line: &str) -> Option<&'static str> {
    if conflict_marker_re().is_match(line) {
        return Some("Merge conflict marker");
    }
    if is_prose_doc_path(path) {
        return None;
    }
    if dbg_macro_re().is_match(line) {
        return Some("Rust dbg! macro");
    }
    if console_log_re().is_match(line) {
        return Some("JS console.log");
    }
    if python_debug_re().is_match(line) {
        return Some("Python breakpoint/pdb");
    }
    if debug_print_re().is_match(line) {
        return Some("Explicit DEBUG print");
    }
    None
}

fn is_ignored_path(path: &str, patterns: &[String]) -> bool {
    let norm = path.replace('\\', "/");
    for pat in patterns {
        let p = pat.trim().replace('\\', "/");
        if p.is_empty() {
            continue;
        }
        if let Some(prefix) = p.strip_suffix("/**") {
            if norm == prefix || norm.starts_with(&format!("{prefix}/")) {
                return true;
            }
        } else if let Some(prefix) = p.strip_suffix('/') {
            if norm.starts_with(&format!("{prefix}/")) {
                return true;
            }
        } else if norm == p {
            return true;
        }
    }
    false
}

fn has_emoji_heading(text: &str) -> bool {
    for line in text.lines() {
        let trimmed = line.trim_start();
        let rest = if let Some(r) = trimmed.strip_prefix("####") {
            r
        } else if let Some(r) = trimmed.strip_prefix("###") {
            r
        } else if let Some(r) = trimmed.strip_prefix("##") {
            r
        } else if let Some(r) = trimmed.strip_prefix('#') {
            r
        } else {
            continue;
        };
        if let Some(first) = rest.trim_start().chars().next() {
            let cp = first as u32;
            if (0x1F300..=0x1FAFF).contains(&cp) || (0x2600..=0x27BF).contains(&cp) {
                return true;
            }
        }
    }
    false
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max.saturating_sub(3)).collect();
        format!("{head}...")
    }
}

fn needs_issue_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(fix|chore|test)(\([^)]+\))?!?:").expect("valid regex"))
}

fn vague_title_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:[a-z]+(?:\([^)]+\))?:\s*)?(fix bug|bug fix|update|changes|wip|test|misc|stuff|cleanup|fix issue)\.?$",
        )
        .expect("valid regex")
    })
}

fn placeholder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?is)(<!--.*?-->|<issue-number>|<concise [^>]+>|<exact [^>]+>|<insert [^>]+>|\[insert [^\]]+\]|#\s*xxx\b|(?-i:\b(?:TODO|TBD)\b|\bINSERT\s+(?:HERE|TEXT|DETAILS|LINK|URL|DESCRIPTION|SUMMARY|NOTES|ISSUE|NUMBER|SCREENSHOT)\b))",
        )
        .expect("valid regex")
    })
}

fn unchecked_box_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^\s*-\s*\[\s\]\s+").expect("valid regex"))
}

fn file_bullet_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^\s*[-*]\s+`[^`]+[/\\][^`]+`").expect("valid regex"))
}

fn verify_signal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(test|tested|tests|reproduc|verif|ran|cargo|bun|pytest|npm|clippy|guardrails|screenshot|before|after|checked)\b",
        )
        .expect("valid regex")
    })
}

fn conflict_marker_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(<{7}(?: |$)|={7}$|>{7}(?: |$))").expect("valid regex"))
}

fn dbg_macro_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bdbg!\s*\(").expect("valid regex"))
}

fn console_log_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bconsole\.log\s*\(").expect("valid regex"))
}

fn python_debug_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(breakpoint\s*\(|pdb\.set_trace\s*\()").expect("valid regex"))
}

fn debug_print_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(println!|eprintln!|print)\s*\(\s*["']\s*DEBUG"#).expect("valid regex")
    })
}

fn pem_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")
            .expect("valid regex")
    })
}

fn github_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")
            .expect("valid regex")
    })
}

fn aws_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("valid regex"))
}

fn anthropic_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b").expect("valid regex"))
}

fn openai_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b").expect("valid regex"))
}

fn stripe_live_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bsk_live_[0-9A-Za-z]{24,}\b").expect("valid regex"))
}

fn slack_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bxox[baprs]-[0-9]{10,}-[0-9A-Za-z-]{16,}\b").expect("valid regex")
    })
}

fn npm_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bnpm_[A-Za-z0-9]{36}\b").expect("valid regex"))
}

fn pypi_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bpypi-[A-Za-z0-9_-]{40,}\b").expect("valid regex"))
}

fn crates_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bcio[A-Za-z0-9]{32}\b").expect("valid regex"))
}
