//! Deterministic local PR preflight gate (git hygiene, diff safety, anti-slop prose,
//! and opt-in confined guardrail script execution).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::brand::{DEFAULT_BRIEF_DIR, REPO_CONTRACT_PATHS, schema_id};
use crate::contract::{
    LoadedLocalContract, RuleLevel, conventional_title_re, dco_signoff_re, is_single_scope,
    issue_link_re, load_contract_from_toml_str, load_local_contract,
};
use crate::error::AppError;
use crate::github::{GitHubClient, GitHubTransport};
use crate::sanitize::{
    is_dangerous_invisible, resolve_confined_path, sanitize_inline, strip_invisible,
    strip_windows_verbatim, validate_relative_path_syntax,
};
use crate::target::TargetSpec;

const PR_PREFLIGHT_QUERY: &str = r#"
query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    nameWithOwner
    pullRequest(number: $number) {
      number
      title
      body
      state
      isDraft
      url
      baseRefName
      headRefName
      additions
      deletions
      changedFiles
      commits(first: 100) {
        totalCount
        nodes {
          commit {
            abbreviatedOid
            messageHeadline
            messageBody
            parents(first: 2) {
              totalCount
            }
          }
        }
      }
    }
  }
}
"#;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_pr: Option<String>,
    pub base_ref: Option<String>,
    pub contract_source: String,
    pub counts: PreflightCounts,
    pub findings: Vec<PreflightFinding>,
    #[serde(skip)]
    pub primary_file: Option<String>,
    #[serde(skip)]
    pub check_locations: BTreeMap<String, String>,
}

impl PreflightReport {
    pub fn new(
        findings: Vec<PreflightFinding>,
        strict: bool,
        repo_root: Option<String>,
        target_pr: Option<String>,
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
            target_pr,
            base_ref,
            contract_source,
            counts: PreflightCounts { pass, warn, fail },
            findings,
            primary_file: None,
            check_locations: BTreeMap::new(),
        }
    }

    pub fn with_locations(
        mut self,
        primary_file: Option<String>,
        check_locations: BTreeMap<String, String>,
    ) -> Self {
        self.primary_file = primary_file;
        self.check_locations = check_locations;
        self
    }
}

#[derive(Debug, Clone, Default)]
pub struct PreflightRequest {
    pub repo_path: Option<PathBuf>,
    pub base_ref: Option<String>,
    pub contract_path: Option<PathBuf>,
    pub title: Option<String>,
    pub body: Option<String>,
    pub from_commit: bool,
    pub use_draft: bool,
    pub require_issue: Option<bool>,
    pub single_scope: Option<bool>,
    pub check_commits: Option<bool>,
    pub require_dco: Option<bool>,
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

#[derive(Debug, Clone)]
struct CommitInfo {
    short_sha: String,
    subject: String,
    body: String,
    is_merge: bool,
}

pub fn run_preflight(req: &PreflightRequest) -> Result<PreflightReport, AppError> {
    let has_text_inputs =
        !req.from_commit && (req.title.is_some() || req.body.is_some() || req.use_draft);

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
    let check_commits = req.check_commits.unwrap_or(contract.check_commits);
    let require_dco = req.require_dco.unwrap_or(contract.require_dco);
    let conventional_titles = contract.conventional_titles;

    let mut forbid_terms = contract.forbid_terms.clone();
    for term in &req.forbid_terms {
        if !forbid_terms.iter().any(|t| t.eq_ignore_ascii_case(term)) {
            forbid_terms.push(term.clone());
        }
    }

    let mut findings = Vec::new();
    let mut used_base_ref = None;
    let mut primary_file = None;
    let mut check_locations = BTreeMap::new();
    let mut head_commit: Option<(String, String)> = None;

    if let Some((ref root, ref branch)) = resolved_git {
        let git_out = check_git_repo(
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
                check_commits,
                require_dco,
                conventional_titles,
                single_scope,
                run_guardrails: req.run_guardrails,
                guardrails_timeout_secs: req.guardrails_timeout_secs.clamp(5, 3600),
            },
        )?;
        used_base_ref = Some(git_out.base_ref);
        primary_file = git_out.primary_file;
        check_locations = git_out.check_locations;
        head_commit = git_out.head_commit;
        findings.extend(git_out.findings);
    }

    let draft_body = if req.use_draft {
        let search_root = resolved_git
            .as_ref()
            .map(|(r, _)| r.as_path())
            .unwrap_or_else(|| Path::new("."));
        Some(read_auto_draft_body(search_root)?)
    } else {
        None
    };

    let effective_title = req.title.clone().or_else(|| {
        if req.from_commit {
            head_commit.as_ref().map(|(s, _)| s.clone())
        } else {
            None
        }
    });

    let effective_body = req.body.clone().or(draft_body).or_else(|| {
        if req.from_commit {
            head_commit.as_ref().map(|(_, b)| b.clone())
        } else {
            None
        }
    });

    if let Some(ref title) = effective_title {
        findings.extend(check_title(title, conventional_titles, single_scope));
    }

    if let Some(ref body) = effective_body {
        findings.extend(check_body(
            body,
            effective_title.as_deref(),
            require_issue,
            req.allow_long,
            max_body_words,
            &forbid_terms,
        ));
    }

    if findings.is_empty() {
        return Err(AppError::Usage(
            "Nothing to check; run inside a git repository or pass --repo, --pr, --title, --body-file, or --draft."
                .into(),
        ));
    }

    let findings = apply_rule_overrides(findings, &contract.rule_overrides);

    Ok(PreflightReport::new(
        findings,
        req.strict,
        resolved_git.map(|(p, _)| p.display().to_string()),
        None,
        used_base_ref,
        contract.source,
    )
    .with_locations(primary_file, check_locations))
}

fn read_auto_draft_body(search_root: &Path) -> Result<String, AppError> {
    const MAX_DRAFT_BYTES: u64 = 1024 * 1024;

    let brief_root = search_root.join(DEFAULT_BRIEF_DIR);
    match std::fs::symlink_metadata(&brief_root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AppError::Security(format!(
                    "Refused symlinked brief directory '{}'; pass --body-file <path> explicitly if intended.",
                    brief_root.display()
                )));
            }
            if !meta.is_dir() {
                return Err(AppError::NotFound(format!(
                    "Couldn't find PR_DRAFT.md under '{}'; run `contributoor brief <owner/repo#N>` first or pass --body-file <path>.",
                    brief_root.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(AppError::NotFound(format!(
                "Couldn't find PR_DRAFT.md under '{}'; run `contributoor brief <owner/repo#N>` first or pass --body-file <path>.",
                brief_root.display()
            )));
        }
        Err(e) => {
            return Err(AppError::Io(format!(
                "Couldn't inspect brief directory '{}': {e}",
                brief_root.display()
            )));
        }
    }

    let mut found = Vec::new();
    let direct = brief_root.join("PR_DRAFT.md");
    if let Ok(meta) = std::fs::symlink_metadata(&direct) {
        if meta.file_type().is_symlink() {
            return Err(AppError::Security(format!(
                "Refused symlinked PR draft '{}'; pass --body-file <path> explicitly if intended.",
                direct.display()
            )));
        }
        if meta.is_file() {
            found.push(direct);
        }
    }

    if let Ok(entries) = std::fs::read_dir(&brief_root) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            // `DirEntry::file_type` does not follow symlinks; skip symlinked subdirs.
            if !ft.is_dir() {
                continue;
            }
            let p = entry.path().join("PR_DRAFT.md");
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
                if meta.file_type().is_symlink() {
                    return Err(AppError::Security(format!(
                        "Refused symlinked PR draft '{}'; pass --body-file <path> explicitly if intended.",
                        p.display()
                    )));
                }
                if meta.is_file() {
                    found.push(p);
                }
            }
        }
    }
    found.sort();

    let chosen = match found.len() {
        0 => {
            return Err(AppError::NotFound(format!(
                "Couldn't find PR_DRAFT.md under '{}'; run `contributoor brief <owner/repo#N>` first or pass --body-file <path>.",
                brief_root.display()
            )));
        }
        1 => found.into_iter().next().expect("exactly one draft"),
        n => {
            let list = found
                .iter()
                .take(5)
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(AppError::Usage(format!(
                "Found {n} PR_DRAFT.md files under '{}' ({list}); pass --body-file <path> to pick one.",
                brief_root.display()
            )));
        }
    };

    let canon_root = search_root.canonicalize().map_err(|e| {
        AppError::Io(format!(
            "Couldn't resolve search root '{}': {e}",
            search_root.display()
        ))
    })?;
    let canon_file = chosen.canonicalize().map_err(|e| {
        AppError::Io(format!(
            "Couldn't resolve PR draft '{}': {e}",
            chosen.display()
        ))
    })?;
    if !canon_file.starts_with(&canon_root) {
        return Err(AppError::Security(format!(
            "Refused PR draft '{}' because it resolves outside '{}'.",
            chosen.display(),
            search_root.display()
        )));
    }

    let file = std::fs::File::open(&canon_file).map_err(|e| {
        AppError::Io(format!(
            "Couldn't read PR draft '{}': {e}",
            chosen.display()
        ))
    })?;
    let meta = file.metadata().map_err(|e| {
        AppError::Io(format!(
            "Couldn't inspect PR draft '{}': {e}",
            chosen.display()
        ))
    })?;
    if meta.len() > MAX_DRAFT_BYTES {
        return Err(AppError::Usage(format!(
            "PR draft '{}' exceeds 1 MiB limit; trim it or pass --body-file <path>.",
            chosen.display()
        )));
    }
    let mut raw = Vec::with_capacity((meta.len() as usize).min(MAX_DRAFT_BYTES as usize));
    file.take(MAX_DRAFT_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| {
            AppError::Io(format!(
                "Couldn't read PR draft '{}': {e}",
                chosen.display()
            ))
        })?;
    if raw.len() as u64 > MAX_DRAFT_BYTES {
        return Err(AppError::Usage(format!(
            "PR draft '{}' exceeds 1 MiB limit; trim it or pass --body-file <path>.",
            chosen.display()
        )));
    }
    String::from_utf8(raw).map_err(|e| {
        AppError::Io(format!(
            "PR draft '{}' is not valid UTF-8: {e}",
            chosen.display()
        ))
    })
}

/// Strictly read-only remote pull request audit using `GitHubTransport`.
/// Loads `.github/contributoor.toml` from the PR's base branch (never PR head).
pub fn run_pr_preflight(
    client: &GitHubClient,
    pr_spec: &TargetSpec,
    req: &PreflightRequest,
) -> Result<PreflightReport, AppError> {
    let pr_number = pr_spec.issue.ok_or_else(|| {
        AppError::Usage(
            "Pass a pull request reference like owner/repo#123 or https://github.com/owner/repo/pull/123."
                .into(),
        )
    })?;

    let raw = client.graphql_query(
        PR_PREFLIGHT_QUERY,
        &json!({
            "owner": pr_spec.owner,
            "name": pr_spec.name,
            "number": pr_number,
        }),
    )?;

    let repo_node = raw
        .get("data")
        .and_then(|d| d.get("repository"))
        .filter(|r| !r.is_null())
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "Repository '{}' was not found or is not accessible.",
                pr_spec.full_name()
            ))
        })?;

    let pr = repo_node
        .get("pullRequest")
        .filter(|p| !p.is_null())
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "Pull request #{pr_number} was not found in '{}'.",
                pr_spec.full_name()
            ))
        })?;

    let full_name = repo_node
        .get("nameWithOwner")
        .and_then(Value::as_str)
        .map(|s| sanitize_inline(s).text)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| pr_spec.full_name());

    let raw_base_ref = pr
        .get("baseRefName")
        .and_then(Value::as_str)
        .unwrap_or("main");
    let clean_base_ref = sanitize_inline(raw_base_ref).text;
    let pr_state = sanitize_inline(pr.get("state").and_then(Value::as_str).unwrap_or("OPEN")).text;

    // Load contract from explicit local path or trusted PR base branch (never PR head).
    let contract = if let Some(ref explicit_contract) = req.contract_path {
        load_local_contract(Path::new("."), Some(explicit_contract.as_path()))?
    } else {
        load_remote_base_contract(client, pr_spec, &full_name, raw_base_ref, &clean_base_ref)?
    };

    let max_lines = req.max_lines.unwrap_or(contract.max_lines);
    let max_files = req.max_files.unwrap_or(contract.max_files);
    let max_body_words = req.max_body_words.unwrap_or(contract.max_body_words);
    let single_scope = req.single_scope.unwrap_or(contract.single_scope);
    let allow_changesets = req.allow_changesets.unwrap_or(contract.allow_changesets);
    let require_issue = req.require_issue.or(contract.require_linked_issue);
    let check_commits = req.check_commits.unwrap_or(contract.check_commits);
    let require_dco = req.require_dco.unwrap_or(contract.require_dco);
    let conventional_titles = contract.conventional_titles;

    let mut forbid_terms = contract.forbid_terms.clone();
    for term in &req.forbid_terms {
        if !forbid_terms.iter().any(|t| t.eq_ignore_ascii_case(term)) {
            forbid_terms.push(term.clone());
        }
    }

    let mut findings = Vec::new();

    // 1. Parse PR commits (merge check, commit messages, DCO).
    let commits_obj = pr.get("commits");
    let total_commits = commits_obj
        .and_then(|c| c.get("totalCount"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let commit_nodes = commits_obj
        .and_then(|c| c.get("nodes"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut commits = Vec::with_capacity(commit_nodes.len());
    let mut merge_count = 0usize;
    for node in &commit_nodes {
        let Some(c) = node.get("commit") else {
            continue;
        };
        let short_sha = sanitize_inline(
            c.get("abbreviatedOid")
                .and_then(Value::as_str)
                .unwrap_or(""),
        )
        .text;
        let subject = sanitize_inline(
            c.get("messageHeadline")
                .and_then(Value::as_str)
                .unwrap_or(""),
        )
        .text;
        let body = strip_invisible(c.get("messageBody").and_then(Value::as_str).unwrap_or("")).text;
        let parent_count = c
            .get("parents")
            .and_then(|p| p.get("totalCount"))
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let is_merge = parent_count >= 2;
        if is_merge {
            merge_count += 1;
        }
        commits.push(CommitInfo {
            short_sha,
            subject,
            body,
            is_merge,
        });
    }

    let partial_commits = total_commits > commits.len();

    if total_commits == 0 {
        findings.push(PreflightFinding {
            check: "git-commits".into(),
            severity: Severity::Fail,
            message: format!("Pull request #{pr_number} has no commits."),
            details: Vec::new(),
        });
    } else if merge_count > 0 {
        findings.push(PreflightFinding {
            check: "git-rebase".into(),
            severity: Severity::Fail,
            message: format!(
                "Found {merge_count} merge commit(s) in PR #{pr_number}. Rebase cleanly on `{clean_base_ref}`."
            ),
            details: Vec::new(),
        });
    } else {
        let suffix = if partial_commits {
            format!(" (inspected first {} of {total_commits})", commits.len())
        } else {
            String::new()
        };
        findings.push(PreflightFinding {
            check: "git-rebase".into(),
            severity: Severity::Pass,
            message: format!(
                "{} clean non-merge commit(s) targeting `{clean_base_ref}`{suffix}.",
                commits.len()
            ),
            details: Vec::new(),
        });
    }

    if partial_commits {
        findings.push(PreflightFinding {
            check: "git-commits-truncation".into(),
            severity: Severity::Warn,
            message: format!(
                "Partial remote commit coverage (inspected first {} of {total_commits} commit(s)); run local preflight to audit all commits.",
                commits.len()
            ),
            details: Vec::new(),
        });
    }

    if !commits.is_empty() {
        findings.extend(check_commit_hygiene(
            &commits,
            check_commits,
            require_dco,
            conventional_titles,
            single_scope,
            partial_commits,
        ));
    }

    // 2. Fetch changed files & patches via read-only REST GET (up to 300 files).
    // Retain raw filenames for rule matching (ignore_diff_paths, prose-doc exemption,
    // .changeset/, lockfiles) and use sanitized display names exclusively for output.
    struct RemoteChangedFile {
        raw_name: String,
        display_name: String,
        status: String,
        changes: u64,
        patch: Option<String>,
    }

    let mut files = Vec::new();
    for page in 1..=3u32 {
        let endpoint = format!(
            "repos/{}/{}/pulls/{pr_number}/files?per_page=100&page={page}",
            pr_spec.owner, pr_spec.name
        );
        let page_val = client.get_json(&endpoint)?;
        let Some(arr) = page_val.as_array() else {
            return Err(AppError::GitHub(format!(
                "Unexpected response format from GitHub files endpoint for {full_name}#{pr_number}."
            )));
        };
        for item in arr {
            let raw_name = item.get("filename").and_then(Value::as_str).unwrap_or("");
            if raw_name.is_empty() {
                continue;
            }
            let cleaned = sanitize_inline(raw_name).text;
            let display_name = if cleaned.is_empty() {
                "<unprintable-path>".to_string()
            } else {
                cleaned
            };
            let status = item
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("modified")
                .to_string();
            let additions = item.get("additions").and_then(Value::as_u64).unwrap_or(0);
            let deletions = item.get("deletions").and_then(Value::as_u64).unwrap_or(0);
            let changes = item
                .get("changes")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| additions.saturating_add(deletions));
            let patch = item.get("patch").and_then(Value::as_str).map(String::from);
            files.push(RemoteChangedFile {
                raw_name: raw_name.to_string(),
                display_name,
                status,
                changes,
                patch,
            });
        }
        if arr.len() < 100 {
            break;
        }
    }

    let raw_changed_files: Vec<String> = files.iter().map(|f| f.raw_name.clone()).collect();
    let display_changed_files: Vec<String> = files.iter().map(|f| f.display_name.clone()).collect();
    let primary_file = display_changed_files.first().cloned();
    let mut check_locations: BTreeMap<String, String> = BTreeMap::new();
    if let Some(ref first) = primary_file {
        check_locations.insert("diff-scope".into(), first.clone());
    }

    let added_total = pr.get("additions").and_then(Value::as_u64).unwrap_or(0) as usize;
    let deleted_total = pr.get("deletions").and_then(Value::as_u64).unwrap_or(0) as usize;
    let total_files = pr
        .get("changedFiles")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(files.len());
    let total_lines = added_total.saturating_add(deleted_total);

    if total_files > max_files || total_lines > max_lines {
        findings.push(PreflightFinding {
            check: "diff-scope".into(),
            severity: Severity::Warn,
            message: format!(
                "Large diff (+{added_total}/-{deleted_total} across {total_files} file(s); thresholds: <= {max_lines} lines, <= {max_files} files)."
            ),
            details: display_changed_files.iter().take(12).cloned().collect(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "diff-scope".into(),
            severity: Severity::Pass,
            message: format!(
                "Focused diff: +{added_total}/-{deleted_total} across {total_files} file(s)."
            ),
            details: Vec::new(),
        });
    }

    if !allow_changesets {
        let changesets: Vec<String> = files
            .iter()
            .filter(|f| f.raw_name.starts_with(".changeset/"))
            .map(|f| f.display_name.clone())
            .collect();
        if !changesets.is_empty() {
            check_locations.insert("no-changesets".into(), changesets[0].clone());
            findings.push(PreflightFinding {
                check: "no-changesets".into(),
                severity: Severity::Fail,
                message: "Unexpected `.changeset/` file(s) added.".into(),
                details: changesets,
            });
        }
    }

    if let Some(lock_finding) = check_lockfile_churn(&raw_changed_files) {
        if let Some(first_lock) = lock_finding.details.first() {
            check_locations.insert("diff-lockfile-churn".into(), first_lock.clone());
        }
        findings.push(lock_finding);
    }

    let forbid_regexes: Vec<(String, Regex)> = forbid_terms
        .iter()
        .filter_map(|t| compile_forbid_regex(t).map(|r| (t.trim().to_string(), r)))
        .collect();

    let mut debug_hits = Vec::new();
    let mut secret_hits = Vec::new();
    let mut local_path_hits = Vec::new();
    let mut forbid_hits = Vec::new();
    let mut omitted_patch_files = Vec::new();

    for file in &files {
        if is_ignored_path(&file.raw_name, &contract.ignore_diff_paths) {
            continue;
        }
        let Some(ref patch) = file.patch else {
            if file.status != "removed" && (file.changes > 0 || file.status != "renamed") {
                check_locations
                    .entry("diff-truncation".into())
                    .or_insert_with(|| file.display_name.clone());
                omitted_patch_files.push(format!("{} ({})", file.display_name, file.status));
            }
            continue;
        };
        let mut in_hunk = false;
        for line in patch.lines() {
            if line.starts_with("@@ ") {
                in_hunk = true;
                continue;
            }
            if !in_hunk {
                continue;
            }
            let Some(added) = line.strip_prefix('+') else {
                continue;
            };
            let stripped = strip_invisible(added).text;
            let clean_preview = sanitize_inline(&stripped).text;
            if let Some(label) = detect_debug_artifact(&file.raw_name, &stripped) {
                check_locations
                    .entry("diff-debug-artifacts".into())
                    .or_insert_with(|| file.display_name.clone());
                debug_hits.push(format!(
                    "{}: {label} -> {}",
                    file.display_name,
                    truncate_chars(&clean_preview, 80)
                ));
            }
            if let Some((kind, redacted)) = detect_secret(&stripped) {
                check_locations
                    .entry("diff-secrets".into())
                    .or_insert_with(|| file.display_name.clone());
                secret_hits.push(format!("{}: {kind} ({redacted})", file.display_name));
            }
            if let Some(leaked) = detect_local_path(&stripped) {
                check_locations
                    .entry("diff-local-paths".into())
                    .or_insert_with(|| file.display_name.clone());
                local_path_hits.push(format!(
                    "{}: {}",
                    file.display_name,
                    sanitize_inline(&leaked).text
                ));
            }
            for (term, re) in &forbid_regexes {
                if re.is_match(&stripped) {
                    check_locations
                        .entry("diff-forbidden-terms".into())
                        .or_insert_with(|| file.display_name.clone());
                    forbid_hits.push(format!(
                        "{}: forbidden `{}` -> {}",
                        file.display_name,
                        sanitize_inline(term).text,
                        truncate_chars(&clean_preview, 80)
                    ));
                }
            }
        }
    }

    if total_files > files.len() || !omitted_patch_files.is_empty() {
        let mut parts = Vec::new();
        if total_files > files.len() {
            parts.push(format!(
                "inspected first {} of {total_files} changed file(s)",
                files.len()
            ));
        }
        if !omitted_patch_files.is_empty() {
            parts.push(format!(
                "{} file(s) had no patch returned by GitHub API (binary or oversized diff)",
                omitted_patch_files.len()
            ));
        }
        findings.push(PreflightFinding {
            check: "diff-truncation".into(),
            severity: Severity::Warn,
            message: format!(
                "Partial remote diff coverage ({}); run local preflight to audit all files.",
                parts.join("; ")
            ),
            details: omitted_patch_files.into_iter().take(10).collect(),
        });
    }

    findings.extend(finalize_diff_scan_findings(
        debug_hits,
        secret_hits,
        local_path_hits,
        forbid_hits,
    ));

    // 3. Title & body checks (CLI overrides PR metadata when supplied).
    let raw_pr_title = pr.get("title").and_then(Value::as_str).unwrap_or("");
    let effective_title = match req.title {
        Some(ref t) => t.clone(),
        None => sanitize_inline(raw_pr_title).text,
    };
    findings.extend(check_title(
        &effective_title,
        conventional_titles,
        single_scope,
    ));

    let raw_pr_body = pr.get("body").and_then(Value::as_str).unwrap_or("");
    let effective_body = if let Some(ref b) = req.body {
        b.clone()
    } else if req.use_draft {
        read_auto_draft_body(Path::new("."))?
    } else {
        strip_invisible(raw_pr_body).text
    };
    findings.extend(check_body(
        &effective_body,
        Some(&effective_title),
        require_issue,
        req.allow_long,
        max_body_words,
        &forbid_terms,
    ));

    let findings = apply_rule_overrides(findings, &contract.rule_overrides);

    Ok(PreflightReport::new(
        findings,
        req.strict,
        None,
        Some(format!("{full_name}#{pr_number} ({pr_state})")),
        Some(clean_base_ref),
        contract.source,
    )
    .with_locations(primary_file, check_locations))
}

fn load_remote_base_contract(
    client: &GitHubClient,
    pr_spec: &TargetSpec,
    full_name: &str,
    raw_base_ref: &str,
    clean_base_ref: &str,
) -> Result<LoadedLocalContract, AppError> {
    for rel in REPO_CONTRACT_PATHS {
        if let Some(raw_toml) =
            client.fetch_file_text(&pr_spec.owner, &pr_spec.name, rel, Some(raw_base_ref))?
        {
            let source = format!("{full_name}@{clean_base_ref}:{rel}");
            return load_contract_from_toml_str(&source, &raw_toml);
        }
    }
    Ok(LoadedLocalContract::default())
}

fn apply_rule_overrides(
    findings: Vec<PreflightFinding>,
    overrides: &BTreeMap<String, RuleLevel>,
) -> Vec<PreflightFinding> {
    if overrides.is_empty() {
        return findings;
    }
    let mut out = Vec::with_capacity(findings.len());
    for mut f in findings {
        match overrides.get(&f.check) {
            Some(RuleLevel::Off) => continue,
            Some(RuleLevel::Warn) => {
                if f.severity == Severity::Fail {
                    f.severity = Severity::Warn;
                }
                out.push(f);
            }
            Some(RuleLevel::Fail) => {
                if f.severity == Severity::Warn {
                    f.severity = Severity::Fail;
                }
                out.push(f);
            }
            None => out.push(f),
        }
    }
    out
}

fn check_commit_hygiene(
    commits: &[CommitInfo],
    check_commits: bool,
    require_dco: bool,
    conventional_titles: bool,
    single_scope: bool,
    partial_coverage: bool,
) -> Vec<PreflightFinding> {
    let mut findings = Vec::new();
    let scope_word = if partial_coverage {
        "inspected commit"
    } else {
        "commit"
    };

    if check_commits {
        let non_merge: Vec<&CommitInfo> = commits.iter().filter(|c| !c.is_merge).collect();
        if !non_merge.is_empty() {
            let mut bad = Vec::new();
            for c in &non_merge {
                let clean_subj = strip_invisible(&c.subject).text;
                let subj = clean_subj.trim();
                let mut reason = None;
                if subj.is_empty() || vague_title_re().is_match(subj) {
                    reason = Some("vague or empty subject");
                } else if conventional_titles {
                    if let Some(caps) = conventional_title_re().captures(subj) {
                        if single_scope
                            && let Some(scope_m) = caps.get(3)
                            && !is_single_scope(scope_m.as_str())
                        {
                            reason = Some("multiple scopes");
                        }
                    } else {
                        reason = Some("not conventional `type(scope): summary`");
                    }
                }
                if let Some(why) = reason {
                    bad.push(format!(
                        "{}: {} ({why})",
                        sanitize_inline(&c.short_sha).text,
                        truncate_chars(&sanitize_inline(subj).text, 72)
                    ));
                }
            }

            if bad.is_empty() {
                findings.push(PreflightFinding {
                    check: "git-commit-messages".into(),
                    severity: Severity::Pass,
                    message: format!(
                        "All {} {scope_word} subject(s) match the repository title convention.",
                        non_merge.len()
                    ),
                    details: Vec::new(),
                });
            } else {
                findings.push(PreflightFinding {
                    check: "git-commit-messages".into(),
                    severity: Severity::Fail,
                    message: format!(
                        "Found {} commit(s) with non-conforming subject lines.",
                        bad.len()
                    ),
                    details: bad.into_iter().take(8).collect(),
                });
            }
        }
    }

    if require_dco {
        let mut missing = Vec::new();
        for c in commits {
            let clean_body = strip_invisible(&c.body).text;
            if !dco_signoff_re().is_match(&clean_body) {
                missing.push(format!(
                    "{}: {}",
                    sanitize_inline(&c.short_sha).text,
                    truncate_chars(&sanitize_inline(&c.subject).text, 72)
                ));
            }
        }
        if missing.is_empty() {
            findings.push(PreflightFinding {
                check: "git-dco".into(),
                severity: Severity::Pass,
                message: format!(
                    "All {} {scope_word}(s) include a DCO `Signed-off-by:` trailer.",
                    commits.len()
                ),
                details: Vec::new(),
            });
        } else {
            findings.push(PreflightFinding {
                check: "git-dco".into(),
                severity: Severity::Fail,
                message: format!(
                    "Missing `Signed-off-by:` DCO trailer on {} commit(s). Re-sign with `git commit --amend -s` or `git rebase --signoff`.",
                    missing.len()
                ),
                details: missing.into_iter().take(8).collect(),
            });
        }
    }

    findings
}

fn finalize_diff_scan_findings(
    debug_hits: Vec<String>,
    secret_hits: Vec<String>,
    local_path_hits: Vec<String>,
    forbid_hits: Vec<String>,
) -> Vec<PreflightFinding> {
    let mut findings = Vec::new();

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

    findings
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
    check_commits: bool,
    require_dco: bool,
    conventional_titles: bool,
    single_scope: bool,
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
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_dangerous_invisible(c))
    {
        return Err(AppError::Security(format!(
            "Refused unsafe git ref '{}'.",
            sanitize_inline(trimmed).text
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

    if let Some(uh) = upstream_head
        && let Ok(valid) = validate_git_ref(&uh)
    {
        candidates.push(valid);
    }
    if let Some(oh) = origin_head
        && let Ok(valid) = validate_git_ref(&oh)
    {
        candidates.push(valid);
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

struct GitCheckOutput {
    base_ref: String,
    findings: Vec<PreflightFinding>,
    primary_file: Option<String>,
    check_locations: BTreeMap<String, String>,
    head_commit: Option<(String, String)>,
}

fn check_git_repo(
    repo_root: &Path,
    branch: &str,
    explicit_base: Option<&str>,
    contract_base: Option<&str>,
    opts: &GitCheckOptions<'_>,
) -> Result<GitCheckOutput, AppError> {
    let mut findings = Vec::new();
    let mut check_locations: BTreeMap<String, String> = BTreeMap::new();

    // 1. Base ref resolution
    let base_ref = resolve_base_ref(repo_root, explicit_base, contract_base, branch)?;
    let safe_base_ref = sanitize_inline(&base_ref).text;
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

    let safe_branch = sanitize_inline(branch).text;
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
            message: format!(
                "Currently on `{safe_branch}`. Open PRs from a dedicated topic branch."
            ),
            details: Vec::new(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "git-branch".into(),
            severity: Severity::Pass,
            message: format!("On topic branch `{safe_branch}`."),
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
                    "-z",
                    "--format=%h%n%P%n%ae%n%s%n%b",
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
        .map(|l| sanitize_inline(l).text)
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

    // Commits ahead, merge commits, commit metadata, and author emails from single `git log -z`.
    let mut commit_count = 0usize;
    let mut merge_count = 0usize;
    let mut commit_emails = BTreeSet::new();
    let mut commits = Vec::new();
    for record in log_out.stdout.split('\0') {
        if record.is_empty() {
            continue;
        }
        let mut fields = record.splitn(5, '\n');
        let short_sha = fields.next().unwrap_or("").trim().to_string();
        let parents = fields.next().unwrap_or("").trim();
        let email = fields.next().unwrap_or("").trim();
        let subject = fields.next().unwrap_or("").trim().to_string();
        let body = fields.next().unwrap_or("").to_string();

        commit_count += 1;
        let is_merge = parents.split_whitespace().count() >= 2;
        if is_merge {
            merge_count += 1;
        }
        let clean_email = email.to_ascii_lowercase();
        if !clean_email.is_empty() {
            commit_emails.insert(clean_email);
        }
        commits.push(CommitInfo {
            short_sha,
            subject,
            body,
            is_merge,
        });
    }

    if commit_count == 0 {
        findings.push(PreflightFinding {
            check: "git-commits".into(),
            severity: Severity::Fail,
            message: format!("No commits ahead of `{safe_base_ref}`."),
            details: Vec::new(),
        });
        return Ok(GitCheckOutput {
            base_ref: safe_base_ref,
            findings,
            primary_file: None,
            check_locations,
            head_commit: None,
        });
    }

    if merge_count > 0 {
        findings.push(PreflightFinding {
            check: "git-rebase".into(),
            severity: Severity::Fail,
            message: format!(
                "Found {merge_count} merge commit(s) between `{safe_base_ref}` and HEAD. Rebase cleanly instead."
            ),
            details: Vec::new(),
        });
    } else {
        findings.push(PreflightFinding {
            check: "git-rebase".into(),
            severity: Severity::Pass,
            message: format!(
                "{commit_count} clean non-merge commit(s) ahead of `{safe_base_ref}`."
            ),
            details: Vec::new(),
        });
    }

    // Optional commit subject & DCO checks (reusing the same single git log call)
    findings.extend(check_commit_hygiene(
        &commits,
        opts.check_commits,
        opts.require_dco,
        opts.conventional_titles,
        opts.single_scope,
        false,
    ));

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

        let display_file = {
            let clean = sanitize_inline(&current_file).text;
            if clean.is_empty() {
                "<unprintable-path>".to_string()
            } else {
                clean
            }
        };
        let stripped = strip_invisible(added).text;
        let clean_preview = sanitize_inline(&stripped).text;
        if let Some(label) = detect_debug_artifact(&current_file, &stripped) {
            check_locations
                .entry("diff-debug-artifacts".into())
                .or_insert_with(|| display_file.clone());
            debug_hits.push(format!(
                "{display_file}: {label} -> {}",
                truncate_chars(&clean_preview, 80)
            ));
        }
        if let Some((kind, redacted)) = detect_secret(&stripped) {
            check_locations
                .entry("diff-secrets".into())
                .or_insert_with(|| display_file.clone());
            secret_hits.push(format!("{display_file}: {kind} ({redacted})"));
        }
        if let Some(leaked) = detect_local_path(&stripped) {
            check_locations
                .entry("diff-local-paths".into())
                .or_insert_with(|| display_file.clone());
            local_path_hits.push(format!("{display_file}: {}", sanitize_inline(&leaked).text));
        }
        for (term, re) in &forbid_regexes {
            if re.is_match(&stripped) {
                check_locations
                    .entry("diff-forbidden-terms".into())
                    .or_insert_with(|| display_file.clone());
                forbid_hits.push(format!(
                    "{display_file}: forbidden `{}` -> {}",
                    sanitize_inline(term).text,
                    truncate_chars(&clean_preview, 80)
                ));
            }
        }
    }

    let primary_file = changed_files
        .first()
        .map(|f| sanitize_inline(f).text)
        .filter(|f| !f.is_empty());
    if let Some(ref first) = primary_file {
        check_locations.insert("diff-scope".into(), first.clone());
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
            details: changed_files
                .iter()
                .take(12)
                .map(|f| sanitize_inline(f).text)
                .collect(),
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
            .map(|f| sanitize_inline(f).text)
            .collect();
        if !changesets.is_empty() {
            check_locations.insert("no-changesets".into(), changesets[0].clone());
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
        let mut first_fail_bin: Option<String> = None;
        let mut first_warn_bin: Option<String> = None;
        for bin_path in &binary_files {
            if let Some(size) = head_blob_size(repo_root, bin_path) {
                let kib = size / 1024;
                let safe_bin = sanitize_inline(bin_path).text;
                if size > BINARY_FAIL_BYTES {
                    if first_fail_bin.is_none() {
                        first_fail_bin = Some(safe_bin.clone());
                    }
                    fail_bins.push(format!("{safe_bin} ({kib} KiB)"));
                } else if size > BINARY_WARN_BYTES {
                    if first_warn_bin.is_none() {
                        first_warn_bin = Some(safe_bin.clone());
                    }
                    warn_bins.push(format!("{safe_bin} ({kib} KiB)"));
                }
            }
        }
        if !fail_bins.is_empty() {
            if let Some(loc) = first_fail_bin {
                check_locations.insert("diff-binary-size".into(), loc);
            }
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
            if let Some(loc) = first_warn_bin {
                check_locations.insert("diff-binary-size".into(), loc);
            }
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
        if let Some(first_lock) = lock_finding.details.first() {
            check_locations.insert("diff-lockfile-churn".into(), first_lock.clone());
        }
        findings.push(lock_finding);
    }

    findings.extend(finalize_diff_scan_findings(
        debug_hits,
        secret_hits,
        local_path_hits,
        forbid_hits,
    ));

    // 8. Guardrails script detection / opt-in execution
    if let Some((guard_rel, guard_finding)) = handle_guardrails(
        repo_root,
        opts.guardrails_scripts,
        opts.run_guardrails,
        opts.guardrails_timeout_secs,
    )? {
        check_locations.insert("repo-guardrails".into(), guard_rel);
        findings.push(guard_finding);
    }

    let head_commit = commits.first().map(|c| (c.subject.clone(), c.body.clone()));

    Ok(GitCheckOutput {
        base_ref: safe_base_ref,
        findings,
        primary_file,
        check_locations,
        head_commit,
    })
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
            details: bad_emails
                .into_iter()
                .map(|e| sanitize_inline(&e).text)
                .collect(),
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
            details: emails
                .into_iter()
                .map(|e| sanitize_inline(&e).text)
                .collect(),
        };
    }

    PreflightFinding {
        check: "git-identity".into(),
        severity: Severity::Pass,
        message: format!(
            "Git identity configured and consistent across commits ({}).",
            sanitize_inline(&cfg_name).text
        ),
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
                    stray.push(sanitize_inline(file).text);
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
) -> Result<Option<(String, PreflightFinding)>, AppError> {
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
    let safe_rel = sanitize_inline(&rel).text;

    if !run_guardrails {
        return Ok(Some((
            safe_rel.clone(),
            PreflightFinding {
                check: "repo-guardrails".into(),
                severity: Severity::Warn,
                message: format!(
                    "Repo defines `{safe_rel}` (not executed automatically). Inspect it and re-run with `--run-guardrails`."
                ),
                details: Vec::new(),
            },
        )));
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
                "Refused guardrails script '{safe_rel}' with unsupported extension '.{other}'; only .sh and .ps1 are allowed."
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
        return Ok(Some((
            safe_rel.clone(),
            PreflightFinding {
                check: "repo-guardrails".into(),
                severity: Severity::Fail,
                message: format!(
                    "`{safe_rel}` timed out after {timeout_secs}s and was terminated."
                ),
                details: output_lines.into_iter().take(8).collect(),
            },
        )));
    }

    if success {
        Ok(Some((
            safe_rel.clone(),
            PreflightFinding {
                check: "repo-guardrails".into(),
                severity: Severity::Pass,
                message: format!("`{safe_rel}` passed."),
                details: Vec::new(),
            },
        )))
    } else {
        Ok(Some((
            safe_rel.clone(),
            PreflightFinding {
                check: "repo-guardrails".into(),
                severity: Severity::Fail,
                message: format!("`{safe_rel}` failed."),
                details: output_lines.into_iter().take(8).collect(),
            },
        )))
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

    let safe_title = sanitize_inline(cleaned).text;
    let stripped_title = strip_invisible(cleaned).text;
    let stripped_trimmed = stripped_title.trim();

    if stripped_trimmed.is_empty() {
        findings.push(PreflightFinding {
            check: "pr-title".into(),
            severity: Severity::Fail,
            message: "PR title is empty.".into(),
            details: Vec::new(),
        });
        return findings;
    }

    if vague_title_re().is_match(stripped_trimmed) {
        findings.push(PreflightFinding {
            check: "pr-title-clarity".into(),
            severity: Severity::Fail,
            message: format!("PR title is too vague: `{safe_title}`."),
            details: Vec::new(),
        });
    }

    if require_conventional {
        if let Some(caps) = conventional_title_re().captures(stripped_trimmed) {
            findings.push(PreflightFinding {
                check: "pr-title-format".into(),
                severity: Severity::Pass,
                message: format!("Conventional PR title valid: `{safe_title}`."),
                details: Vec::new(),
            });
            if enforce_single_scope
                && let Some(scope_m) = caps.get(3)
                && !is_single_scope(scope_m.as_str())
            {
                let safe_scope = sanitize_inline(scope_m.as_str()).text;
                findings.push(PreflightFinding {
                    check: "pr-title-scope".into(),
                    severity: Severity::Fail,
                    message: format!(
                        "PR title scope `{safe_scope}` contains multiple scopes; this repository expects a single scope."
                    ),
                    details: Vec::new(),
                });
            }
        } else {
            findings.push(PreflightFinding {
                check: "pr-title-format".into(),
                severity: Severity::Fail,
                message: format!(
                    "PR title does not follow `type(scope): summary`: `{safe_title}`."
                ),
                details: vec![
                    "Expected prefixes: feat, fix, docs, chore, refactor, test, perf, ci, build."
                        .into(),
                ],
            });
        }
    }

    if stripped_trimmed.ends_with('.') {
        findings.push(PreflightFinding {
            check: "pr-title-period".into(),
            severity: Severity::Warn,
            message: "Remove trailing period from PR title.".into(),
            details: Vec::new(),
        });
    }

    let char_len = stripped_trimmed.chars().count();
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
    let stripped = strip_invisible(body).text;
    let cleaned = stripped.trim();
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
        .map(|m| truncate_chars(&sanitize_inline(m.as_str()).text, 80))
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
            .map(|t| {
                let clean = strip_invisible(t).text;
                needs_issue_prefix_re().is_match(clean.trim())
            })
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
            let safe_term = sanitize_inline(trimmed).text;
            findings.push(PreflightFinding {
                check: "forbidden-term-body".into(),
                severity: Severity::Fail,
                message: format!("Forbidden repo term `{safe_term}` appears in PR description."),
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
    if line.chars().any(is_dangerous_invisible) {
        let clean = strip_invisible(line).text;
        return scan_windows_local_path(&clean).or_else(|| scan_unix_local_path(&clean));
    }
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
            r"(?i)^(?:[a-z]+(?:\([^)]+\))?!?:\s*)?(fix bug|bug fix|update|changes|wip|test|misc|stuff|cleanup|fix issue)\.?$",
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
