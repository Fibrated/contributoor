//! High-signal open issue scout and transparent mergeability scorer.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use clap::ValueEnum;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::AppError;
use crate::github::{GitHubClient, GitHubTransport};
use crate::health::{HealthWarning, ScoreFactor, analyze_targets_parallel};
use crate::parallel::map_bounded;
use crate::sanitize::{sanitize_inline, strip_invisible};
use crate::target::TargetRepo;
use crate::time::{days_since, format_unix_date, now_unix_secs};

const SCOUT_QUERY: &str = r#"
query($owner: String!, $name: String!, $limit: Int!, $labels: [String!]) {
  repository(owner: $owner, name: $name) {
    nameWithOwner
    issues(states: OPEN, first: $limit, labels: $labels, orderBy: {field: UPDATED_AT, direction: DESC}) {
      nodes {
        number
        title
        url
        body
        createdAt
        updatedAt
        author {
          login
        }
        assignees(first: 5) {
          totalCount
        }
        labels(first: 12) {
          nodes {
            name
          }
        }
        comments(last: 10) {
          totalCount
          nodes {
            author {
              login
            }
            authorAssociation
            body
            createdAt
          }
        }
        timelineItems(itemTypes: [CROSS_REFERENCED_EVENT], last: 12) {
          nodes {
            ... on CrossReferencedEvent {
              source {
                __typename
                ... on PullRequest {
                  number
                  state
                  url
                  title
                  isDraft
                }
              }
            }
          }
        }
      }
    }
  }
}
"#;

const SCOUT_SEARCH_QUERY: &str = r#"
query($owner: String!, $name: String!, $q: String!, $limit: Int!) {
  repository(owner: $owner, name: $name) {
    nameWithOwner
  }
  search(query: $q, type: ISSUE, first: $limit) {
    nodes {
      ... on Issue {
        number
        state
        title
        url
        body
        createdAt
        updatedAt
        repository {
          nameWithOwner
        }
        author {
          login
        }
        assignees(first: 5) {
          totalCount
        }
        labels(first: 12) {
          nodes {
            name
          }
        }
        comments(last: 10) {
          totalCount
          nodes {
            author {
              login
            }
            authorAssociation
            body
            createdAt
          }
        }
        timelineItems(itemTypes: [CROSS_REFERENCED_EVENT], last: 12) {
          nodes {
            ... on CrossReferencedEvent {
              source {
                __typename
                ... on PullRequest {
                  number
                  state
                  url
                  title
                  isDraft
                }
              }
            }
          }
        }
      }
    }
  }
}
"#;

const SKIP_LABELS: &[&str] = &[
    "wontfix",
    "duplicate",
    "invalid",
    "stale",
    "needs-design",
    "needs design",
    "needs-triage",
    "needs-repro",
    "needs repro",
    "blocked",
    "question",
    "support",
    "discussion",
    "epic",
    "rfc",
    "automation",
    "model-sync",
];

const BUG_LABELS: &[&str] = &[
    "bug",
    "c-bug",
    "type: bug",
    "type:bug",
    "type/bug",
    "reproduced",
    "s-bug-confirmed",
    "regression",
    "crash",
    "perf",
    "performance",
    "security",
];

const WELCOMING_LABELS: &[&str] = &[
    "help wanted",
    "help-wanted",
    "good first issue",
    "good-first-issue",
    "contributor friendly",
    "contributions welcome",
    "e-easy",
];

const FEATURE_LABELS: &[&str] = &[
    "enhancement",
    "feature",
    "feature-request",
    "feature request",
    "type/feature",
    "proposal",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PlatformPreference {
    Auto,
    Windows,
    Macos,
    Linux,
    Any,
}

impl PlatformPreference {
    pub fn resolve(self) -> Self {
        match self {
            Self::Auto => {
                if cfg!(target_os = "windows") {
                    Self::Windows
                } else if cfg!(target_os = "macos") {
                    Self::Macos
                } else if cfg!(target_os = "linux") {
                    Self::Linux
                } else {
                    Self::Any
                }
            }
            other => other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Linux => "linux",
            Self::Any => "any",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkedPr {
    pub number: u64,
    pub state: String,
    pub url: String,
    pub title: String,
    pub is_draft: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueOpportunity {
    pub repo: String,
    pub tier: u8,
    pub org_group: String,
    pub number: u64,
    pub title: String,
    pub url: String,
    pub created_at: String,
    pub updated_at: String,
    pub author: String,
    pub labels: Vec<String>,
    pub comment_count: u64,
    pub maintainer_commented: bool,
    pub assignee_count: u64,
    pub open_competing_prs: Vec<LinkedPr>,
    pub matched_platform: Option<String>,
    pub score: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_health_score: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_verdict: Option<String>,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
    pub breakdown: Vec<ScoreFactor>,
}

#[derive(Debug, Clone)]
pub struct ScoutOptions {
    pub per_repo: u32,
    pub min_score: u32,
    pub platform: PlatformPreference,
    pub include_claimed: bool,
    pub since_days: Option<u64>,
    pub include_labels: Vec<String>,
    pub exclude_labels: Vec<String>,
    pub search: Option<String>,
    pub weighted: bool,
}

pub struct ScoutRunOutput {
    pub opportunities: Vec<IssueOpportunity>,
    pub warnings: Vec<HealthWarning>,
    pub failed_scout_targets: usize,
}

pub fn scout_targets_parallel(
    client: &GitHubClient,
    targets: &[TargetRepo],
    opts: &ScoutOptions,
    max_workers: usize,
) -> ScoutRunOutput {
    let now_unix = now_unix_secs();
    let resolved_platform = opts.platform.resolve();

    let (health_map, health_warnings): (BTreeMap<String, (u32, String)>, Vec<HealthWarning>) =
        if opts.weighted {
            let (health_items, h_warnings) = analyze_targets_parallel(client, targets, max_workers);
            let map = health_items
                .into_iter()
                .map(|h| {
                    (
                        h.repo.to_ascii_lowercase(),
                        (h.receptiveness_score, h.verdict),
                    )
                })
                .collect();
            (map, h_warnings)
        } else {
            (BTreeMap::new(), Vec::new())
        };

    let per_target = map_bounded(targets, max_workers, |target| {
        scout_repo(client, target, opts, resolved_platform, now_unix)
    });

    let mut all_opps = Vec::new();
    let mut warnings = Vec::new();
    let mut failed_repos = BTreeSet::new();
    let mut failed_scout_targets = 0usize;
    for (target, res) in targets.iter().zip(per_target) {
        match res {
            Ok(opps) => all_opps.extend(opps),
            Err(e) => {
                failed_scout_targets += 1;
                failed_repos.insert(target.repo.to_ascii_lowercase());
                if let Ok(spec) = target.spec() {
                    failed_repos.insert(spec.full_name().to_ascii_lowercase());
                }
                warnings.push(HealthWarning {
                    repo: target.repo.clone(),
                    error: sanitize_inline(&e.to_string()).text,
                });
            }
        }
    }

    for hw in health_warnings {
        if !failed_repos.contains(&hw.repo.to_ascii_lowercase()) {
            warnings.push(HealthWarning {
                repo: hw.repo,
                error: format!("health weighting skipped: {}", hw.error),
            });
        }
    }

    if opts.weighted && !health_map.is_empty() {
        for opp in &mut all_opps {
            if let Some((health_score, verdict)) = health_map.get(&opp.repo.to_ascii_lowercase()) {
                let raw = opp.score;
                let blended = ((raw as f64 * 0.70) + (*health_score as f64 * 0.30))
                    .round()
                    .clamp(0.0, 100.0) as u32;
                let delta = blended as i32 - raw as i32;
                opp.score = blended;
                opp.repo_health_score = Some(*health_score);
                opp.repo_verdict = Some(verdict.clone());
                opp.breakdown.push(ScoreFactor {
                    factor: "repo-health".into(),
                    delta,
                    reason: format!(
                        "blended 70/30 with repo receptiveness {health_score}/100 ({verdict})"
                    ),
                });
                if verdict == "PRIME" {
                    opp.reasons.push("PRIME repo receptiveness".into());
                } else if verdict == "HARD" {
                    opp.warnings
                        .push(format!("HARD repo receptiveness ({health_score}/100)"));
                }
            }
        }
    }

    all_opps.retain(|o| o.score >= opts.min_score);

    all_opps.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| (b.tier == 1).cmp(&(a.tier == 1)))
            .then_with(|| b.maintainer_commented.cmp(&a.maintainer_commented))
            .then_with(|| a.comment_count.cmp(&b.comment_count))
    });

    ScoutRunOutput {
        opportunities: all_opps,
        warnings,
        failed_scout_targets,
    }
}

/// Strips double quotes and doubles backslashes so a value wrapped in `"..."`
/// can never emit an escaped closing quote (`\"`) in GitHub's search parser.
fn escape_search_quoted(raw: &str) -> String {
    sanitize_inline(raw)
        .text
        .replace('"', "")
        .replace('\\', "\\\\")
}

/// Builds a strictly scoped read-only GitHub issue search query string.
/// Neutralizes `:` qualifiers, boolean operators, flag prefixes, and backslash
/// quote-escapes inside user keywords so search terms cannot escape `repo:owner/name`.
pub fn build_scout_search_query(
    owner: &str,
    name: &str,
    terms: &str,
    include_labels: &[String],
    exclude_labels: &[String],
    since_days: Option<u64>,
    now_unix: i64,
) -> String {
    let mut parts = vec![
        format!("repo:{owner}/{name}"),
        "is:issue".to_string(),
        "is:open".to_string(),
        "sort:updated-desc".to_string(),
    ];

    if let Some(days) = since_days {
        let clamped_days = i64::try_from(days).unwrap_or(36_500).min(36_500);
        let cutoff = now_unix.saturating_sub(clamped_days.saturating_mul(86_400));
        parts.push(format!("updated:>={}", format_unix_date(cutoff)));
    }

    let safe_include: Vec<String> = include_labels
        .iter()
        .map(|l| escape_search_quoted(l))
        .filter(|l| !l.is_empty() && !l.contains(','))
        .collect();
    if !safe_include.is_empty() && safe_include.len() == include_labels.len() {
        let joined = safe_include
            .iter()
            .map(|l| format!("\"{l}\""))
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!("label:{joined}"));
    }

    for excl in exclude_labels {
        let clean = escape_search_quoted(excl);
        if !clean.is_empty() {
            parts.push(format!("-label:\"{clean}\""));
        }
    }

    let clean_terms = sanitize_inline(terms).text;
    for tok in clean_terms.split_whitespace() {
        let unquoted = tok.replace('"', "");
        if unquoted.is_empty() {
            continue;
        }
        if unquoted.contains([':', '(', ')', '\\'])
            || unquoted.starts_with(['-', '+'])
            || matches!(unquoted.as_str(), "OR" | "AND" | "NOT")
        {
            let escaped = unquoted.replace('\\', "\\\\");
            parts.push(format!("\"{escaped}\""));
        } else {
            parts.push(unquoted);
        }
    }

    parts.join(" ")
}

fn format_graphql_errors(errors: &[Value]) -> String {
    let msgs: Vec<String> = errors
        .iter()
        .filter_map(|e| e.get("message").and_then(Value::as_str))
        .map(|m| sanitize_inline(m).text)
        .filter(|m| !m.is_empty())
        .collect();
    if msgs.is_empty() {
        "unknown GraphQL error".to_string()
    } else {
        msgs.join("; ")
    }
}

fn extract_repository_obj<'a>(
    raw: &'a Value,
    errors: &[Value],
    repo_name: &str,
) -> Result<(&'a Value, String), AppError> {
    let repo_obj = match raw
        .get("data")
        .and_then(|d| d.get("repository"))
        .filter(|r| !r.is_null())
    {
        Some(obj) => obj,
        None => {
            let has_non_not_found = errors
                .iter()
                .any(|e| e.get("type").and_then(Value::as_str) != Some("NOT_FOUND"));
            if !errors.is_empty() && has_non_not_found {
                return Err(AppError::GitHub(format!(
                    "GitHub GraphQL error while scouting '{repo_name}': {}",
                    format_graphql_errors(errors)
                )));
            }
            return Err(AppError::NotFound(format!(
                "Repository '{repo_name}' was not found or is not accessible."
            )));
        }
    };

    let canonical_repo = repo_obj
        .get("nameWithOwner")
        .and_then(Value::as_str)
        .map(|s| sanitize_inline(s).text)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| repo_name.to_string());

    Ok((repo_obj, canonical_repo))
}

fn parse_search_response(raw: &Value, repo_name: &str) -> Result<(String, Vec<Value>), AppError> {
    let errors = raw
        .get("errors")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let (_, canonical_repo) = extract_repository_obj(raw, errors, repo_name)?;

    let has_search_level_error =
        errors
            .iter()
            .any(|e| match e.get("path").and_then(Value::as_array) {
                None => true,
                Some(path) => {
                    path.len() <= 2 && path.first().and_then(Value::as_str) == Some("search")
                }
            });

    let nodes = raw
        .get("data")
        .and_then(|d| d.get("search"))
        .and_then(|s| s.get("nodes"))
        .and_then(Value::as_array);

    match nodes {
        Some(_) if has_search_level_error => Err(AppError::GitHub(format!(
            "GitHub issue search failed for '{canonical_repo}': {}",
            format_graphql_errors(errors)
        ))),
        Some(arr) => Ok((canonical_repo, arr.clone())),
        None => {
            if !errors.is_empty() {
                Err(AppError::GitHub(format!(
                    "GitHub issue search failed for '{canonical_repo}': {}",
                    format_graphql_errors(errors)
                )))
            } else {
                Err(AppError::GitHub(format!(
                    "GitHub issue search returned an unexpected null response for '{canonical_repo}'."
                )))
            }
        }
    }
}

fn parse_issues_response(raw: &Value, repo_name: &str) -> Result<(String, Vec<Value>), AppError> {
    let errors = raw
        .get("errors")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let (repo_obj, canonical_repo) = extract_repository_obj(raw, errors, repo_name)?;

    let has_issues_level_error =
        errors
            .iter()
            .any(|e| match e.get("path").and_then(Value::as_array) {
                None => true,
                Some(path) => {
                    path.first().and_then(Value::as_str) == Some("repository")
                        && path.get(1).and_then(Value::as_str) == Some("issues")
                        && (path.len() == 2
                            || (path.len() == 3
                                && path.get(2).and_then(Value::as_str) == Some("nodes")))
                }
            });

    let nodes = repo_obj
        .get("issues")
        .and_then(|i| i.get("nodes"))
        .and_then(Value::as_array);

    match nodes {
        Some(_) if has_issues_level_error => Err(AppError::GitHub(format!(
            "GitHub issues query failed for '{canonical_repo}': {}",
            format_graphql_errors(errors)
        ))),
        Some(arr) => Ok((canonical_repo, arr.clone())),
        None => {
            if !errors.is_empty() {
                Err(AppError::GitHub(format!(
                    "GitHub issues query failed for '{canonical_repo}': {}",
                    format_graphql_errors(errors)
                )))
            } else {
                Err(AppError::GitHub(format!(
                    "GitHub issues query returned an unexpected null response for '{canonical_repo}'."
                )))
            }
        }
    }
}

fn scout_repo(
    client: &GitHubClient,
    target: &TargetRepo,
    opts: &ScoutOptions,
    resolved_platform: PlatformPreference,
    now_unix: i64,
) -> Result<Vec<IssueOpportunity>, AppError> {
    let spec = target.spec()?;
    let limit = opts.per_repo.clamp(1, 100);

    let include_lower: Vec<String> = opts
        .include_labels
        .iter()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .collect();
    let exclude_lower: Vec<String> = opts
        .exclude_labels
        .iter()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .collect();

    let search_terms = opts.search.as_deref().and_then(|raw| {
        let clean = sanitize_inline(raw).text;
        let has_token = clean
            .split_whitespace()
            .any(|tok| !tok.replace('"', "").is_empty());
        has_token.then_some(clean)
    });

    if let Some(terms) = search_terms {
        let q = build_scout_search_query(
            &spec.owner,
            &spec.name,
            &terms,
            &opts.include_labels,
            &opts.exclude_labels,
            opts.since_days,
            now_unix,
        );
        let raw = client.graphql_query(
            SCOUT_SEARCH_QUERY,
            &json!({
                "owner": spec.owner,
                "name": spec.name,
                "q": q,
                "limit": limit,
            }),
        )?;
        let (canonical_repo, mut nodes) = parse_search_response(&raw, &spec.full_name())?;

        // If the repository was renamed and searching under the old name returned empty,
        // retry once against the canonical `owner/name`.
        if nodes.is_empty()
            && !canonical_repo.eq_ignore_ascii_case(&spec.full_name())
            && let Some((canon_owner, canon_name)) = canonical_repo.split_once('/')
        {
            let canon_q = build_scout_search_query(
                canon_owner,
                canon_name,
                &terms,
                &opts.include_labels,
                &opts.exclude_labels,
                opts.since_days,
                now_unix,
            );
            let retry_raw = client.graphql_query(
                SCOUT_SEARCH_QUERY,
                &json!({
                    "owner": canon_owner,
                    "name": canon_name,
                    "q": canon_q,
                    "limit": limit,
                }),
            )?;
            let (_, retry_nodes) = parse_search_response(&retry_raw, &canonical_repo)?;
            nodes = retry_nodes;
        }

        let mut out = Vec::new();
        for node in &nodes {
            if node.is_null() {
                continue;
            }
            if let Some(state) = node.get("state").and_then(Value::as_str)
                && !state.eq_ignore_ascii_case("OPEN")
            {
                continue;
            }
            if let Some(node_repo) = node
                .get("repository")
                .and_then(|r| r.get("nameWithOwner"))
                .and_then(Value::as_str)
                && !sanitize_inline(node_repo)
                    .text
                    .eq_ignore_ascii_case(&canonical_repo)
            {
                continue;
            }
            if let Some(opp) = score_issue(
                target,
                &canonical_repo,
                node,
                resolved_platform,
                opts.include_claimed,
                opts.since_days,
                &include_lower,
                &exclude_lower,
                now_unix,
            ) {
                out.push(opp);
            }
        }
        return Ok(out);
    }

    let clean_labels: Vec<String> = opts
        .include_labels
        .iter()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let labels_var = if clean_labels.is_empty() {
        Value::Null
    } else {
        json!(clean_labels)
    };

    let raw = client.graphql_query(
        SCOUT_QUERY,
        &json!({
            "owner": spec.owner,
            "name": spec.name,
            "limit": limit,
            "labels": labels_var,
        }),
    )?;
    let (canonical_repo, nodes) = parse_issues_response(&raw, &spec.full_name())?;

    let mut out = Vec::new();
    for node in &nodes {
        if node.is_null() {
            continue;
        }
        if let Some(opp) = score_issue(
            target,
            &canonical_repo,
            node,
            resolved_platform,
            opts.include_claimed,
            opts.since_days,
            &include_lower,
            &exclude_lower,
            now_unix,
        ) {
            out.push(opp);
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn score_issue(
    target: &TargetRepo,
    canonical_repo: &str,
    issue: &Value,
    platform: PlatformPreference,
    include_claimed: bool,
    since_days: Option<u64>,
    include_labels: &[String],
    exclude_labels: &[String],
    now_unix: i64,
) -> Option<IssueOpportunity> {
    let number = issue.get("number").and_then(Value::as_u64)?;
    let title = sanitize_inline(issue.get("title").and_then(Value::as_str).unwrap_or("")).text;
    let body = strip_invisible(issue.get("body").and_then(Value::as_str).unwrap_or(""))
        .text
        .trim()
        .to_string();
    let url = sanitize_inline(issue.get("url").and_then(Value::as_str).unwrap_or("")).text;
    let author = issue
        .get("author")
        .and_then(|a| a.get("login"))
        .and_then(Value::as_str)
        .map(|s| sanitize_inline(s).text)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let created_at =
        sanitize_inline(issue.get("createdAt").and_then(Value::as_str).unwrap_or("")).text;
    let updated_at =
        sanitize_inline(issue.get("updatedAt").and_then(Value::as_str).unwrap_or("")).text;
    let assignee_count = issue
        .get("assignees")
        .and_then(|a| a.get("totalCount"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let labels: Vec<String> = issue
        .get("labels")
        .and_then(|l| l.get("nodes"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|n| {
                    n.get("name")
                        .and_then(Value::as_str)
                        .map(|s| sanitize_inline(s).text)
                })
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let labels_lower: BTreeSet<String> = labels.iter().map(|l| l.to_ascii_lowercase()).collect();

    // Extract cross-referenced OPEN PRs.
    let mut open_prs = Vec::new();
    let mut seen_pr_nums = BTreeSet::new();
    if let Some(items) = issue
        .get("timelineItems")
        .and_then(|t| t.get("nodes"))
        .and_then(Value::as_array)
    {
        for item in items {
            let Some(src) = item.get("source") else {
                continue;
            };
            if src.get("__typename").and_then(Value::as_str) != Some("PullRequest") {
                continue;
            }
            if src.get("state").and_then(Value::as_str) != Some("OPEN") {
                continue;
            }
            let Some(pr_num) = src.get("number").and_then(Value::as_u64) else {
                continue;
            };
            if seen_pr_nums.insert(pr_num) {
                open_prs.push(LinkedPr {
                    number: pr_num,
                    state: "OPEN".to_string(),
                    url: sanitize_inline(src.get("url").and_then(Value::as_str).unwrap_or("")).text,
                    title: sanitize_inline(src.get("title").and_then(Value::as_str).unwrap_or(""))
                        .text,
                    is_draft: src.get("isDraft").and_then(Value::as_bool).unwrap_or(false),
                });
            }
        }
    }

    let comments_obj = issue.get("comments");
    let comment_count = comments_obj
        .and_then(|c| c.get("totalCount"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let comment_nodes = comments_obj
        .and_then(|c| c.get("nodes"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let maintainer_commented = comment_nodes.iter().any(|c| {
        matches!(
            c.get("authorAssociation").and_then(Value::as_str),
            Some("OWNER" | "MEMBER" | "COLLABORATOR")
        )
    });
    let recent_start = comment_nodes.len().saturating_sub(4);
    let claimed_in_comment = comment_nodes[recent_start..].iter().any(|c| {
        let text = c.get("body").and_then(Value::as_str).unwrap_or("");
        claim_comment_re().is_match(text)
    });

    // Hard filters.
    if SKIP_LABELS.iter().any(|l| labels_lower.contains(*l)) {
        return None;
    }
    if !include_labels.is_empty() && !include_labels.iter().any(|l| labels_lower.contains(l)) {
        return None;
    }
    if exclude_labels.iter().any(|l| labels_lower.contains(l)) {
        return None;
    }
    if let Some(max_days) = since_days {
        let age = days_since(&updated_at, now_unix)?;
        if age > 0 && (age as u64) > max_days {
            return None;
        }
    }
    if !include_claimed && (assignee_count > 0 || !open_prs.is_empty()) {
        return None;
    }

    let mut score: i32 = 0;
    let mut reasons = Vec::new();
    let mut warnings = Vec::new();
    let mut breakdown = Vec::new();

    // 1. Zero competing PRs (+25)
    if open_prs.is_empty() {
        score += 25;
        reasons.push("0 open competing PRs".into());
        breakdown.push(ScoreFactor {
            factor: "competition".into(),
            delta: 25,
            reason: "no open linked PRs".into(),
        });
    } else {
        let msg = format!("{} open PR(s) already linked", open_prs.len());
        warnings.push(msg.clone());
        breakdown.push(ScoreFactor {
            factor: "competition".into(),
            delta: 0,
            reason: msg,
        });
    }

    // 2. Issue classification: bug vs welcoming vs unapproved feature
    let is_bug_label = BUG_LABELS.iter().any(|l| labels_lower.contains(*l));
    let is_welcoming = WELCOMING_LABELS.iter().any(|l| labels_lower.contains(*l));
    let is_feature_label = FEATURE_LABELS.iter().any(|l| labels_lower.contains(*l));
    let is_bug_title = bug_title_re().is_match(&title);
    let is_feature_title = feature_title_re().is_match(&title);

    if is_bug_label {
        score += 22;
        reasons.push("labeled bug/perf".into());
        breakdown.push(ScoreFactor {
            factor: "issue-type".into(),
            delta: 22,
            reason: "bug/perf/security label".into(),
        });
    } else if is_bug_title && !is_feature_label && !is_feature_title {
        score += 18;
        reasons.push("bug/crash signal in title".into());
        breakdown.push(ScoreFactor {
            factor: "issue-type".into(),
            delta: 18,
            reason: "bug/crash signal in title".into(),
        });
    }

    if is_welcoming {
        score += 15;
        reasons.push("maintainer-welcoming label".into());
        breakdown.push(ScoreFactor {
            factor: "welcoming".into(),
            delta: 15,
            reason: "good first issue / help wanted".into(),
        });
    }

    if (is_feature_label || is_feature_title) && !is_welcoming && !is_bug_label {
        score -= 20;
        let msg = "unapproved feature request (check design approval first)".to_string();
        warnings.push(msg.clone());
        breakdown.push(ScoreFactor {
            factor: "feature-risk".into(),
            delta: -20,
            reason: msg,
        });
    }

    // 3. Neutral platform relevance (+12 when matching chosen platform)
    let matched_platform = detect_platform_match(&title, &body, &labels_lower, platform);
    if let Some(ref plat) = matched_platform {
        score += 12;
        reasons.push(format!("{plat} platform match"));
        breakdown.push(ScoreFactor {
            factor: "platform".into(),
            delta: 12,
            reason: format!("matches {plat} environment"),
        });
    }

    // 4. Target preferred labels (+6)
    let pref_match = target
        .preferred_labels
        .iter()
        .any(|p| labels_lower.contains(&p.to_ascii_lowercase()));
    if pref_match {
        score += 6;
        breakdown.push(ScoreFactor {
            factor: "preferred-label".into(),
            delta: 6,
            reason: "matches target preferred label".into(),
        });
    }

    // 5. Freshness & maintainer engagement
    let age_days = days_since(&updated_at, now_unix).unwrap_or(999);
    if age_days <= 7 {
        score += 10;
        reasons.push("active this week".into());
        breakdown.push(ScoreFactor {
            factor: "freshness".into(),
            delta: 10,
            reason: format!("updated {age_days}d ago"),
        });
    } else if age_days <= 30 {
        score += 6;
        breakdown.push(ScoreFactor {
            factor: "freshness".into(),
            delta: 6,
            reason: format!("updated {age_days}d ago"),
        });
    } else if age_days > 180 {
        score -= 10;
        let msg = format!("stale ({age_days}d since update)");
        warnings.push(msg.clone());
        breakdown.push(ScoreFactor {
            factor: "freshness".into(),
            delta: -10,
            reason: msg,
        });
    }

    if maintainer_commented {
        score += 10;
        reasons.push("maintainer engaged".into());
        breakdown.push(ScoreFactor {
            factor: "maintainer".into(),
            delta: 10,
            reason: "maintainer commented".into(),
        });
    }

    // 6. Reproducibility & clarity
    let repro_hits = repro_signals_re().find_iter(&body).count();
    if repro_hits >= 2 && body.len() >= 120 {
        score += 14;
        reasons.push("clear repro details".into());
        breakdown.push(ScoreFactor {
            factor: "repro".into(),
            delta: 14,
            reason: "reproduction details present".into(),
        });
    } else if repro_hits >= 1 || body.len() >= 160 {
        score += 8;
        breakdown.push(ScoreFactor {
            factor: "repro".into(),
            delta: 8,
            reason: "some context/repro details".into(),
        });
    } else if body.len() < 60 {
        score -= 8;
        let msg = "thin issue description".to_string();
        warnings.push(msg.clone());
        breakdown.push(ScoreFactor {
            factor: "repro".into(),
            delta: -8,
            reason: msg,
        });
    }

    // 7. Contention signals
    if claimed_in_comment {
        score -= 15;
        let msg = "someone may have claimed this in comments".to_string();
        warnings.push(msg.clone());
        breakdown.push(ScoreFactor {
            factor: "claim-comment".into(),
            delta: -15,
            reason: msg,
        });
    }
    if comment_count > 18 {
        score -= 8;
        let msg = format!("long discussion ({comment_count} comments) - read carefully");
        warnings.push(msg.clone());
        breakdown.push(ScoreFactor {
            factor: "discussion".into(),
            delta: -8,
            reason: msg,
        });
    }
    if assignee_count > 0 {
        score -= 20;
        let msg = "already assigned".to_string();
        warnings.push(msg.clone());
        breakdown.push(ScoreFactor {
            factor: "assigned".into(),
            delta: -20,
            reason: msg,
        });
    }

    Some(IssueOpportunity {
        repo: canonical_repo.to_string(),
        tier: target.tier,
        org_group: target.org_group.clone(),
        number,
        title,
        url,
        created_at,
        updated_at,
        author,
        labels,
        comment_count,
        maintainer_commented,
        assignee_count,
        open_competing_prs: open_prs,
        matched_platform,
        score: score.clamp(0, 100) as u32,
        repo_health_score: None,
        repo_verdict: None,
        reasons,
        warnings,
        breakdown,
    })
}

fn detect_platform_match(
    title: &str,
    body: &str,
    labels_lower: &BTreeSet<String>,
    platform: PlatformPreference,
) -> Option<String> {
    if platform == PlatformPreference::Any {
        return None;
    }
    let body_prefix: String = body.chars().take(2000).collect();
    let combined = format!("{title}\n{body_prefix}");
    let title_lower = title.to_ascii_lowercase();

    match platform {
        PlatformPreference::Windows => {
            let other_only = (title_lower.starts_with("macos")
                || title_lower.starts_with("linux")
                || title_lower.starts_with("ios")
                || title_lower.starts_with("android")
                || labels_lower.contains("macos")
                || labels_lower.contains("platform/macos")
                || labels_lower.contains("linux")
                || labels_lower.contains("platform/linux"))
                && !title_lower.contains("windows")
                && !labels_lower.contains("windows")
                && !labels_lower.contains("platform/windows");
            if !other_only
                && (windows_re().is_match(&combined)
                    || labels_lower.contains("windows")
                    || labels_lower.contains("platform/windows"))
            {
                Some("windows".into())
            } else {
                None
            }
        }
        PlatformPreference::Macos => {
            let other_only = (title_lower.starts_with("windows")
                || title_lower.starts_with("linux")
                || labels_lower.contains("windows")
                || labels_lower.contains("platform/windows"))
                && !title_lower.contains("macos")
                && !labels_lower.contains("macos")
                && !labels_lower.contains("platform/macos");
            if !other_only
                && (macos_re().is_match(&combined)
                    || labels_lower.contains("macos")
                    || labels_lower.contains("platform/macos"))
            {
                Some("macos".into())
            } else {
                None
            }
        }
        PlatformPreference::Linux => {
            let other_only = (title_lower.starts_with("windows")
                || title_lower.starts_with("macos")
                || labels_lower.contains("windows")
                || labels_lower.contains("macos"))
                && !title_lower.contains("linux")
                && !labels_lower.contains("linux")
                && !labels_lower.contains("platform/linux");
            if !other_only
                && (linux_re().is_match(&combined)
                    || labels_lower.contains("linux")
                    || labels_lower.contains("platform/linux"))
            {
                Some("linux".into())
            } else {
                None
            }
        }
        PlatformPreference::Auto | PlatformPreference::Any => None,
    }
}

fn windows_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(windows|win32|win11|win10|powershell|pwsh|wsl|msvc|exe|msi|winget|backslash|crlf|cmd\.exe|ntfs)\b")
            .expect("valid windows regex")
    })
}

fn macos_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(macos|osx|darwin|xcode|homebrew|brew|cocoa|metal|appkit|apple silicon)\b",
        )
        .expect("valid macos regex")
    })
}

fn linux_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(linux|wayland|x11|systemd|glibc|musl|ubuntu|debian|fedora|arch linux|appimage|flatpak)\b")
            .expect("valid linux regex")
    })
}

fn bug_title_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(crash|panic|error|fail|fails|failing|broken|bug|regression|hang|freeze|leak|incorrect|wrong|cannot|can't|doesn't|does not|exception|segfault|corrupt|missing|stuck|clip|truncat)\b")
            .expect("valid bug title regex")
    })
}

fn feature_title_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(\[?(fr|feat|feature|feature request|rfc|proposal)\]?[:\s]|support\b|add\b|allow\b|ability to\b|option to\b)")
            .expect("valid feature title regex")
    })
}

fn repro_signals_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(steps to reproduce|reproduction|repro|expected behavior|actual behavior|stack trace|traceback|```|error:|panic|version:|os:)")
            .expect("valid repro regex")
    })
}

fn claim_comment_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(i('ll| will| am|'m) (work(ing)? on|tak(e|ing)|pick(ing)? up|fix(ing)?)|working on a pr|opening a pr|assigned to me)\b")
            .expect("valid claim comment regex")
    })
}
