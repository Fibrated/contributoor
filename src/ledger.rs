//! Local contribution pipeline ledger stored in the platform state directory.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::brand::{APP_NAME, ENV_STATE_DIR, LEDGER_FILENAME, schema_id};
use crate::cache::atomic_write_file;
use crate::error::AppError;
use crate::github::{GitHubClient, GitHubTransport};
use crate::health::HealthWarning;
use crate::parallel::map_bounded;
use crate::sanitize::sanitize_inline;
use crate::target::{parse_target_spec, validate_owner_repo};
use crate::time::{format_unix_rfc3339, now_unix_secs};

const PR_STATE_QUERY: &str = r#"
query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      number
      state
      isDraft
      url
    }
  }
}
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    Scouted,
    Reproduced,
    InProgress,
    PreflightPassed,
    PrOpen,
    InReview,
    Merged,
    Closed,
    Dropped,
}

impl Stage {
    pub const ALL: &[Stage] = &[
        Self::Scouted,
        Self::Reproduced,
        Self::InProgress,
        Self::PreflightPassed,
        Self::PrOpen,
        Self::InReview,
        Self::Merged,
        Self::Closed,
        Self::Dropped,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scouted => "scouted",
            Self::Reproduced => "reproduced",
            Self::InProgress => "in-progress",
            Self::PreflightPassed => "preflight-passed",
            Self::PrOpen => "pr-open",
            Self::InReview => "in-review",
            Self::Merged => "merged",
            Self::Closed => "closed",
            Self::Dropped => "dropped",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub id: String,
    pub repo: String,
    pub issue: Option<u64>,
    pub title: String,
    pub stage: Stage,
    #[serde(default)]
    pub pr_url: String,
    #[serde(default)]
    pub notes: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerFile {
    updated_at: String,
    items: Vec<LedgerEntry>,
}

pub fn default_ledger_path() -> Result<PathBuf, AppError> {
    if let Ok(dir) = std::env::var(ENV_STATE_DIR) {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join(LEDGER_FILENAME));
        }
    }
    let base = dirs::state_dir()
        .or_else(dirs::data_local_dir)
        .ok_or_else(|| {
            AppError::Config(format!(
                "Couldn't resolve a platform state directory; set {ENV_STATE_DIR}."
            ))
        })?;
    Ok(base.join(APP_NAME).join(LEDGER_FILENAME))
}

pub fn load_ledger(path: &Path) -> Result<Vec<LedgerEntry>, AppError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path).map_err(|e| {
        AppError::Io(format!(
            "Couldn't read ledger file '{}': {e}",
            path.display()
        ))
    })?;
    let parsed: LedgerFile = serde_json::from_str(&raw).map_err(|e| {
        AppError::Config(format!(
            "Couldn't parse ledger file '{}': {e}",
            path.display()
        ))
    })?;
    Ok(parsed.items)
}

fn save_ledger(path: &Path, items: &[LedgerEntry]) -> Result<(), AppError> {
    let payload = LedgerFile {
        updated_at: format_unix_rfc3339(now_unix_secs()),
        items: items.to_vec(),
    };
    let json = serde_json::to_string_pretty(&payload)
        .map_err(|e| AppError::Io(format!("Couldn't serialize ledger JSON: {e}")))?;
    atomic_write_file(path, format!("{json}\n").as_bytes()).map_err(|e| {
        AppError::Io(format!(
            "Couldn't write ledger file '{}': {e}",
            path.display()
        ))
    })
}

pub struct UpsertEntryRequest<'a> {
    pub target_raw: &'a str,
    pub title: &'a str,
    pub issue_override: Option<u64>,
    pub slug: Option<&'a str>,
    pub stage: Stage,
    pub pr_url: Option<&'a str>,
    pub notes: Option<&'a str>,
}

pub fn upsert_entry(path: &Path, req: UpsertEntryRequest<'_>) -> Result<LedgerEntry, AppError> {
    if req.issue_override == Some(0) {
        return Err(AppError::Usage(
            "Issue number must be a positive integer.".into(),
        ));
    }
    let spec = parse_target_spec(req.target_raw)?;
    let repo = spec.full_name();
    let issue = req.issue_override.or(spec.issue);
    let now = format_unix_rfc3339(now_unix_secs());

    let item_id = if let Some(n) = issue {
        format!("{}#{n}", repo.to_ascii_lowercase())
    } else if let Some(s) = req.slug.filter(|s| !s.trim().is_empty()) {
        format!(
            "{}:{}",
            repo.to_ascii_lowercase(),
            s.trim().to_ascii_lowercase()
        )
    } else {
        format!("{}:{}", repo.to_ascii_lowercase(), now_unix_secs())
    };

    let mut items = load_ledger(path)?;
    if let Some(existing) = items
        .iter_mut()
        .find(|e| e.id.eq_ignore_ascii_case(&item_id))
    {
        if !req.title.trim().is_empty() {
            existing.title = req.title.trim().to_string();
        }
        existing.stage = req.stage;
        if let Some(u) = req.pr_url {
            existing.pr_url = u.trim().to_string();
        }
        if let Some(n) = req.notes {
            existing.notes = n.trim().to_string();
        }
        existing.updated_at = now;
        let updated = existing.clone();
        save_ledger(path, &items)?;
        return Ok(updated);
    }

    let entry = LedgerEntry {
        id: item_id,
        repo,
        issue,
        title: req.title.trim().to_string(),
        stage: req.stage,
        pr_url: req.pr_url.unwrap_or("").trim().to_string(),
        notes: req.notes.unwrap_or("").trim().to_string(),
        created_at: now.clone(),
        updated_at: now,
    };
    items.push(entry.clone());
    save_ledger(path, &items)?;
    Ok(entry)
}

pub fn update_entry(
    path: &Path,
    id: &str,
    stage: Stage,
    pr_url: Option<&str>,
    notes: Option<&str>,
) -> Result<LedgerEntry, AppError> {
    let mut items = load_ledger(path)?;
    let Some(existing) = items.iter_mut().find(|e| e.id.eq_ignore_ascii_case(id)) else {
        return Err(AppError::NotFound(format!(
            "Couldn't find ledger entry '{id}'; run `{} ledger list` to view tracked IDs.",
            APP_NAME
        )));
    };
    existing.stage = stage;
    if let Some(u) = pr_url {
        existing.pr_url = u.trim().to_string();
    }
    if let Some(n) = notes {
        existing.notes = n.trim().to_string();
    }
    existing.updated_at = format_unix_rfc3339(now_unix_secs());
    let updated = existing.clone();
    save_ledger(path, &items)?;
    Ok(updated)
}

#[derive(Debug, Clone, Serialize)]
pub struct LedgerStats {
    pub total: usize,
    pub by_stage: BTreeMap<String, usize>,
}

pub fn compute_stats(items: &[LedgerEntry]) -> LedgerStats {
    let mut by_stage = BTreeMap::new();
    for stage in Stage::ALL {
        let count = items.iter().filter(|i| i.stage == *stage).count();
        if count > 0 {
            by_stage.insert(stage.as_str().to_string(), count);
        }
    }
    LedgerStats {
        total: items.len(),
        by_stage,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LedgerSyncChange {
    pub id: String,
    pub repo: String,
    pub pr_number: u64,
    pub pr_url: String,
    pub remote_state: String,
    pub previous_stage: Stage,
    pub new_stage: Stage,
    pub changed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LedgerSyncReport {
    pub schema: String,
    pub dry_run: bool,
    pub checked: usize,
    pub updated: usize,
    pub skipped: usize,
    pub changes: Vec<LedgerSyncChange>,
    pub warnings: Vec<HealthWarning>,
}

/// Parses a GitHub pull request URL strictly (`https://github.com/owner/repo/pull/N`).
pub fn parse_github_pr_url(raw: &str) -> Option<(String, String, u64)> {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let without_frag = without_scheme.split('#').next().unwrap_or(without_scheme);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let mut segs = without_query.trim_end_matches('/').split('/');
    let host = segs.next()?.to_ascii_lowercase();
    if host != "github.com" && host != "www.github.com" {
        return None;
    }
    let owner = segs.next()?;
    let raw_repo = segs.next()?;
    let name = raw_repo.strip_suffix(".git").unwrap_or(raw_repo);
    validate_owner_repo(owner, name).ok()?;
    if segs.next()? != "pull" {
        return None;
    }
    let num: u64 = segs.next()?.parse().ok()?;
    if num == 0 {
        return None;
    }
    Some((owner.to_string(), name.to_string(), num))
}

/// Strictly read-only sync of tracked ledger entries with GitHub PR URLs.
pub fn sync_ledger(
    path: &Path,
    client: &GitHubClient,
    dry_run: bool,
    include_terminal: bool,
    max_workers: usize,
) -> Result<LedgerSyncReport, AppError> {
    let mut items = load_ledger(path)?;

    let mut targets: Vec<(usize, String, String, u64)> = Vec::new();
    let mut skipped = 0usize;

    for (idx, item) in items.iter().enumerate() {
        let is_terminal = matches!(item.stage, Stage::Merged | Stage::Closed | Stage::Dropped);
        if is_terminal && !include_terminal {
            skipped += 1;
            continue;
        }
        let Some((owner, name, pr_num)) = parse_github_pr_url(&item.pr_url) else {
            skipped += 1;
            continue;
        };
        targets.push((idx, owner, name, pr_num));
    }

    let results = map_bounded(&targets, max_workers, |(_, owner, name, pr_num)| {
        fetch_pr_state(client, owner, name, *pr_num)
    });

    let now = format_unix_rfc3339(now_unix_secs());
    let mut changes = Vec::new();
    let mut warnings = Vec::new();
    let mut updated = 0usize;

    for ((idx, owner, name, pr_num), res) in targets.into_iter().zip(results) {
        let item = &mut items[idx];
        match res {
            Ok(remote_state) => {
                let prev = item.stage;
                let next = map_pr_state_to_stage(prev, &remote_state);
                let changed = next != prev;
                if changed {
                    updated += 1;
                    if !dry_run {
                        item.stage = next;
                        item.updated_at = now.clone();
                    }
                }
                changes.push(LedgerSyncChange {
                    id: item.id.clone(),
                    repo: format!("{owner}/{name}"),
                    pr_number: pr_num,
                    pr_url: item.pr_url.clone(),
                    remote_state,
                    previous_stage: prev,
                    new_stage: next,
                    changed,
                });
            }
            Err(e) => warnings.push(HealthWarning {
                repo: format!("{owner}/{name}#{pr_num}"),
                error: sanitize_inline(&e.to_string()).text,
            }),
        }
    }

    if updated > 0 && !dry_run {
        save_ledger(path, &items)?;
    }

    Ok(LedgerSyncReport {
        schema: schema_id("ledger"),
        dry_run,
        checked: changes.len(),
        updated,
        skipped,
        changes,
        warnings,
    })
}

fn fetch_pr_state(
    client: &GitHubClient,
    owner: &str,
    name: &str,
    number: u64,
) -> Result<String, AppError> {
    let raw = client.graphql_query(
        PR_STATE_QUERY,
        &json!({ "owner": owner, "name": name, "number": number }),
    )?;
    let state = raw
        .get("data")
        .and_then(|d| d.get("repository"))
        .and_then(|r| r.get("pullRequest"))
        .and_then(|p| p.get("state"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "Pull request {owner}/{name}#{number} was not found."
            ))
        })?;
    Ok(sanitize_inline(state).text)
}

fn map_pr_state_to_stage(current: Stage, remote_state: &str) -> Stage {
    match remote_state {
        "MERGED" => Stage::Merged,
        "CLOSED" => Stage::Closed,
        "OPEN" => match current {
            Stage::Scouted
            | Stage::Reproduced
            | Stage::InProgress
            | Stage::PreflightPassed
            | Stage::Closed => Stage::PrOpen,
            other => other,
        },
        _ => current,
    }
}
