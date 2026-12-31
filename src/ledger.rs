//! Local contribution pipeline ledger stored in the platform state directory.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::brand::{APP_NAME, ENV_STATE_DIR, LEDGER_FILENAME};
use crate::cache::atomic_write_file;
use crate::error::AppError;
use crate::target::parse_target_spec;
use crate::time::{format_unix_rfc3339, now_unix_secs};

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
