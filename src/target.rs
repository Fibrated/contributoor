//! Target specification parsing and target registry/preset loading.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::brand::{CONFIG_FILENAME, ENV_CONFIG_DIR};
use crate::error::AppError;
use crate::sanitize::validate_safe_slug;

const PRESET_SMALL_TEAMS: &str = include_str!("../assets/presets/small-teams.toml");
const PRESET_RUST: &str = include_str!("../assets/presets/rust.toml");
const PRESET_PYTHON: &str = include_str!("../assets/presets/python.toml");
const PRESET_TYPESCRIPT: &str = include_str!("../assets/presets/typescript.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Preset {
    #[value(name = "small-teams")]
    SmallTeams,
    Rust,
    Python,
    Typescript,
}

impl Preset {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SmallTeams => "small-teams",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Typescript => "typescript",
        }
    }

    pub fn raw_toml(self) -> &'static str {
        match self {
            Self::SmallTeams => PRESET_SMALL_TEAMS,
            Self::Rust => PRESET_RUST,
            Self::Python => PRESET_PYTHON,
            Self::Typescript => PRESET_TYPESCRIPT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSpec {
    pub owner: String,
    pub name: String,
    pub issue: Option<u64>,
}

impl TargetSpec {
    pub fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }

    pub fn safe_slug(&self) -> Result<String, AppError> {
        let base = format!("{}--{}", self.owner, self.name);
        let slug = match self.issue {
            Some(n) => format!("{base}--{n}"),
            None => base,
        };
        validate_safe_slug(&slug)
    }
}

/// Parses `owner/repo`, `owner/repo#123`, or GitHub URLs into a validated `TargetSpec`.
pub fn parse_target_spec(raw: &str) -> Result<TargetSpec, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::Usage(
            "Target cannot be empty; pass owner/repo, owner/repo#123, or a GitHub URL.".into(),
        ));
    }

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return parse_github_url(trimmed);
    }

    if trimmed.contains("://") {
        return Err(AppError::Usage(format!(
            "Unsupported target URL '{trimmed}'; use https://github.com/owner/repo or owner/repo."
        )));
    }

    let (repo_part, issue) = match trimmed.split_once('#') {
        Some((repo_part, issue_str)) => {
            let issue_num: u64 = issue_str.parse().map_err(|_| {
                AppError::Usage(format!(
                    "Invalid issue number '{issue_str}' in '{trimmed}'; expected a positive integer after '#'."
                ))
            })?;
            if issue_num == 0 {
                return Err(AppError::Usage(format!(
                    "Invalid issue number '#0' in '{trimmed}'; issue numbers start at 1."
                )));
            }
            (repo_part, Some(issue_num))
        }
        None => (trimmed, None),
    };

    let mut parts = repo_part.split('/');
    let owner = parts.next().unwrap_or("");
    let name = parts.next().unwrap_or("");
    if parts.next().is_some() || owner.is_empty() || name.is_empty() {
        return Err(AppError::Usage(format!(
            "Invalid target '{trimmed}'; expected owner/repo, owner/repo#123, or a GitHub URL."
        )));
    }
    let name = name.strip_suffix(".git").unwrap_or(name);
    validate_owner_repo(owner, name)?;
    Ok(TargetSpec {
        owner: owner.to_string(),
        name: name.to_string(),
        issue,
    })
}

fn parse_github_url(url: &str) -> Result<TargetSpec, AppError> {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| AppError::Usage(format!("Invalid URL '{url}'.")))?;

    // Strip query string and fragment before splitting path segments.
    let without_frag = without_scheme.split('#').next().unwrap_or(without_scheme);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let trimmed = without_query.trim_end_matches('/');

    let mut segments = trimmed.split('/');
    let host = segments.next().unwrap_or("").to_ascii_lowercase();
    if host != "github.com" && host != "www.github.com" {
        return Err(AppError::Usage(format!(
            "Unsupported host '{host}' in '{url}'; expected github.com."
        )));
    }

    let owner = segments.next().unwrap_or("");
    let raw_name = segments.next().unwrap_or("");
    let name = raw_name.strip_suffix(".git").unwrap_or(raw_name);
    validate_owner_repo(owner, name)?;

    let issue = match (segments.next(), segments.next()) {
        (None, _) => None,
        (Some("issues" | "pull"), Some(num_str)) => {
            let num: u64 = num_str.parse().map_err(|_| {
                AppError::Usage(format!(
                    "Invalid issue/PR number '{num_str}' in URL '{url}'."
                ))
            })?;
            if num == 0 {
                return Err(AppError::Usage(format!(
                    "Invalid issue/PR number '0' in URL '{url}'."
                )));
            }
            Some(num)
        }
        (Some(other), _) => {
            return Err(AppError::Usage(format!(
                "Unsupported GitHub URL path segment '{other}' in '{url}'; pass a repository or issue URL."
            )));
        }
    };

    Ok(TargetSpec {
        owner: owner.to_string(),
        name: name.to_string(),
        issue,
    })
}

pub fn validate_owner_repo(owner: &str, name: &str) -> Result<(), AppError> {
    if !is_valid_segment(owner) {
        return Err(AppError::Usage(format!(
            "Invalid repository owner '{owner}'; only ASCII letters, digits, '.', '-', and '_' are allowed."
        )));
    }
    if !is_valid_segment(name) {
        return Err(AppError::Usage(format!(
            "Invalid repository name '{name}'; only ASCII letters, digits, '.', '-', and '_' are allowed."
        )));
    }
    Ok(())
}

fn is_valid_segment(seg: &str) -> bool {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.starts_with('-')
        || seg.contains("..")
        || seg.len() > 100
    {
        return false;
    }
    seg.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetRepo {
    pub repo: String,
    #[serde(default = "default_tier")]
    pub tier: u8,
    #[serde(default = "default_org_group")]
    pub org_group: String,
    #[serde(default)]
    pub focus: String,
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub preferred_labels: Vec<String>,
    #[serde(default)]
    pub forbid_terms: Vec<String>,
}

fn default_tier() -> u8 {
    2
}

fn default_org_group() -> String {
    "other".to_string()
}

impl TargetRepo {
    pub fn spec(&self) -> Result<TargetSpec, AppError> {
        parse_target_spec(&self.repo)
    }

    pub fn from_spec(spec: &TargetSpec) -> Self {
        Self {
            repo: spec.full_name(),
            tier: 0,
            org_group: spec.owner.to_ascii_lowercase(),
            focus: String::new(),
            languages: Vec::new(),
            notes: String::new(),
            preferred_labels: Vec::new(),
            forbid_terms: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct TargetsFile {
    #[serde(default)]
    targets: Vec<TargetRepo>,
}

#[derive(Debug, Default, Clone)]
pub struct TargetFilter {
    pub tiers: Vec<u8>,
    pub org: Option<String>,
    pub lang: Option<String>,
    pub repos: Vec<String>,
}

pub fn user_config_path() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var(ENV_CONFIG_DIR) {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join(CONFIG_FILENAME));
        }
    }
    dirs::config_dir().map(|d| d.join(crate::brand::APP_NAME).join(CONFIG_FILENAME))
}

/// Loads target repos from explicit config, explicit preset, user config dir,
/// or falls back to the bundled `small-teams` preset.
pub fn load_targets(
    preset: Option<Preset>,
    config_path: Option<&Path>,
    filter: &TargetFilter,
) -> Result<(String, Vec<TargetRepo>), AppError> {
    let (source, raw_toml) = if let Some(path) = config_path {
        let content = std::fs::read_to_string(path).map_err(|e| {
            AppError::Config(format!(
                "Couldn't read targets config '{}': {e}; check the path or run `{} init`.",
                path.display(),
                crate::brand::APP_NAME
            ))
        })?;
        (path.display().to_string(), content)
    } else if let Some(p) = preset {
        (format!("preset:{}", p.as_str()), p.raw_toml().to_string())
    } else if let Some(user_path) = user_config_path()
        && user_path.exists()
    {
        let content = std::fs::read_to_string(&user_path).map_err(|e| {
            AppError::Config(format!(
                "Couldn't read user config '{}': {e}",
                user_path.display()
            ))
        })?;
        (user_path.display().to_string(), content)
    } else {
        (
            format!("preset:{}", Preset::SmallTeams.as_str()),
            Preset::SmallTeams.raw_toml().to_string(),
        )
    };

    let parsed: TargetsFile = toml::from_str(&raw_toml).map_err(|e| {
        AppError::Config(format!(
            "Couldn't parse targets TOML from '{source}': {e}; fix the syntax or pass --preset."
        ))
    })?;

    // Validate repo specs inside targets file.
    for entry in &parsed.targets {
        entry.spec()?;
    }

    let wanted_repos: Vec<String> = filter
        .repos
        .iter()
        .map(|r| {
            parse_target_spec(r)
                .map(|s| s.full_name())
                .unwrap_or_else(|_| r.trim().to_string())
        })
        .collect();

    let wanted_lower: BTreeSet<String> = wanted_repos
        .iter()
        .map(|r| r.to_ascii_lowercase())
        .collect();

    let mut out = Vec::new();
    for target in parsed.targets {
        if !filter.tiers.is_empty() && !filter.tiers.contains(&target.tier) {
            continue;
        }
        if let Some(org) = &filter.org
            && !target.org_group.eq_ignore_ascii_case(org)
        {
            continue;
        }
        if let Some(lang) = &filter.lang
            && !target
                .languages
                .iter()
                .any(|l| l.eq_ignore_ascii_case(lang))
        {
            continue;
        }
        if !wanted_lower.is_empty() {
            let full = target.repo.to_ascii_lowercase();
            let short = target
                .repo
                .split_once('/')
                .map(|(_, n)| n.to_ascii_lowercase())
                .unwrap_or_default();
            if !wanted_lower.contains(&full) && !wanted_lower.contains(&short) {
                continue;
            }
        }
        out.push(target);
    }

    // Add ad-hoc owner/repo or GitHub URL targets passed via --repo.
    let mut loaded_full: BTreeSet<String> =
        out.iter().map(|t| t.repo.to_ascii_lowercase()).collect();

    for raw in &filter.repos {
        if let Ok(spec) = parse_target_spec(raw) {
            let full_l = spec.full_name().to_ascii_lowercase();
            if loaded_full.insert(full_l) {
                out.push(TargetRepo::from_spec(&spec));
            }
        }
    }

    Ok((source, out))
}

/// Resolves either explicit positional target specs or filtered registry targets.
pub fn resolve_targets(
    positional: &[String],
    preset: Option<Preset>,
    config_path: Option<&Path>,
    filter: &TargetFilter,
) -> Result<Vec<TargetRepo>, AppError> {
    if !positional.is_empty() {
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(positional.len());
        for raw in positional {
            let spec = parse_target_spec(raw)?;
            let key = spec.full_name().to_ascii_lowercase();
            if seen.insert(key) {
                out.push(TargetRepo::from_spec(&spec));
            }
        }
        return Ok(out);
    }
    let (_, targets) = load_targets(preset, config_path, filter)?;
    Ok(targets)
}
