//! Config/contract bootstrapping (`init`) and standalone contributor skill output.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::brand::{APP_NAME, CONTRACT_SCHEMA, CONTRACT_SCHEMA_URL, ENV_CONFIG_DIR, schema_id};
use crate::cache::atomic_write_file;
use crate::error::AppError;
use crate::target::{Preset, user_config_path};

const EMBEDDED_SKILL_MD: &str = include_str!("../assets/SKILL.md");

#[derive(Debug, Clone, Serialize)]
pub struct InitOutput {
    pub schema: String,
    pub kind: String,
    pub path: String,
    pub overwritten: bool,
}

pub fn init_user_config(
    preset: Preset,
    explicit_path: Option<&Path>,
    force: bool,
) -> Result<InitOutput, AppError> {
    let dest: PathBuf = match explicit_path {
        Some(p) => p.to_path_buf(),
        None => user_config_path().ok_or_else(|| {
            AppError::Config(format!(
                "Couldn't resolve platform config directory; pass --path or set {ENV_CONFIG_DIR}."
            ))
        })?,
    };

    let existed = dest.exists();
    if existed && !force {
        return Err(AppError::Config(format!(
            "Config file '{}' already exists; pass --force to overwrite it.",
            dest.display()
        )));
    }

    atomic_write_file(&dest, preset.raw_toml().as_bytes())
        .map_err(|e| AppError::Io(format!("Couldn't write '{}': {e}", dest.display())))?;

    Ok(InitOutput {
        schema: schema_id("init"),
        kind: format!("config:{}", preset.as_str()),
        path: dest.display().to_string(),
        overwritten: existed,
    })
}

pub fn init_repo_contract(
    explicit_path: Option<&Path>,
    force: bool,
) -> Result<InitOutput, AppError> {
    let dest: PathBuf = match explicit_path {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(".github").join("contributoor.toml"),
    };

    let existed = dest.exists();
    if existed && !force {
        return Err(AppError::Config(format!(
            "Contract file '{}' already exists; pass --force to overwrite it.",
            dest.display()
        )));
    }

    let template = format!(
        r#"#:schema {CONTRACT_SCHEMA_URL}
schema = "{CONTRACT_SCHEMA}"

[pr]
base_branch = "main"
conventional_titles = true
single_scope = false
require_linked_issue = false
require_dco = false
check_commits = false
max_lines = 400
max_files = 12
max_body_words = 350
allow_changesets = false
recurring_headings = []

[guardrails]
scripts = []
forbid_terms = []
ignore_diff_paths = []

# Optional per-check severity overrides ("off", "warn", or "fail"):
# [rules]
# diff-lockfile-churn = "off"
"#
    );

    atomic_write_file(&dest, template.as_bytes())
        .map_err(|e| AppError::Io(format!("Couldn't write '{}': {e}", dest.display())))?;

    Ok(InitOutput {
        schema: schema_id("init"),
        kind: "contract".to_string(),
        path: dest.display().to_string(),
        overwritten: existed,
    })
}

pub fn skill_markdown() -> &'static str {
    EMBEDDED_SKILL_MD
}

pub fn init_summary_text(out: &InitOutput) -> String {
    let verb = if out.overwritten {
        "Overwrote"
    } else {
        "Created"
    };
    format!(
        "{verb} {} at {}\nRun `{APP_NAME} targets` or `{APP_NAME} preflight` to verify.",
        out.kind, out.path
    )
}
