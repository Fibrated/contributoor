//! Config/contract bootstrapping (`init`) and standalone contributor skill output.

use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::Serialize;

use crate::brand::{APP_NAME, CONTRACT_SCHEMA, CONTRACT_SCHEMA_URL, ENV_CONFIG_DIR, schema_id};
use crate::cache::atomic_write_file;
use crate::error::AppError;
use crate::target::{Preset, user_config_path};

const EMBEDDED_SKILL_MD: &str = include_str!("../assets/SKILL.md");
const EMBEDDED_SKILL_CLI_MD: &str = include_str!("../assets/SKILL_CLI.md");

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SkillTarget {
    Agents,
    Claude,
    Codex,
}

impl SkillTarget {
    pub fn relative_path(self) -> &'static str {
        match self {
            Self::Agents => ".agents/skills/pro-oss-contributor/SKILL.md",
            Self::Claude => ".claude/skills/pro-oss-contributor/SKILL.md",
            Self::Codex => ".codex/skills/pro-oss-contributor/SKILL.md",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillInstallOutput {
    pub schema: String,
    pub mode: String,
    pub path: String,
    pub overwritten: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InitOutput {
    pub schema: String,
    pub kind: String,
    pub path: String,
    pub overwritten: bool,
}

#[cfg(windows)]
fn is_symlink_dir(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::FileTypeExt;
    meta.file_type().is_symlink_dir()
}

#[cfg(not(windows))]
fn is_symlink_dir(_meta: &std::fs::Metadata) -> bool {
    false
}

fn check_output_file_path(dest: &Path, label: &str, force: bool) -> Result<bool, AppError> {
    let raw = dest.to_string_lossy();
    let ends_with_dot_segment = raw
        .split(['/', '\\'])
        .next_back()
        .is_some_and(|seg| seg == "." || seg == "..");
    if dest.as_os_str().is_empty()
        || dest.file_name().is_none()
        || raw.ends_with(['/', '\\'])
        || ends_with_dot_segment
    {
        return Err(AppError::Usage(format!(
            "{label} path '{}' must point to a file, not an empty or directory path.",
            dest.display()
        )));
    }
    match dest.symlink_metadata() {
        Ok(meta) => {
            if meta.is_dir() || is_symlink_dir(&meta) || dest.metadata().is_ok_and(|m| m.is_dir()) {
                return Err(AppError::Usage(format!(
                    "{label} path '{}' is a directory; pass a file path instead.",
                    dest.display()
                )));
            }
            if !force {
                return Err(AppError::Config(format!(
                    "{label} '{}' already exists; pass --force to overwrite it.",
                    dest.display()
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(AppError::Io(format!(
            "Couldn't inspect {label} path '{}': {e}",
            dest.display()
        ))),
    }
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

    let existed = check_output_file_path(&dest, "Config file", force)?;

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

    let existed = check_output_file_path(&dest, "Contract file", force)?;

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

pub fn skill_markdown(with_cli: bool) -> &'static str {
    if with_cli {
        EMBEDDED_SKILL_CLI_MD
    } else {
        EMBEDDED_SKILL_MD
    }
}

pub fn install_skill(
    with_cli: bool,
    target: SkillTarget,
    explicit_path: Option<&Path>,
    force: bool,
) -> Result<SkillInstallOutput, AppError> {
    let dest: PathBuf = match explicit_path {
        Some(p) => p.to_path_buf(),
        None => dirs::home_dir()
            .ok_or_else(|| {
                AppError::Config(
                    "Couldn't resolve home directory; pass --path <file> to install SKILL.md."
                        .into(),
                )
            })?
            .join(target.relative_path()),
    };

    let existed = check_output_file_path(&dest, "Skill file", force)?;

    let content = skill_markdown(with_cli);
    atomic_write_file(&dest, content.as_bytes())
        .map_err(|e| AppError::Io(format!("Couldn't write '{}': {e}", dest.display())))?;

    Ok(SkillInstallOutput {
        schema: schema_id("skill"),
        mode: if with_cli { "cli" } else { "generic" }.to_string(),
        path: dest.display().to_string(),
        overwritten: existed,
    })
}

pub fn skill_install_summary_text(out: &SkillInstallOutput) -> String {
    let verb = if out.overwritten {
        "Overwrote"
    } else {
        "Installed"
    };
    format!("{verb} {} SKILL.md at {}", out.mode, out.path)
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
