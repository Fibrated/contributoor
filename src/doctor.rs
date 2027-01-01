//! Read-only environment, transport, rate-limit, storage, and repo-contract diagnostics.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use serde::Serialize;
use serde_json::Value;

use crate::brand::{APP_VERSION, ENV_GITHUB_API_URL, REPO_CONTRACT_PATHS, schema_id};
use crate::cache::{FileCache, default_cache_dir};
use crate::contract::load_local_contract;
use crate::error::AppError;
use crate::github::{
    GitHubClient, GitHubTransport, TransportMode, detect_http_token_env, probe_gh_auth,
    validate_api_base_url,
};
use crate::ledger::{default_ledger_path, load_ledger};
use crate::sanitize::{sanitize_inline, strip_windows_verbatim};
use crate::target::{TargetFilter, load_targets, user_config_path};
use crate::time::format_unix_rfc3339;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

impl DoctorStatus {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub check: String,
    pub status: DoctorStatus,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BucketLimit {
    pub remaining: u64,
    pub limit: u64,
    pub reset_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RateLimitSnapshot {
    pub core: Option<BucketLimit>,
    pub graphql: Option<BucketLimit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub schema: String,
    pub version: String,
    pub ok: bool,
    pub transport_effective: String,
    pub checks: Vec<DoctorCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimitSnapshot>,
}

pub fn run_doctor(mode: TransportMode, offline: bool) -> Result<DoctorReport, AppError> {
    let mut checks = Vec::new();

    // 1. Git availability & version
    match probe_tool_version("git", &["--version"]) {
        Some(ver) => checks.push(DoctorCheck {
            check: "git".into(),
            status: DoctorStatus::Pass,
            message: ver,
            details: Vec::new(),
        }),
        None => checks.push(DoctorCheck {
            check: "git".into(),
            status: DoctorStatus::Fail,
            message: "Couldn't run `git --version`; install git and ensure it is on PATH.".into(),
            details: Vec::new(),
        }),
    }

    // 2. GitHub CLI availability & auth status (never inspects or prints tokens)
    let gh_ver = probe_tool_version("gh", &["--version"]);
    let gh_authed = if gh_ver.is_some() {
        probe_gh_auth()
    } else {
        false
    };
    match (&gh_ver, gh_authed, mode) {
        (Some(ver), true, _) => checks.push(DoctorCheck {
            check: "gh-cli".into(),
            status: DoctorStatus::Pass,
            message: format!("{ver} (authenticated)"),
            details: Vec::new(),
        }),
        (Some(ver), false, TransportMode::Gh) => checks.push(DoctorCheck {
            check: "gh-cli".into(),
            status: DoctorStatus::Fail,
            message: format!("{ver} is not authenticated; run `gh auth login`."),
            details: Vec::new(),
        }),
        (Some(ver), false, _) => checks.push(DoctorCheck {
            check: "gh-cli".into(),
            status: DoctorStatus::Warn,
            message: format!(
                "{ver} installed but not authenticated (run `gh auth login` or set GITHUB_TOKEN)."
            ),
            details: Vec::new(),
        }),
        (None, _, TransportMode::Gh) => checks.push(DoctorCheck {
            check: "gh-cli".into(),
            status: DoctorStatus::Fail,
            message: "`gh` CLI not found on PATH while --transport gh was requested.".into(),
            details: Vec::new(),
        }),
        (None, _, _) => checks.push(DoctorCheck {
            check: "gh-cli".into(),
            status: DoctorStatus::Warn,
            message: "`gh` CLI not found; HTTP transport will be used.".into(),
            details: Vec::new(),
        }),
    }

    // 3. Effective read-only transport & API base validation
    let env_api_url = std::env::var(ENV_GITHUB_API_URL)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let token_env = detect_http_token_env();

    let effective = match mode {
        TransportMode::Gh => "gh",
        TransportMode::Http => "http",
        TransportMode::Auto => {
            if env_api_url.is_some() {
                "http"
            } else if gh_authed {
                "gh"
            } else {
                "http"
            }
        }
    };

    let mut transport_ok = true;
    if effective == "http" {
        match env_api_url {
            Some(ref raw_url) => match validate_api_base_url(raw_url) {
                Ok(valid_url) => {
                    let auth_note = match token_env {
                        Some(var) => format!("token from {var}"),
                        None => "unauthenticated (60 REST req/hr)".into(),
                    };
                    checks.push(DoctorCheck {
                        check: "transport".into(),
                        status: DoctorStatus::Pass,
                        message: format!("HTTP transport ({valid_url}; {auth_note})."),
                        details: Vec::new(),
                    });
                }
                Err(e) => {
                    transport_ok = false;
                    checks.push(DoctorCheck {
                        check: "transport".into(),
                        status: DoctorStatus::Fail,
                        message: sanitize_inline(&e.to_string()).text,
                        details: Vec::new(),
                    });
                }
            },
            None => {
                let (status, auth_note) = match token_env {
                    Some(var) => (DoctorStatus::Pass, format!("token from {var}")),
                    None => (
                        DoctorStatus::Warn,
                        "unauthenticated; run `gh auth login` or set GITHUB_TOKEN for GraphQL/5000 req/hr".into(),
                    ),
                };
                checks.push(DoctorCheck {
                    check: "transport".into(),
                    status,
                    message: format!("HTTP transport (https://api.github.com; {auth_note})."),
                    details: Vec::new(),
                });
            }
        }
    } else {
        checks.push(DoctorCheck {
            check: "transport".into(),
            status: DoctorStatus::Pass,
            message: "Read-only `gh` CLI transport active.".into(),
            details: Vec::new(),
        });
    }

    // 4. Live read-only rate-limit probe (skipped when --offline)
    let mut rate_limit = None;
    if offline {
        checks.push(DoctorCheck {
            check: "rate-limit".into(),
            status: DoctorStatus::Pass,
            message: "Skipped live GitHub API rate-limit check (--offline).".into(),
            details: Vec::new(),
        });
    } else if !transport_ok || (effective == "gh" && !gh_authed) {
        checks.push(DoctorCheck {
            check: "rate-limit".into(),
            status: DoctorStatus::Warn,
            message: "Skipped live rate-limit check because transport is not ready.".into(),
            details: Vec::new(),
        });
    } else {
        let client = GitHubClient::new(mode, FileCache::new(false, 0))?;
        match client.get_json("rate_limit") {
            Ok(val) => {
                let core = parse_bucket(val.pointer("/resources/core"));
                let graphql = parse_bucket(val.pointer("/resources/graphql"));
                let mut parts = Vec::new();
                let mut depleted = false;
                if let Some(ref c) = core {
                    parts.push(format!(
                        "REST {}/{} (resets {})",
                        c.remaining, c.limit, c.reset_at
                    ));
                    if c.remaining == 0 {
                        depleted = true;
                    }
                }
                if let Some(ref g) = graphql {
                    parts.push(format!(
                        "GraphQL {}/{} (resets {})",
                        g.remaining, g.limit, g.reset_at
                    ));
                    if g.remaining == 0 {
                        depleted = true;
                    }
                }
                let msg = if parts.is_empty() {
                    "GitHub API reachable (rate-limit buckets unavailable).".into()
                } else {
                    parts.join(" | ")
                };
                checks.push(DoctorCheck {
                    check: "rate-limit".into(),
                    status: if depleted {
                        DoctorStatus::Warn
                    } else {
                        DoctorStatus::Pass
                    },
                    message: msg,
                    details: Vec::new(),
                });
                rate_limit = Some(RateLimitSnapshot { core, graphql });
            }
            Err(e) => checks.push(DoctorCheck {
                check: "rate-limit".into(),
                status: DoctorStatus::Warn,
                message: format!(
                    "Couldn't query GitHub rate limit: {}",
                    sanitize_inline(&e.to_string()).text
                ),
                details: Vec::new(),
            }),
        }
    }

    // 5. Cache directory inspection
    if let Some(cache_dir) = default_cache_dir() {
        let (count, bytes) = summarize_cache_dir(&cache_dir);
        let kib = bytes / 1024;
        checks.push(DoctorCheck {
            check: "cache".into(),
            status: DoctorStatus::Pass,
            message: format!(
                "{} ({count} cached response(s), {kib} KiB)",
                cache_dir.display()
            ),
            details: Vec::new(),
        });
    } else {
        checks.push(DoctorCheck {
            check: "cache".into(),
            status: DoctorStatus::Warn,
            message: "Couldn't resolve cache directory; set CONTRIBUTOOR_CACHE_DIR.".into(),
            details: Vec::new(),
        });
    }

    // 6. User config & local ledger state
    let mut storage_details = Vec::new();
    let mut storage_status = DoctorStatus::Pass;
    let mut storage_errors = Vec::new();
    match user_config_path() {
        Some(cfg) => {
            if cfg.is_file() {
                match load_targets(None, Some(&cfg), &TargetFilter::default()) {
                    Ok((_, targets)) => storage_details.push(format!(
                        "Config: {} ({} target(s))",
                        cfg.display(),
                        targets.len()
                    )),
                    Err(e) => {
                        storage_status = DoctorStatus::Fail;
                        storage_errors.push("targets.toml");
                        storage_details.push(format!(
                            "Config: {} (invalid: {})",
                            cfg.display(),
                            sanitize_inline(&e.to_string()).text
                        ));
                    }
                }
            } else {
                storage_details.push(format!(
                    "Config: {} (not created; using bundled presets)",
                    cfg.display()
                ));
            }
        }
        None => {
            storage_details.push("Config: unresolved (using bundled presets)".into());
        }
    }

    match default_ledger_path() {
        Ok(ledger_path) => {
            if ledger_path.is_file() {
                match load_ledger(&ledger_path) {
                    Ok(items) => storage_details.push(format!(
                        "Ledger: {} ({} tracked contribution(s))",
                        ledger_path.display(),
                        items.len()
                    )),
                    Err(e) => {
                        storage_status = DoctorStatus::Fail;
                        storage_errors.push("ledger.json");
                        storage_details.push(format!(
                            "Ledger: {} (corrupt: {})",
                            ledger_path.display(),
                            sanitize_inline(&e.to_string()).text
                        ));
                    }
                }
            } else {
                storage_details.push(format!("Ledger: {} (empty)", ledger_path.display()));
            }
        }
        Err(e) => {
            if storage_status == DoctorStatus::Pass {
                storage_status = DoctorStatus::Warn;
            }
            storage_details.push(format!("Ledger: {}", sanitize_inline(&e.to_string()).text));
        }
    }

    checks.push(DoctorCheck {
        check: "storage".into(),
        status: storage_status,
        message: if storage_status == DoctorStatus::Fail {
            format!(
                "Invalid local state file(s): {}.",
                storage_errors.join(", ")
            )
        } else {
            "Config and state paths resolved.".into()
        },
        details: storage_details,
    });

    // 7. Current checkout `.github/contributoor.toml` validation (if inside a git repo)
    if let Ok(cwd) = std::env::current_dir()
        && let Some(repo_root) = find_git_root_fast(&cwd)
    {
        let explicit_file = REPO_CONTRACT_PATHS
            .iter()
            .map(|rel| repo_root.join(rel))
            .find(|p| p.is_file());
        if let Some(contract_file) = explicit_file {
            match load_local_contract(&repo_root, Some(&contract_file)) {
                Ok(loaded) => checks.push(DoctorCheck {
                    check: "repo-contract".into(),
                    status: DoctorStatus::Pass,
                    message: format!(
                        "Valid contract at {} (max_lines={}, max_files={}, overrides={}).",
                        contract_file.display(),
                        loaded.max_lines,
                        loaded.max_files,
                        loaded.rule_overrides.len()
                    ),
                    details: Vec::new(),
                }),
                Err(e) => checks.push(DoctorCheck {
                    check: "repo-contract".into(),
                    status: DoctorStatus::Fail,
                    message: sanitize_inline(&e.to_string()).text,
                    details: Vec::new(),
                }),
            }
        } else {
            checks.push(DoctorCheck {
                check: "repo-contract".into(),
                status: DoctorStatus::Pass,
                message: format!(
                    "Inside git checkout {} (no .github/contributoor.toml; defaults apply).",
                    repo_root.display()
                ),
                details: Vec::new(),
            });
        }
    }

    let ok = checks.iter().all(|c| c.status != DoctorStatus::Fail);

    Ok(DoctorReport {
        schema: schema_id("doctor"),
        version: APP_VERSION.to_string(),
        ok,
        transport_effective: effective.to_string(),
        checks,
        rate_limit,
    })
}

fn probe_tool_version(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let first_line = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if first_line.is_empty() {
        None
    } else {
        Some(sanitize_inline(&first_line).text)
    }
}

fn parse_bucket(node: Option<&Value>) -> Option<BucketLimit> {
    let obj = node?.as_object()?;
    let remaining = obj.get("remaining")?.as_u64()?;
    let limit = obj.get("limit")?.as_u64()?;
    let reset_unix = obj.get("reset").and_then(Value::as_i64).unwrap_or(0);
    let reset_at = if reset_unix > 0 {
        format_unix_rfc3339(reset_unix)
    } else {
        "-".into()
    };
    Some(BucketLimit {
        remaining,
        limit,
        reset_at,
    })
}

fn summarize_cache_dir(dir: &Path) -> (usize, u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut total_bytes = 0u64;
    for entry in entries.flatten() {
        let path = entry.path();
        let is_cache_file = path.extension().and_then(|e| e.to_str()) == Some("json")
            && path
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|stem| {
                    stem.len() == 64 && stem.bytes().all(|b| b.is_ascii_hexdigit())
                });
        if is_cache_file
            && let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            count += 1;
            total_bytes = total_bytes.saturating_add(meta.len());
        }
    }
    (count, total_bytes)
}

fn find_git_root_fast(start: &Path) -> Option<std::path::PathBuf> {
    let abs = start.canonicalize().unwrap_or_else(|_| start.to_path_buf());
    abs.ancestors()
        .find(|dir| dir.join(".git").exists())
        .map(strip_windows_verbatim)
}
