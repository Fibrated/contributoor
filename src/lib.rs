#![forbid(unsafe_code)]

pub mod brand;
pub mod brief;
pub mod cache;
pub mod contract;
pub mod doctor;
pub mod error;
pub mod format;
pub mod github;
pub mod health;
pub mod init;
pub mod ledger;
pub mod parallel;
pub mod preflight;
pub mod sanitize;
pub mod scout;
pub mod target;
pub mod time;

use std::io::Read;
use std::path::{Path, PathBuf};

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use crate::brand::{APP_NAME, APP_VERSION, ENV_TRANSPORT};
use crate::brief::generate_brief;
use crate::cache::{FileCache, atomic_write_file};
use crate::contract::synthesize_repo_contract;
use crate::doctor::run_doctor;
use crate::error::{AppError, ExitStatus};
use crate::format::{
    format_brief_json, format_brief_text, format_doctor_json, format_doctor_text,
    format_health_json, format_health_markdown, format_health_table, format_ledger_entry_json,
    format_ledger_json, format_ledger_stats_json, format_ledger_stats_table,
    format_ledger_sync_json, format_ledger_sync_table, format_ledger_table,
    format_preflight_github, format_preflight_json, format_preflight_markdown,
    format_preflight_sarif, format_preflight_table, format_rules_json, format_rules_text,
    format_scout_json, format_scout_markdown, format_scout_table, format_targets_json,
    format_targets_markdown, format_targets_table,
};
use crate::github::{GitHubClient, TransportMode};
use crate::health::analyze_targets_parallel;
use crate::init::{
    SkillTarget, init_repo_contract, init_summary_text, init_user_config, install_skill,
    skill_install_summary_text, skill_markdown,
};
use crate::ledger::{
    Stage, UpsertEntryRequest, compute_stats, default_ledger_path, load_ledger, sync_ledger,
    update_entry, upsert_entry,
};
use crate::preflight::{PreflightRequest, run_pr_preflight, run_preflight};
use crate::scout::{PlatformPreference, ScoutOptions, scout_targets_parallel};
use crate::target::{Preset, TargetFilter, load_targets, parse_target_spec, resolve_targets};

#[derive(Debug, Parser)]
#[command(
    name = APP_NAME,
    version = APP_VERSION,
    about = "Read-only open-source contribution scout, repo contract synthesizer, and local PR preflight gate.",
    propagate_version = true
)]
pub struct Cli {
    /// GitHub read-only transport backend.
    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = TransportMode::Auto,
        env = ENV_TRANSPORT
    )]
    pub transport: TransportMode,

    /// Disable reading and writing the local HTTP/GraphQL cache.
    #[arg(long, global = true, default_value_t = false)]
    pub no_cache: bool,

    /// Cache freshness TTL in seconds.
    #[arg(long, global = true, default_value_t = 900)]
    pub cache_ttl: u64,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum TableFormat {
    Table,
    Markdown,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum RulesFormat {
    Text,
    Json,
    Toml,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum TextJsonFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum TableJsonFormat {
    Table,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PreflightFormat {
    Table,
    Markdown,
    Json,
    Sarif,
    Github,
}

#[derive(Debug, Args, Default)]
pub struct TargetSelectionArgs {
    /// Bundled community-neutral preset.
    #[arg(long, value_enum)]
    pub preset: Option<Preset>,

    /// Explicit path to a targets.toml file.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Filter by tier (repeatable).
    #[arg(long)]
    pub tier: Vec<u8>,

    /// Filter by org_group.
    #[arg(long)]
    pub org: Option<String>,

    /// Filter by programming language.
    #[arg(long)]
    pub lang: Option<String>,

    /// Filter by repository name, owner/repo, or GitHub URL (repeatable).
    #[arg(long)]
    pub repo: Vec<String>,
}

impl TargetSelectionArgs {
    fn to_filter(&self) -> TargetFilter {
        TargetFilter {
            tiers: self.tier.clone(),
            org: self.org.clone(),
            lang: self.lang.clone(),
            repos: self.repo.clone(),
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// List bundled presets or user target repositories.
    Targets {
        #[command(flatten)]
        selection: TargetSelectionArgs,

        #[arg(long, value_enum, default_value_t = TableFormat::Table)]
        format: TableFormat,
    },

    /// Score repository receptiveness across targets in parallel.
    Health {
        /// Optional explicit target(s): owner/repo, owner/repo#N, or GitHub URL.
        targets: Vec<String>,

        #[command(flatten)]
        selection: TargetSelectionArgs,

        /// Show per-factor score breakdown.
        #[arg(long, default_value_t = false)]
        explain: bool,

        /// Write report to file (Markdown by default, or JSON if --format json).
        #[arg(long)]
        out: Option<PathBuf>,

        #[arg(long, value_enum, default_value_t = TableFormat::Table)]
        format: TableFormat,

        /// Maximum concurrent workers for multi-repo queries.
        #[arg(long, default_value_t = 4)]
        jobs: usize,
    },

    /// Rank open issues with zero competing PRs across targets in parallel.
    Scout {
        /// Optional explicit target(s): owner/repo, owner/repo#N, or GitHub URL.
        targets: Vec<String>,

        #[command(flatten)]
        selection: TargetSelectionArgs,

        /// Platform preference for OS-specific issue matching.
        #[arg(long, value_enum, default_value_t = PlatformPreference::Auto)]
        platform: PlatformPreference,

        /// Include issues with assignees or open linked PRs.
        #[arg(long, default_value_t = false)]
        include_claimed: bool,

        /// Only include issues updated within the last N days.
        #[arg(long)]
        since: Option<u64>,

        /// Require issue to match any given label (repeatable, case-insensitive).
        #[arg(long)]
        label: Vec<String>,

        /// Exclude issues with any given label (repeatable, case-insensitive).
        #[arg(long)]
        exclude_label: Vec<String>,

        /// Search across all open issues in each target repo by keywords (read-only GitHub search).
        #[arg(long, allow_hyphen_values = true)]
        search: Option<String>,

        /// Blend issue score 70/30 with each repository's health receptiveness score.
        #[arg(long, default_value_t = false)]
        weighted: bool,

        /// Minimum opportunity score (0-100).
        #[arg(long, default_value_t = 45)]
        min_score: u32,

        /// Open issues fetched per repo (1-100).
        #[arg(long, default_value_t = 25)]
        per_repo: u32,

        /// Maximum opportunities returned.
        #[arg(long, default_value_t = 30)]
        limit: usize,

        /// Show transparent per-factor score breakdown.
        #[arg(long, default_value_t = false)]
        explain: bool,

        /// Write report to file (Markdown by default, or JSON if --format json).
        #[arg(long)]
        out: Option<PathBuf>,

        #[arg(long, value_enum, default_value_t = TableFormat::Table)]
        format: TableFormat,

        /// Maximum concurrent workers for multi-repo queries.
        #[arg(long, default_value_t = 4)]
        jobs: usize,
    },

    /// Empirically synthesize a repository's PR contract from docs, workflows, and merged PRs.
    Rules {
        /// Target repository (owner/repo, owner/repo#N, or GitHub URL).
        target: String,

        #[arg(long, value_enum, default_value_t = RulesFormat::Text)]
        format: RulesFormat,
    },

    /// Generate sanitized BRIEF.md, tailored PR_DRAFT.md, and contract.json.
    Brief {
        /// Target repository or issue (owner/repo, owner/repo#123, or GitHub URL).
        target: String,

        /// Issue number (if not embedded in target).
        #[arg(long)]
        issue: Option<u64>,

        /// Output directory (defaults to .contributoor/<slug>/).
        #[arg(long)]
        out_dir: Option<PathBuf>,

        /// Overwrite an existing PR_DRAFT.md.
        #[arg(long, default_value_t = false)]
        force: bool,

        #[arg(long, value_enum, default_value_t = TextJsonFormat::Text)]
        format: TextJsonFormat,
    },

    /// Run deterministic local PR preflight gate (works zero-flag from any subdir or worktree).
    Preflight {
        /// Path inside a git repository (defaults to current working directory).
        #[arg(long, conflicts_with = "pr")]
        repo: Option<PathBuf>,

        /// Audit an existing GitHub pull request read-only (owner/repo#N or PR URL).
        #[arg(long, conflicts_with_all = ["repo", "base", "allow_detached", "check_identity", "run_guardrails"])]
        pr: Option<String>,

        /// Base branch or ref (auto-detected from upstream/origin or repo contract if omitted).
        #[arg(long)]
        base: Option<String>,

        /// Explicit path to a .github/contributoor.toml or contract.json file.
        #[arg(long)]
        contract: Option<PathBuf>,

        /// Proposed PR title.
        #[arg(long, allow_hyphen_values = true)]
        title: Option<String>,

        /// Proposed PR description text.
        #[arg(long, allow_hyphen_values = true)]
        body: Option<String>,

        /// Path to PR description Markdown file (pass '-' for stdin).
        #[arg(long, conflicts_with = "body")]
        body_file: Option<String>,

        /// Auto-load `.contributoor/<slug>/PR_DRAFT.md` generated by `contributoor brief`.
        #[arg(long, conflicts_with_all = ["body", "body_file"])]
        draft: bool,

        /// Use HEAD commit's subject and body as the proposed PR title and description.
        #[arg(long, conflicts_with = "pr")]
        from_commit: bool,

        /// Require a closing issue reference (`Fixes #N`).
        #[arg(long, conflicts_with = "no_issue_required")]
        require_issue: bool,

        /// Exempt from closing issue reference check.
        #[arg(long, conflicts_with = "require_issue")]
        no_issue_required: bool,

        /// Enforce single-scope conventional titles (disallow `fix(a, b):`).
        #[arg(long)]
        single_scope: bool,

        /// Check every commit subject against the repository title convention.
        #[arg(long)]
        check_commits: bool,

        /// Require a `Signed-off-by:` DCO trailer on every commit.
        #[arg(long)]
        require_dco: bool,

        /// Skip PR body brevity check.
        #[arg(long)]
        allow_long: bool,

        /// Allow `.changeset/` files in the diff.
        #[arg(long)]
        allow_changesets: bool,

        /// Allow detached HEAD (useful in CI pull_request checkouts).
        #[arg(long)]
        allow_detached: bool,

        /// Forbidden repo term to flag in diff and PR body (repeatable).
        #[arg(long)]
        forbid: Vec<String>,

        /// Override maximum diff lines before WARN.
        #[arg(long)]
        max_lines: Option<usize>,

        /// Override maximum changed files before WARN.
        #[arg(long)]
        max_files: Option<usize>,

        /// Override maximum PR body word count before WARN.
        #[arg(long)]
        max_body_words: Option<usize>,

        /// Verify git author name/email consistency across branch commits.
        #[arg(long)]
        check_identity: bool,

        /// Explicitly opt in to executing the repository's guardrails script.
        #[arg(long)]
        run_guardrails: bool,

        /// Timeout in seconds for opt-in guardrails execution.
        #[arg(long, default_value_t = 120)]
        guardrails_timeout: u64,

        /// Treat WARN findings as failure (exit code 1).
        #[arg(long)]
        strict: bool,

        /// Omit PASS findings from output (keeps summary counts and exit codes intact).
        #[arg(long, short = 'q', alias = "quiet")]
        only_failures: bool,

        /// Also write SARIF 2.1.0 output to this file in a single run.
        #[arg(long)]
        sarif_out: Option<PathBuf>,

        #[arg(long, value_enum, default_value_t = PreflightFormat::Table)]
        format: PreflightFormat,
    },

    /// Track local open-source contributions in the platform state directory.
    Ledger {
        #[command(subcommand)]
        action: LedgerCommand,
    },

    /// Bootstrap a user targets.toml config or a repository .github/contributoor.toml contract.
    Init {
        /// Create a maintainer `.github/contributoor.toml` contract instead of user targets.toml.
        #[arg(long, default_value_t = false)]
        contract: bool,

        /// Starter preset when initializing user targets.toml.
        #[arg(long, value_enum, default_value_t = Preset::SmallTeams)]
        preset: Preset,

        /// Explicit output file path.
        #[arg(long)]
        path: Option<PathBuf>,

        /// Overwrite existing file.
        #[arg(long, default_value_t = false)]
        force: bool,

        #[arg(long, value_enum, default_value_t = TextJsonFormat::Text)]
        format: TextJsonFormat,
    },

    /// Print an optional standalone pro-OSS contribution SKILL.md.
    Skill {
        #[command(subcommand)]
        action: SkillCommand,
    },

    /// Check git/gh environment, read-only GitHub rate limit, cache, state, and repo contract.
    Doctor {
        /// Skip the live GitHub API rate-limit check.
        #[arg(long, default_value_t = false)]
        offline: bool,

        #[arg(long, value_enum, default_value_t = TextJsonFormat::Text)]
        format: TextJsonFormat,
    },

    /// Generate shell completion scripts to stdout.
    Completions {
        /// Target shell (`bash`, `zsh`, `fish`, `powershell`, `elvish`).
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[derive(Debug, Subcommand)]
pub enum LedgerCommand {
    /// List tracked contributions.
    List {
        #[arg(long, value_enum)]
        stage: Option<Stage>,

        #[arg(long, value_enum, default_value_t = TableJsonFormat::Table)]
        format: TableJsonFormat,
    },

    /// Add or update a contribution entry.
    Add {
        /// Target repository or issue (owner/repo, owner/repo#123, or GitHub URL).
        target: String,

        /// Short summary title.
        title: String,

        #[arg(long)]
        issue: Option<u64>,

        #[arg(long)]
        slug: Option<String>,

        #[arg(long, value_enum, default_value_t = Stage::Scouted)]
        stage: Stage,

        #[arg(long)]
        pr_url: Option<String>,

        #[arg(long)]
        notes: Option<String>,

        #[arg(long, value_enum, default_value_t = TableJsonFormat::Table)]
        format: TableJsonFormat,
    },

    /// Update an existing ledger entry stage, PR URL, or notes.
    Update {
        /// Entry ID (e.g. owner/repo#123).
        id: String,

        #[arg(value_enum)]
        stage: Stage,

        #[arg(long)]
        pr_url: Option<String>,

        #[arg(long)]
        notes: Option<String>,

        #[arg(long, value_enum, default_value_t = TableJsonFormat::Table)]
        format: TableJsonFormat,
    },

    /// Show contribution pipeline stage counts.
    Stats {
        #[arg(long, value_enum, default_value_t = TableJsonFormat::Table)]
        format: TableJsonFormat,
    },

    /// Sync tracked GitHub PR states read-only and update local ledger stages.
    Sync {
        /// Preview stage changes without writing ledger.json.
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Re-check entries already in terminal stages (merged, closed, dropped).
        #[arg(long, default_value_t = false)]
        all: bool,

        /// Maximum concurrent workers for multi-PR queries.
        #[arg(long, default_value_t = 4)]
        jobs: usize,

        #[arg(long, value_enum, default_value_t = TableJsonFormat::Table)]
        format: TableJsonFormat,
    },
}

#[derive(Debug, Subcommand)]
pub enum SkillCommand {
    /// Print the standalone pro-OSS SKILL.md to stdout.
    Print {
        /// Include the `contributoor` CLI workflow commands inside SKILL.md.
        #[arg(long, default_value_t = false)]
        cli: bool,
    },

    /// Install SKILL.md into a local coding-agent skills directory (`~/.agents`, `~/.claude`, or `~/.codex`).
    Install {
        /// Include the `contributoor` CLI workflow commands inside SKILL.md.
        #[arg(long, default_value_t = false)]
        cli: bool,

        /// Target agent skills root (`agents`, `claude`, or `codex`).
        #[arg(long, value_enum, default_value_t = SkillTarget::Agents)]
        target: SkillTarget,

        /// Explicit destination file path (overrides --target).
        #[arg(long)]
        path: Option<PathBuf>,

        /// Overwrite existing SKILL.md.
        #[arg(long, default_value_t = false)]
        force: bool,

        #[arg(long, value_enum, default_value_t = TextJsonFormat::Text)]
        format: TextJsonFormat,
    },
}

pub fn run_from_env() -> ExitStatus {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            let is_clean_exit = matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            let _ = err.print();
            return if is_clean_exit {
                ExitStatus::Pass
            } else {
                ExitStatus::Error
            };
        }
    };

    match dispatch(cli) {
        Ok(()) => ExitStatus::Pass,
        Err(err) => {
            let status = err.exit_code();
            if !matches!(err, AppError::CheckFailed) {
                let clean = sanitize::strip_invisible(&err.to_string())
                    .text
                    .replace("\r\n", "\n")
                    .replace('\r', " ");
                eprintln!("Error: {clean}");
            }
            status
        }
    }
}

fn dispatch(cli: Cli) -> Result<(), AppError> {
    let cache = FileCache::new(!cli.no_cache, cli.cache_ttl);

    match cli.command {
        Commands::Targets { selection, format } => {
            let filter = selection.to_filter();
            let (source, targets) =
                load_targets(selection.preset, selection.config.as_deref(), &filter)?;
            let rendered = match format {
                TableFormat::Table => format_targets_table(&targets),
                TableFormat::Markdown => format_targets_markdown(&source, &targets),
                TableFormat::Json => format_targets_json(&source, &targets)?,
            };
            println!("{rendered}");
            Ok(())
        }

        Commands::Health {
            targets: positional,
            selection,
            explain,
            out,
            format,
            jobs,
        } => {
            let filter = selection.to_filter();
            let targets = resolve_targets(
                &positional,
                selection.preset,
                selection.config.as_deref(),
                &filter,
            )?;
            if targets.is_empty() {
                return Err(AppError::Usage(
                    "No matching target repositories; adjust filters or pass owner/repo arguments."
                        .into(),
                ));
            }
            let client = GitHubClient::new(cli.transport, cache)?;
            let (items, warnings) = analyze_targets_parallel(&client, &targets, jobs.clamp(1, 8));
            if !matches!(format, TableFormat::Json) {
                for w in &warnings {
                    eprintln!("Warning: couldn't analyze {}: {}", w.repo, w.error);
                }
            }
            if items.is_empty() && !warnings.is_empty() {
                return Err(AppError::GitHub(format!(
                    "All {} target health check(s) failed; first error: {}",
                    warnings.len(),
                    warnings[0].error
                )));
            }
            let rendered = match format {
                TableFormat::Table => format_health_table(&items, explain),
                TableFormat::Markdown => format_health_markdown(&items, explain),
                TableFormat::Json => format_health_json(&items, &warnings)?,
            };
            println!("{rendered}");

            if let Some(out_path) = out {
                let file_content = match format {
                    TableFormat::Json => rendered,
                    TableFormat::Table | TableFormat::Markdown => {
                        format_health_markdown(&items, explain)
                    }
                };
                write_report_file(&out_path, &file_content)?;
            }
            Ok(())
        }

        Commands::Scout {
            targets: positional,
            selection,
            platform,
            include_claimed,
            since,
            label,
            exclude_label,
            search,
            weighted,
            min_score,
            per_repo,
            limit,
            explain,
            out,
            format,
            jobs,
        } => {
            let filter = selection.to_filter();
            let targets = resolve_targets(
                &positional,
                selection.preset,
                selection.config.as_deref(),
                &filter,
            )?;
            if targets.is_empty() {
                return Err(AppError::Usage(
                    "No matching target repositories; adjust filters or pass owner/repo arguments."
                        .into(),
                ));
            }
            let client = GitHubClient::new(cli.transport, cache)?;
            let opts = ScoutOptions {
                per_repo,
                min_score,
                platform,
                include_claimed,
                since_days: since,
                include_labels: label,
                exclude_labels: exclude_label,
                search,
                weighted,
            };
            let scout_out = scout_targets_parallel(&client, &targets, &opts, jobs.clamp(1, 8));
            let mut opps = scout_out.opportunities;
            let warnings = scout_out.warnings;
            if !matches!(format, TableFormat::Json) {
                for w in &warnings {
                    eprintln!("Warning: couldn't scout {}: {}", w.repo, w.error);
                }
            }
            if opps.is_empty() && scout_out.failed_scout_targets == targets.len() {
                let first_err = warnings
                    .first()
                    .map(|w| w.error.as_str())
                    .unwrap_or("unknown error");
                return Err(AppError::GitHub(format!(
                    "All {} target scout query(s) failed; first error: {first_err}",
                    scout_out.failed_scout_targets
                )));
            }
            opps.truncate(limit);

            let rendered = match format {
                TableFormat::Table => format_scout_table(&opps, explain),
                TableFormat::Markdown => format_scout_markdown(&opps, explain),
                TableFormat::Json => {
                    format_scout_json(platform.resolve().as_str(), &opps, &warnings)?
                }
            };
            println!("{rendered}");

            if let Some(out_path) = out {
                let file_content = match format {
                    TableFormat::Json => rendered,
                    TableFormat::Table | TableFormat::Markdown => {
                        format_scout_markdown(&opps, explain)
                    }
                };
                write_report_file(&out_path, &file_content)?;
            }
            Ok(())
        }

        Commands::Rules { target, format } => {
            let spec = parse_target_spec(&target)?;
            let client = GitHubClient::new(cli.transport, cache)?;
            let harvested = synthesize_repo_contract(&client, &spec)?;
            let rendered = match format {
                RulesFormat::Text => format_rules_text(&harvested.contract),
                RulesFormat::Json => format_rules_json(&harvested.contract)?,
                RulesFormat::Toml => harvested.contract.to_toml_string()?,
            };
            println!("{rendered}");
            Ok(())
        }

        Commands::Brief {
            target,
            issue,
            out_dir,
            force,
            format,
        } => {
            let mut spec = parse_target_spec(&target)?;
            if let Some(n) = issue {
                if n == 0 {
                    return Err(AppError::Usage(
                        "Issue number must be a positive integer.".into(),
                    ));
                }
                spec.issue = Some(n);
            }
            let client = GitHubClient::new(cli.transport, cache)?;
            let result = generate_brief(&client, &spec, out_dir.as_deref(), force)?;
            let rendered = match format {
                TextJsonFormat::Text => format_brief_text(&result),
                TextJsonFormat::Json => format_brief_json(&result)?,
            };
            println!("{rendered}");
            Ok(())
        }

        Commands::Preflight {
            repo,
            pr,
            base,
            contract,
            title,
            body,
            body_file,
            draft,
            from_commit,
            require_issue,
            no_issue_required,
            single_scope,
            check_commits,
            require_dco,
            allow_long,
            allow_changesets,
            allow_detached,
            forbid,
            max_lines,
            max_files,
            max_body_words,
            check_identity,
            run_guardrails,
            guardrails_timeout,
            strict,
            only_failures,
            sarif_out,
            format,
        } => {
            let body_text = if let Some(ref bf) = body_file {
                Some(read_body_file(bf)?)
            } else {
                body
            };

            let req_issue = if require_issue {
                Some(true)
            } else if no_issue_required {
                Some(false)
            } else {
                None
            };

            let req = PreflightRequest {
                repo_path: repo,
                base_ref: base,
                contract_path: contract,
                title,
                body: body_text,
                from_commit,
                use_draft: draft,
                require_issue: req_issue,
                single_scope: if single_scope { Some(true) } else { None },
                check_commits: if check_commits { Some(true) } else { None },
                require_dco: if require_dco { Some(true) } else { None },
                allow_long,
                allow_changesets: if allow_changesets { Some(true) } else { None },
                allow_detached,
                forbid_terms: forbid,
                max_lines,
                max_files,
                max_body_words,
                check_identity,
                run_guardrails,
                guardrails_timeout_secs: guardrails_timeout,
                strict,
            };

            let report = if let Some(pr_raw) = pr {
                let pr_spec = parse_target_spec(&pr_raw)?;
                let client = GitHubClient::new(cli.transport, cache)?;
                run_pr_preflight(&client, &pr_spec, &req)?
            } else {
                run_preflight(&req)?
            };
            if let Some(ref sarif_path) = sarif_out {
                let sarif_json = format_preflight_sarif(&report)?;
                write_report_file(sarif_path, &sarif_json)?;
            }
            let rendered = match format {
                PreflightFormat::Table => format_preflight_table(&report, only_failures),
                PreflightFormat::Markdown => format_preflight_markdown(&report, only_failures),
                PreflightFormat::Json => format_preflight_json(&report, only_failures)?,
                PreflightFormat::Sarif => format_preflight_sarif(&report)?,
                PreflightFormat::Github => format_preflight_github(&report),
            };
            println!("{rendered}");
            if report.passed {
                Ok(())
            } else {
                Err(AppError::CheckFailed)
            }
        }

        Commands::Ledger { action } => {
            let path = default_ledger_path()?;
            match action {
                LedgerCommand::List { stage, format } => {
                    let mut items = load_ledger(&path)?;
                    if let Some(st) = stage {
                        items.retain(|i| i.stage == st);
                    }
                    let rendered = match format {
                        TableJsonFormat::Table => format_ledger_table(&items),
                        TableJsonFormat::Json => format_ledger_json(&items)?,
                    };
                    println!("{rendered}");
                    Ok(())
                }
                LedgerCommand::Add {
                    target,
                    title,
                    issue,
                    slug,
                    stage,
                    pr_url,
                    notes,
                    format,
                } => {
                    let entry = upsert_entry(
                        &path,
                        UpsertEntryRequest {
                            target_raw: &target,
                            title: &title,
                            issue_override: issue,
                            slug: slug.as_deref(),
                            stage,
                            pr_url: pr_url.as_deref(),
                            notes: notes.as_deref(),
                        },
                    )?;
                    match format {
                        TableJsonFormat::Table => {
                            println!(
                                "Saved ledger entry: {} [{}]",
                                entry.id,
                                entry.stage.as_str()
                            );
                        }
                        TableJsonFormat::Json => {
                            println!("{}", format_ledger_entry_json(&entry)?);
                        }
                    }
                    Ok(())
                }
                LedgerCommand::Update {
                    id,
                    stage,
                    pr_url,
                    notes,
                    format,
                } => {
                    let entry =
                        update_entry(&path, &id, stage, pr_url.as_deref(), notes.as_deref())?;
                    match format {
                        TableJsonFormat::Table => {
                            println!(
                                "Updated ledger entry: {} -> [{}]",
                                entry.id,
                                entry.stage.as_str()
                            );
                        }
                        TableJsonFormat::Json => {
                            println!("{}", format_ledger_entry_json(&entry)?);
                        }
                    }
                    Ok(())
                }
                LedgerCommand::Stats { format } => {
                    let items = load_ledger(&path)?;
                    let stats = compute_stats(&items);
                    let rendered = match format {
                        TableJsonFormat::Table => format_ledger_stats_table(&stats),
                        TableJsonFormat::Json => format_ledger_stats_json(&stats)?,
                    };
                    println!("{rendered}");
                    Ok(())
                }
                LedgerCommand::Sync {
                    dry_run,
                    all,
                    jobs,
                    format,
                } => {
                    let client = GitHubClient::new(cli.transport, cache)?;
                    let report = sync_ledger(&path, &client, dry_run, all, jobs.clamp(1, 8))?;
                    if !matches!(format, TableJsonFormat::Json) {
                        for w in &report.warnings {
                            eprintln!("Warning: couldn't sync {}: {}", w.repo, w.error);
                        }
                    }
                    if report.checked == 0 && !report.warnings.is_empty() {
                        return Err(AppError::GitHub(format!(
                            "All {} ledger sync query(s) failed; first error: {}",
                            report.warnings.len(),
                            report.warnings[0].error
                        )));
                    }
                    let rendered = match format {
                        TableJsonFormat::Table => format_ledger_sync_table(&report),
                        TableJsonFormat::Json => format_ledger_sync_json(&report)?,
                    };
                    println!("{rendered}");
                    Ok(())
                }
            }
        }

        Commands::Init {
            contract,
            preset,
            path,
            force,
            format,
        } => {
            let out = if contract {
                init_repo_contract(path.as_deref(), force)?
            } else {
                init_user_config(preset, path.as_deref(), force)?
            };
            match format {
                TextJsonFormat::Text => println!("{}", init_summary_text(&out)),
                TextJsonFormat::Json => {
                    let json = serde_json::to_string_pretty(&out)
                        .map_err(|e| AppError::Io(format!("Couldn't serialize init JSON: {e}")))?;
                    println!("{json}");
                }
            }
            Ok(())
        }

        Commands::Skill { action } => match action {
            SkillCommand::Print { cli } => {
                print!("{}", skill_markdown(cli));
                Ok(())
            }
            SkillCommand::Install {
                cli,
                target,
                path,
                force,
                format,
            } => {
                let out = install_skill(cli, target, path.as_deref(), force)?;
                match format {
                    TextJsonFormat::Text => println!("{}", skill_install_summary_text(&out)),
                    TextJsonFormat::Json => {
                        let json = serde_json::to_string_pretty(&out).map_err(|e| {
                            AppError::Io(format!("Couldn't serialize skill install JSON: {e}"))
                        })?;
                        println!("{json}");
                    }
                }
                Ok(())
            }
        },

        Commands::Doctor { offline, format } => {
            let report = run_doctor(cli.transport, offline)?;
            let rendered = match format {
                TextJsonFormat::Text => format_doctor_text(&report),
                TextJsonFormat::Json => format_doctor_json(&report)?,
            };
            println!("{rendered}");
            if report.ok {
                Ok(())
            } else {
                Err(AppError::CheckFailed)
            }
        }

        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, APP_NAME, &mut std::io::stdout());
            Ok(())
        }
    }
}

fn read_body_file(spec: &str) -> Result<String, AppError> {
    if spec == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| AppError::Io(format!("Couldn't read PR body from stdin: {e}")))?;
        return Ok(buf);
    }
    std::fs::read_to_string(spec).map_err(|e| {
        AppError::Io(format!(
            "Couldn't read PR body file '{spec}': {e}; verify the file path."
        ))
    })
}

fn write_report_file(path: &Path, content: &str) -> Result<(), AppError> {
    atomic_write_file(path, format!("{content}\n").as_bytes()).map_err(|e| {
        AppError::Io(format!(
            "Couldn't write report to '{}': {e}",
            path.display()
        ))
    })
}
