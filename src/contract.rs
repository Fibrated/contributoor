//! Repository contract specification (`.github/contributoor.toml`) and empirical
//! `rules` synthesizer from repo docs, workflows, and recent merged PRs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::brand::{
    CONTRACT_SCHEMA, CONTRACT_SCHEMA_URL, DEFAULT_BRIEF_DIR, REPO_CONTRACT_PATHS, schema_id,
};
use crate::error::AppError;
use crate::github::{GitHubClient, GitHubTransport};
use crate::sanitize::{sanitize_inline, strip_invisible, validate_relative_path_syntax};
use crate::target::TargetSpec;

const RULES_QUERY: &str = r#"
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    nameWithOwner
    defaultBranchRef {
      name
    }
    rootTree: object(expression: "HEAD:") {
      ... on Tree {
        entries {
          name
        }
      }
    }
    scriptsTree: object(expression: "HEAD:scripts") {
      ... on Tree {
        entries {
          name
        }
      }
    }
    githubTree: object(expression: "HEAD:.github") {
      ... on Tree {
        entries {
          name
        }
      }
    }
    workflowsTree: object(expression: "HEAD:.github/workflows") {
      ... on Tree {
        entries {
          name
        }
      }
    }
    mergedPRs: pullRequests(states: MERGED, first: 25, orderBy: {field: UPDATED_AT, direction: DESC}) {
      nodes {
        number
        title
        body
        baseRefName
        additions
        deletions
        changedFiles
        author {
          login
          __typename
        }
        commits(last: 5) {
          nodes {
            commit {
              messageBody
            }
          }
        }
      }
    }
  }
}
"#;

pub fn conventional_title_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(feat|fix|docs|chore|refactor|test|perf|ci|build|style|revert|release)(\(([^)]+)\))?!?: .+",
        )
        .expect("valid conventional title regex")
    })
}

pub fn issue_link_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(fix|fixes|fixed|close|closes|closed|resolve|resolves|resolved)[ \t]+(?:[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)?#\d+",
        )
        .expect("valid issue link regex")
    })
}

pub fn dco_signoff_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?mi)^Signed-off-by:[ \t]+\S[^\r\n<>]*[ \t]+<[^<>\s@]+@[^<>\s@]+>[ \t]*\r?$")
            .expect("valid DCO sign-off regex")
    })
}

fn heading_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?m)^#{2,3}\s+([A-Za-z][A-Za-z0-9 /_-]{1,40})\s*$")
            .expect("valid heading regex")
    })
}

/// Per-check severity override in `.github/contributoor.toml` `[rules]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleLevel {
    Off,
    Warn,
    Fail,
}

impl RuleLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// Maintainer-authored `.github/contributoor.toml` file format.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractToml {
    #[serde(default)]
    pub schema: Option<String>,
    #[serde(default)]
    pub pr: PrContractConfig,
    #[serde(default)]
    pub guardrails: GuardrailsContractConfig,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rules: BTreeMap<String, RuleLevel>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrContractConfig {
    pub base_branch: Option<String>,
    pub conventional_titles: Option<bool>,
    pub single_scope: Option<bool>,
    pub require_linked_issue: Option<bool>,
    pub require_dco: Option<bool>,
    pub check_commits: Option<bool>,
    pub max_lines: Option<usize>,
    pub max_files: Option<usize>,
    pub max_body_words: Option<usize>,
    pub allow_changesets: Option<bool>,
    #[serde(default)]
    pub recurring_headings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardrailsContractConfig {
    #[serde(default)]
    pub scripts: Vec<String>,
    #[serde(default)]
    pub forbid_terms: Vec<String>,
    #[serde(default)]
    pub ignore_diff_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergedPrSample {
    pub number: u64,
    pub title: String,
    pub base_ref: String,
    pub additions: u64,
    pub deletions: u64,
    pub changed_files: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractSources {
    pub has_contributoor_toml: bool,
    pub has_contributing: bool,
    pub has_agents_md: bool,
    pub has_pr_template: bool,
    pub sampled_merged_prs: usize,
    pub triage_workflows: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cla_workflows: Vec<String>,
}

/// Full synthesized repository PR contract (emitted by `rules` and saved to `.contributoor/.../contract.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoContract {
    pub schema: String,
    pub repo: String,
    pub base_branch: String,
    pub conventional_titles: bool,
    pub conventional_title_ratio: f64,
    pub single_scope: bool,
    pub require_linked_issue: bool,
    #[serde(default)]
    pub require_dco: bool,
    #[serde(default)]
    pub check_commits: bool,
    pub allow_changesets: bool,
    pub max_lines: usize,
    pub max_files: usize,
    pub max_body_words: usize,
    pub median_diff_lines: Option<u64>,
    pub median_changed_files: Option<u64>,
    pub recurring_headings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspace_scopes: Vec<String>,
    pub forbid_terms: Vec<String>,
    pub guardrails_scripts: Vec<String>,
    pub ignore_diff_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rule_overrides: BTreeMap<String, RuleLevel>,
    pub highlights: Vec<String>,
    pub sources: ContractSources,
    #[serde(default)]
    pub recent_merged_prs: Vec<MergedPrSample>,
}

impl RepoContract {
    pub fn to_toml_string(&self) -> Result<String, AppError> {
        let doc = ContractToml {
            schema: Some(CONTRACT_SCHEMA.to_string()),
            pr: PrContractConfig {
                base_branch: Some(self.base_branch.clone()),
                conventional_titles: Some(self.conventional_titles),
                single_scope: Some(self.single_scope),
                require_linked_issue: Some(self.require_linked_issue),
                require_dco: Some(self.require_dco),
                check_commits: Some(self.check_commits),
                max_lines: Some(self.max_lines),
                max_files: Some(self.max_files),
                max_body_words: Some(self.max_body_words),
                allow_changesets: Some(self.allow_changesets),
                recurring_headings: self.recurring_headings.clone(),
            },
            guardrails: GuardrailsContractConfig {
                scripts: self.guardrails_scripts.clone(),
                forbid_terms: self.forbid_terms.clone(),
                ignore_diff_paths: self.ignore_diff_paths.clone(),
            },
            rules: self.rule_overrides.clone(),
        };
        let body = toml::to_string_pretty(&doc)
            .map_err(|e| AppError::Config(format!("Couldn't serialize contract TOML: {e}")))?;
        Ok(format!("#:schema {CONTRACT_SCHEMA_URL}\n{body}"))
    }
}

/// Harvested raw repository texts returned alongside the synthesized `RepoContract`
/// so `brief` avoids duplicate API round-trips.
#[derive(Debug, Clone)]
pub struct HarvestedRepo {
    pub contract: RepoContract,
    pub contributing: Option<String>,
    pub agents_md: Option<String>,
    pub pr_template: Option<String>,
}

pub fn synthesize_repo_contract(
    client: &GitHubClient,
    spec: &TargetSpec,
) -> Result<HarvestedRepo, AppError> {
    let raw = client.graphql_query(
        RULES_QUERY,
        &json!({ "owner": spec.owner, "name": spec.name }),
    )?;
    let repo = raw
        .get("data")
        .and_then(|d| d.get("repository"))
        .filter(|r| !r.is_null())
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "Repository '{}' was not found or is not accessible.",
                spec.full_name()
            ))
        })?;

    let full_name = repo
        .get("nameWithOwner")
        .and_then(Value::as_str)
        .map(|s| sanitize_inline(s).text)
        .unwrap_or_else(|| spec.full_name());

    let raw_default_branch = repo
        .get("defaultBranchRef")
        .and_then(|b| b.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("main");
    let default_branch = sanitize_inline(raw_default_branch).text;

    let root_entries = tree_entry_names(repo.get("rootTree"));
    let gh_entries = tree_entry_names(repo.get("githubTree"));
    let wf_entries = tree_entry_names(repo.get("workflowsTree"));
    let script_entries = tree_entry_names(repo.get("scriptsTree"));

    let root_lower: BTreeSet<String> = root_entries
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let gh_lower: BTreeSet<String> = gh_entries.iter().map(|s| s.to_ascii_lowercase()).collect();

    // Fetch existing governance files without wasting requests on files absent from the tree.
    let contributing = if root_lower.contains("contributing.md") {
        fetch_exact_case(
            client,
            &spec.owner,
            &spec.name,
            "",
            &root_entries,
            "contributing.md",
            raw_default_branch,
        )?
    } else if gh_lower.contains("contributing.md") {
        fetch_exact_case(
            client,
            &spec.owner,
            &spec.name,
            ".github",
            &gh_entries,
            "contributing.md",
            raw_default_branch,
        )?
    } else {
        None
    };

    let agents_md = if root_lower.contains("agents.md") {
        fetch_exact_case(
            client,
            &spec.owner,
            &spec.name,
            "",
            &root_entries,
            "agents.md",
            raw_default_branch,
        )?
    } else if root_lower.contains("claude.md") {
        fetch_exact_case(
            client,
            &spec.owner,
            &spec.name,
            "",
            &root_entries,
            "claude.md",
            raw_default_branch,
        )?
    } else {
        None
    };

    let pr_template = if let Some(exact) = gh_entries
        .iter()
        .find(|n| n.eq_ignore_ascii_case("pull_request_template.md"))
    {
        client.fetch_file_text(
            &spec.owner,
            &spec.name,
            &format!(".github/{exact}"),
            Some(raw_default_branch),
        )?
    } else {
        None
    };

    let explicit_toml_text = if gh_lower.contains("contributoor.toml") {
        fetch_exact_case(
            client,
            &spec.owner,
            &spec.name,
            ".github",
            &gh_entries,
            "contributoor.toml",
            raw_default_branch,
        )?
    } else if root_lower.contains(".contributoor.toml") {
        client.fetch_file_text(
            &spec.owner,
            &spec.name,
            ".contributoor.toml",
            Some(raw_default_branch),
        )?
    } else {
        None
    };

    let explicit_toml: Option<ContractToml> = match explicit_toml_text {
        Some(ref txt) => {
            let src_label = format!(".github/contributoor.toml in {full_name}");
            let parsed: ContractToml = toml::from_str(txt).map_err(|e| {
                let clean_err = strip_invisible(&e.to_string()).text;
                AppError::Config(format!("Invalid {src_label}: {clean_err}"))
            })?;
            validate_contract_toml(&parsed, &src_label)?;
            Some(parsed)
        }
        None => None,
    };

    // Fetch raw workflow filenames before sanitizing for display/JSON output.
    let mut raw_triage_workflows: Vec<String> = wf_entries
        .iter()
        .filter(|w| {
            let l = w.to_ascii_lowercase();
            l.contains("triage")
                || l.contains("slop")
                || l.contains("standard")
                || l.contains("guardrail")
                || l.contains("pr-title")
                || l.contains("conventional")
                || l.contains("contributor")
        })
        .cloned()
        .collect();
    raw_triage_workflows.sort();

    let mut cla_workflows: Vec<String> = wf_entries
        .iter()
        .filter(|w| is_cla_or_dco_workflow(w))
        .map(|w| sanitize_inline(w).text)
        .filter(|w| !w.is_empty())
        .collect();
    cla_workflows.sort();
    cla_workflows.dedup();

    // Discover monorepo workspace scopes from Cargo.toml / package.json if present in root.
    let workspace_scopes = detect_workspace_scopes(
        client,
        &spec.owner,
        &spec.name,
        &root_entries,
        raw_default_branch,
    );

    // Sample up to 3 triage workflow bodies for rule signals (conventional titles, single-scope, linked issue).
    let mut workflow_texts = Vec::new();
    for wf in raw_triage_workflows.iter().take(3) {
        if let Ok(Some(text)) = client.fetch_file_text(
            &spec.owner,
            &spec.name,
            &format!(".github/workflows/{wf}"),
            Some(raw_default_branch),
        ) {
            workflow_texts.push(text);
        }
    }
    let triage_workflows: Vec<String> = raw_triage_workflows
        .into_iter()
        .map(|w| sanitize_inline(&w).text)
        .collect();

    // Parse merged PR samples (excluding bots).
    let raw_prs = repo
        .get("mergedPRs")
        .and_then(|m| m.get("nodes"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut human_prs: Vec<&Value> = Vec::new();
    for pr in &raw_prs {
        if pr.is_null() {
            continue;
        }
        let author_type = pr
            .get("author")
            .and_then(|a| a.get("__typename"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let login = pr
            .get("author")
            .and_then(|a| a.get("login"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if author_type == "Bot" || login.ends_with("[bot]") {
            continue;
        }
        human_prs.push(pr);
    }

    let mut conv_hits = 0usize;
    let mut scoped_count = 0usize;
    let mut single_scope_hits = 0usize;
    let mut linked_issue_hits = 0usize;
    let mut sampled_commits = 0usize;
    let mut dco_commit_hits = 0usize;
    let mut diff_lines: Vec<u64> = Vec::new();
    let mut changed_files: Vec<u64> = Vec::new();
    let mut base_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut pr_bodies: Vec<String> = Vec::new();
    let mut samples: Vec<MergedPrSample> = Vec::new();

    for pr in &human_prs {
        let number = pr.get("number").and_then(Value::as_u64).unwrap_or(0);
        let title = sanitize_inline(pr.get("title").and_then(Value::as_str).unwrap_or("")).text;
        let title_trimmed = title.trim();
        let body = pr.get("body").and_then(Value::as_str).unwrap_or("");
        let base_ref = sanitize_inline(
            pr.get("baseRefName")
                .and_then(Value::as_str)
                .unwrap_or(&default_branch),
        )
        .text;
        let additions = pr.get("additions").and_then(Value::as_u64).unwrap_or(0);
        let deletions = pr.get("deletions").and_then(Value::as_u64).unwrap_or(0);
        let files = pr.get("changedFiles").and_then(Value::as_u64).unwrap_or(0);

        *base_counts.entry(base_ref.clone()).or_insert(0) += 1;
        diff_lines.push(additions.saturating_add(deletions));
        changed_files.push(files);
        pr_bodies.push(body.to_string());

        if let Some(caps) = conventional_title_re().captures(title_trimmed) {
            conv_hits += 1;
            if let Some(scope_m) = caps.get(3) {
                scoped_count += 1;
                let scope = scope_m.as_str();
                if is_single_scope(scope) {
                    single_scope_hits += 1;
                }
            }
        }
        if issue_link_re().is_match(body) {
            linked_issue_hits += 1;
        }
        if let Some(commit_nodes) = pr
            .get("commits")
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
        {
            for cn in commit_nodes {
                if let Some(c_body) = cn
                    .get("commit")
                    .and_then(|c| c.get("messageBody"))
                    .and_then(Value::as_str)
                {
                    sampled_commits += 1;
                    if dco_signoff_re().is_match(c_body) {
                        dco_commit_hits += 1;
                    }
                }
            }
        }

        samples.push(MergedPrSample {
            number,
            title: title_trimmed.to_string(),
            base_ref,
            additions,
            deletions,
            changed_files: files,
        });
    }

    let sample_count = human_prs.len();
    let conv_ratio = if sample_count > 0 {
        (conv_hits as f64) / (sample_count as f64)
    } else {
        0.0
    };
    let median_diff_lines = median_u64(&mut diff_lines);
    let median_changed_files = median_u64(&mut changed_files);
    let recurring_headings = detect_pr_headings(&pr_bodies);

    // Most common merged base branch if strongly preferred, else default branch.
    let inferred_base = base_counts
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(b, _)| b)
        .unwrap_or_else(|| default_branch.clone());

    let combined_docs = [
        contributing.as_deref().unwrap_or(""),
        agents_md.as_deref().unwrap_or(""),
        pr_template.as_deref().unwrap_or(""),
        &workflow_texts.join("\n"),
    ]
    .join("\n");
    let docs_lower = combined_docs.to_ascii_lowercase();

    let conventional_titles = conv_ratio >= 0.6
        || docs_lower.contains("conventional commit")
        || docs_lower.contains("type(scope):")
        || triage_workflows
            .iter()
            .any(|w| w.to_ascii_lowercase().contains("conventional"));

    let single_scope_in_docs =
        docs_lower.contains("single scope") || docs_lower.contains("one scope");
    let single_scope = conventional_titles
        && (single_scope_in_docs || (scoped_count >= 5 && single_scope_hits == scoped_count));

    let linked_issue_ratio = if sample_count > 0 {
        linked_issue_hits as f64 / sample_count as f64
    } else {
        0.0
    };
    let require_linked_issue = docs_lower.contains("fixes #")
        || docs_lower.contains("closes #")
        || docs_lower.contains("linked issue")
        || docs_lower.contains("linked-issue")
        || linked_issue_ratio >= 0.7;

    let dco_commit_ratio = if sampled_commits > 0 {
        dco_commit_hits as f64 / sampled_commits as f64
    } else {
        0.0
    };
    let has_dco_workflow = cla_workflows.iter().any(|w| workflow_has_token(w, "dco"));
    let require_dco = docs_lower.contains("signed-off-by")
        || docs_lower.contains("developer certificate of origin")
        || docs_lower.contains("git commit -s")
        || has_dco_workflow
        || (sampled_commits >= 3 && dco_commit_ratio >= 0.7);

    let has_changeset_dir = root_lower.contains(".changeset");
    let docs_forbid_changesets = docs_lower.contains("do not add `.changeset`")
        || docs_lower.contains("don't add `.changeset`")
        || docs_lower.contains("does not use changesets")
        || docs_lower.contains("no changeset");
    let allow_changesets = has_changeset_dir && !docs_forbid_changesets;

    let mut guardrails_scripts = Vec::new();
    for s in &script_entries {
        let lower = s.to_ascii_lowercase();
        if lower == "guardrails.sh" || lower == "guardrails.ps1" {
            guardrails_scripts.push(format!("scripts/{s}"));
        }
    }
    guardrails_scripts.sort();

    let mut highlights = extract_doc_highlights(
        &docs_lower,
        &triage_workflows,
        &cla_workflows,
        &guardrails_scripts,
        require_dco,
        &workspace_scopes,
        contributing.is_some(),
        agents_md.is_some(),
        pr_template.is_some(),
    );

    let mut contract = RepoContract {
        schema: schema_id("rules"),
        repo: full_name,
        base_branch: inferred_base,
        conventional_titles,
        conventional_title_ratio: (conv_ratio * 100.0).round() / 100.0,
        single_scope,
        require_linked_issue,
        require_dco,
        check_commits: false,
        allow_changesets,
        max_lines: 350,
        max_files: 10,
        max_body_words: 320,
        median_diff_lines,
        median_changed_files,
        recurring_headings,
        workspace_scopes,
        forbid_terms: Vec::new(),
        guardrails_scripts,
        ignore_diff_paths: Vec::new(),
        rule_overrides: BTreeMap::new(),
        highlights: Vec::new(),
        sources: ContractSources {
            has_contributoor_toml: explicit_toml.is_some(),
            has_contributing: contributing.is_some(),
            has_agents_md: agents_md.is_some(),
            has_pr_template: pr_template.is_some(),
            sampled_merged_prs: sample_count,
            triage_workflows,
            cla_workflows,
        },
        recent_merged_prs: samples,
    };

    if let Some(ref cfg) = explicit_toml {
        apply_contract_toml(&mut contract, cfg);
        highlights.insert(
            0,
            "Loaded explicit maintainer rules from .github/contributoor.toml.".into(),
        );
    }
    contract.highlights = highlights;

    Ok(HarvestedRepo {
        contract,
        contributing,
        agents_md,
        pr_template,
    })
}

pub fn apply_contract_toml(contract: &mut RepoContract, cfg: &ContractToml) {
    if let Some(ref b) = cfg.pr.base_branch {
        let clean = sanitize_inline(b).text;
        if !clean.is_empty() {
            contract.base_branch = clean;
        }
    }
    if let Some(v) = cfg.pr.conventional_titles {
        contract.conventional_titles = v;
    }
    if let Some(v) = cfg.pr.single_scope {
        contract.single_scope = v;
    }
    if let Some(v) = cfg.pr.require_linked_issue {
        contract.require_linked_issue = v;
    }
    if let Some(v) = cfg.pr.require_dco {
        contract.require_dco = v;
    }
    if let Some(v) = cfg.pr.check_commits {
        contract.check_commits = v;
    }
    if let Some(v) = cfg.pr.max_lines {
        contract.max_lines = v;
    }
    if let Some(v) = cfg.pr.max_files {
        contract.max_files = v;
    }
    if let Some(v) = cfg.pr.max_body_words {
        contract.max_body_words = v;
    }
    if let Some(v) = cfg.pr.allow_changesets {
        contract.allow_changesets = v;
    }
    if !cfg.pr.recurring_headings.is_empty() {
        contract.recurring_headings = cfg
            .pr
            .recurring_headings
            .iter()
            .map(|h| sanitize_inline(h).text)
            .filter(|h| !h.is_empty())
            .collect();
    }
    if !cfg.guardrails.scripts.is_empty() {
        contract.guardrails_scripts = cfg
            .guardrails
            .scripts
            .iter()
            .map(|s| sanitize_inline(s).text)
            .filter(|s| !s.is_empty())
            .collect();
    }
    if !cfg.guardrails.forbid_terms.is_empty() {
        contract.forbid_terms = cfg
            .guardrails
            .forbid_terms
            .iter()
            .map(|t| sanitize_inline(t).text)
            .filter(|t| !t.is_empty())
            .collect();
    }
    if !cfg.guardrails.ignore_diff_paths.is_empty() {
        contract.ignore_diff_paths = cfg
            .guardrails
            .ignore_diff_paths
            .iter()
            .map(|p| sanitize_inline(p).text)
            .filter(|p| !p.is_empty())
            .collect();
    }
    if !cfg.rules.is_empty() {
        contract.rule_overrides = cfg.rules.clone();
    }
}

/// Resolved contract loaded locally by `preflight` from `.github/contributoor.toml`,
/// `.contributoor.toml`, or a cached `contract.json`.
#[derive(Debug, Clone)]
pub struct LoadedLocalContract {
    pub source: String,
    pub base_branch: Option<String>,
    pub conventional_titles: bool,
    pub single_scope: bool,
    pub require_linked_issue: Option<bool>,
    pub require_dco: bool,
    pub check_commits: bool,
    pub allow_changesets: bool,
    pub max_lines: usize,
    pub max_files: usize,
    pub max_body_words: usize,
    pub forbid_terms: Vec<String>,
    pub guardrails_scripts: Vec<String>,
    pub ignore_diff_paths: Vec<String>,
    pub rule_overrides: BTreeMap<String, RuleLevel>,
}

impl Default for LoadedLocalContract {
    fn default() -> Self {
        Self {
            source: "defaults".to_string(),
            base_branch: None,
            conventional_titles: true,
            single_scope: false,
            require_linked_issue: None,
            require_dco: false,
            check_commits: false,
            allow_changesets: false,
            max_lines: 350,
            max_files: 10,
            max_body_words: 320,
            forbid_terms: Vec::new(),
            guardrails_scripts: Vec::new(),
            ignore_diff_paths: Vec::new(),
            rule_overrides: BTreeMap::new(),
        }
    }
}

pub fn load_local_contract(
    repo_root: &Path,
    explicit_contract: Option<&Path>,
) -> Result<LoadedLocalContract, AppError> {
    if let Some(path) = explicit_contract {
        return load_contract_file(path);
    }

    // 1. Maintainer contract TOML inside repo root (highest local precedence).
    for rel in REPO_CONTRACT_PATHS {
        let candidate = repo_root.join(rel);
        if candidate.is_file() {
            return load_contract_file(&candidate);
        }
    }

    // 2. Cached `contract.json` written by `contributoor brief`.
    let direct_json = repo_root.join(DEFAULT_BRIEF_DIR).join("contract.json");
    if direct_json.is_file() {
        return load_contract_file(&direct_json);
    }
    if let Some(nested) = find_single_nested_contract_json(&repo_root.join(DEFAULT_BRIEF_DIR)) {
        return load_contract_file(&nested);
    }

    Ok(LoadedLocalContract::default())
}

fn find_single_nested_contract_json(brief_root: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(brief_root).ok()?;
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path().join("contract.json");
        if p.is_file() {
            found.push(p);
        }
    }
    if found.len() == 1 {
        found.into_iter().next()
    } else {
        None
    }
}

fn load_contract_file(path: &Path) -> Result<LoadedLocalContract, AppError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        AppError::Config(format!(
            "Couldn't read contract file '{}': {e}",
            path.display()
        ))
    })?;

    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));

    if is_json {
        let parsed: RepoContract = serde_json::from_str(&raw).map_err(|e| {
            AppError::Config(format!(
                "Couldn't parse JSON contract '{}': {e}",
                path.display()
            ))
        })?;
        let src_str = path.display().to_string();
        for (field, val) in [
            ("max_lines", parsed.max_lines),
            ("max_files", parsed.max_files),
            ("max_body_words", parsed.max_body_words),
        ] {
            if val == 0 {
                return Err(AppError::Config(format!(
                    "Invalid {field} = 0 in '{src_str}'; threshold must be >= 1."
                )));
            }
        }
        validate_rule_overrides(&parsed.rule_overrides, &src_str)?;
        validate_guardrails_scripts(&parsed.guardrails_scripts, &src_str)?;
        let clean_base = sanitize_inline(&parsed.base_branch).text;
        return Ok(LoadedLocalContract {
            source: src_str,
            base_branch: (!clean_base.is_empty()).then_some(clean_base),
            conventional_titles: parsed.conventional_titles,
            single_scope: parsed.single_scope,
            require_linked_issue: Some(parsed.require_linked_issue),
            require_dco: parsed.require_dco,
            check_commits: parsed.check_commits,
            allow_changesets: parsed.allow_changesets,
            max_lines: parsed.max_lines,
            max_files: parsed.max_files,
            max_body_words: parsed.max_body_words,
            forbid_terms: parsed
                .forbid_terms
                .into_iter()
                .map(|t| sanitize_inline(&t).text)
                .filter(|t| !t.is_empty())
                .collect(),
            guardrails_scripts: parsed
                .guardrails_scripts
                .into_iter()
                .map(|s| sanitize_inline(&s).text)
                .filter(|s| !s.is_empty())
                .collect(),
            ignore_diff_paths: parsed
                .ignore_diff_paths
                .into_iter()
                .map(|p| sanitize_inline(&p).text)
                .filter(|p| !p.is_empty())
                .collect(),
            rule_overrides: parsed.rule_overrides,
        });
    }

    load_contract_from_toml_str(&path.display().to_string(), &raw)
}

pub fn load_contract_from_toml_str(
    source: &str,
    raw: &str,
) -> Result<LoadedLocalContract, AppError> {
    let parsed: ContractToml = toml::from_str(raw).map_err(|e| {
        let clean_err = strip_invisible(&e.to_string()).text;
        AppError::Config(format!(
            "Couldn't parse TOML contract '{source}': {clean_err}"
        ))
    })?;
    validate_contract_toml(&parsed, source)?;

    let mut out = LoadedLocalContract {
        source: source.to_string(),
        ..LoadedLocalContract::default()
    };
    if let Some(b) = parsed.pr.base_branch {
        let clean = sanitize_inline(&b).text;
        if !clean.is_empty() {
            out.base_branch = Some(clean);
        }
    }
    if let Some(v) = parsed.pr.conventional_titles {
        out.conventional_titles = v;
    }
    if let Some(v) = parsed.pr.single_scope {
        out.single_scope = v;
    }
    if let Some(v) = parsed.pr.require_linked_issue {
        out.require_linked_issue = Some(v);
    }
    if let Some(v) = parsed.pr.require_dco {
        out.require_dco = v;
    }
    if let Some(v) = parsed.pr.check_commits {
        out.check_commits = v;
    }
    if let Some(v) = parsed.pr.allow_changesets {
        out.allow_changesets = v;
    }
    if let Some(v) = parsed.pr.max_lines {
        out.max_lines = v;
    }
    if let Some(v) = parsed.pr.max_files {
        out.max_files = v;
    }
    if let Some(v) = parsed.pr.max_body_words {
        out.max_body_words = v;
    }
    out.forbid_terms = parsed
        .guardrails
        .forbid_terms
        .into_iter()
        .map(|t| sanitize_inline(&t).text)
        .filter(|t| !t.is_empty())
        .collect();
    out.guardrails_scripts = parsed
        .guardrails
        .scripts
        .into_iter()
        .map(|s| sanitize_inline(&s).text)
        .filter(|s| !s.is_empty())
        .collect();
    out.ignore_diff_paths = parsed
        .guardrails
        .ignore_diff_paths
        .into_iter()
        .map(|p| sanitize_inline(&p).text)
        .filter(|p| !p.is_empty())
        .collect();
    out.rule_overrides = parsed.rules;
    Ok(out)
}

fn validate_contract_toml(parsed: &ContractToml, source: &str) -> Result<(), AppError> {
    if let Some(ref s) = parsed.schema
        && s != CONTRACT_SCHEMA
    {
        let safe = sanitize_inline(s).text;
        return Err(AppError::Config(format!(
            "Unsupported contract schema '{safe}' in '{source}'; expected '{CONTRACT_SCHEMA}'."
        )));
    }
    if let Some(ref b) = parsed.pr.base_branch
        && sanitize_inline(b).text.is_empty()
    {
        return Err(AppError::Config(format!(
            "Invalid empty pr.base_branch in '{source}'."
        )));
    }
    for (field, val) in [
        ("pr.max_lines", parsed.pr.max_lines),
        ("pr.max_files", parsed.pr.max_files),
        ("pr.max_body_words", parsed.pr.max_body_words),
    ] {
        if val == Some(0) {
            return Err(AppError::Config(format!(
                "Invalid {field} = 0 in '{source}'; threshold must be >= 1."
            )));
        }
    }
    validate_guardrails_scripts(&parsed.guardrails.scripts, source)?;
    validate_rule_overrides(&parsed.rules, source)
}

fn validate_guardrails_scripts(scripts: &[String], source: &str) -> Result<(), AppError> {
    for raw in scripts {
        validate_relative_path_syntax(raw)?;
        let clean = sanitize_inline(raw).text;
        if clean.is_empty() {
            return Err(AppError::Config(format!(
                "Invalid empty guardrails.scripts entry in '{source}'."
            )));
        }
        validate_relative_path_syntax(&clean)?;
    }
    Ok(())
}

fn validate_rule_overrides(
    rules: &BTreeMap<String, RuleLevel>,
    source: &str,
) -> Result<(), AppError> {
    for key in rules.keys() {
        let valid = !key.is_empty()
            && key.len() <= 64
            && key.as_bytes()[0].is_ascii_alphanumeric()
            && key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid {
            let safe_key = sanitize_inline(key).text;
            return Err(AppError::Config(format!(
                "Invalid rule override name '{safe_key}' in '{source}'; expected lowercase check ID like 'diff-lockfile-churn'."
            )));
        }
    }
    Ok(())
}

pub fn is_single_scope(scope: &str) -> bool {
    let trimmed = scope.trim();
    !trimmed.is_empty()
        && !trimmed.contains(',')
        && !trimmed.chars().any(char::is_whitespace)
        && !trimmed.contains('/')
        && !trimmed.contains('+')
        && !trimmed.contains('&')
}

pub fn detect_pr_headings(bodies: &[String]) -> Vec<String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut canonical: BTreeMap<String, String> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();

    for body in bodies {
        let mut seen = BTreeSet::new();
        for caps in heading_re().captures_iter(body) {
            let label = strip_invisible(caps[1].trim()).text;
            let key = label.to_ascii_lowercase();
            if key.is_empty() || !seen.insert(key.clone()) {
                continue;
            }
            if !counts.contains_key(&key) {
                canonical.insert(key.clone(), label);
                order.push(key.clone());
            }
            *counts.entry(key).or_insert(0) += 1;
        }
    }

    let mut recurring: Vec<(String, usize, usize)> = order
        .into_iter()
        .enumerate()
        .filter_map(|(idx, key)| {
            let count = *counts.get(&key)?;
            if count >= 2 {
                Some((key, count, idx))
            } else {
                None
            }
        })
        .collect();

    recurring.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));
    recurring
        .into_iter()
        .take(5)
        .filter_map(|(k, _, _)| canonical.remove(&k))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn extract_doc_highlights(
    docs_lower: &str,
    triage_workflows: &[String],
    cla_workflows: &[String],
    guardrails_scripts: &[String],
    require_dco: bool,
    workspace_scopes: &[String],
    has_contributing: bool,
    has_agents_md: bool,
    has_pr_template: bool,
) -> Vec<String> {
    let mut highlights = Vec::new();
    if docs_lower.contains("conventional commit") || docs_lower.contains("type(scope):") {
        highlights.push("Conventional PR title format (`type(scope): summary`) detected.".into());
    }
    if docs_lower.contains("single scope") || docs_lower.contains("one scope") {
        highlights.push("Single-scope PR title convention detected.".into());
    }
    if docs_lower.contains("fixes #")
        || docs_lower.contains("closes #")
        || docs_lower.contains("linked issue")
    {
        highlights.push("Linked closing issue reference (`Fixes #<number>`) mentioned.".into());
    }
    if require_dco {
        highlights.push("DCO sign-off (`Signed-off-by:` via `git commit -s`) detected.".into());
    }
    if !cla_workflows.is_empty() {
        highlights.push(format!(
            "CLA/DCO automation workflow(s): {}.",
            cla_workflows.join(", ")
        ));
    }
    if !workspace_scopes.is_empty() {
        let preview: Vec<&str> = workspace_scopes
            .iter()
            .take(6)
            .map(String::as_str)
            .collect();
        highlights.push(format!(
            "Workspace package scopes detected: {}{}.",
            preview.join(", "),
            if workspace_scopes.len() > 6 {
                ", ..."
            } else {
                ""
            }
        ));
    }
    if docs_lower.contains("ai-generated")
        || docs_lower.contains("ai slop")
        || docs_lower.contains("keep it brief")
    {
        highlights.push("Strict anti-slop / concise PR prose expectation detected.".into());
    }
    if docs_lower.contains("design approval") || docs_lower.contains("design review") {
        highlights.push("New features require design discussion/approval before PR.".into());
    }
    if docs_lower.contains("do not add `.changeset`")
        || docs_lower.contains("does not use changesets")
    {
        highlights.push("Do not add `.changeset` files.".into());
    }
    if !guardrails_scripts.is_empty() {
        highlights.push(format!(
            "Repository includes guardrail script(s): {}.",
            guardrails_scripts.join(", ")
        ));
    }
    if !triage_workflows.is_empty() {
        highlights.push(format!(
            "Automated PR triage/standards workflow(s): {}.",
            triage_workflows.join(", ")
        ));
    }
    if highlights.is_empty() {
        let mut found_docs = Vec::new();
        if has_contributing {
            found_docs.push("CONTRIBUTING.md");
        }
        if has_agents_md {
            found_docs.push("AGENTS.md/CLAUDE.md");
        }
        if has_pr_template {
            found_docs.push("PR template");
        }
        if found_docs.is_empty() {
            highlights.push(
                "No explicit contributor contract docs found; rely on recent merged PR conventions."
                    .into(),
            );
        } else {
            highlights.push(format!(
                "Found {} (no strict automated PR-gate rules detected); read repo docs and match recent merged PR conventions.",
                found_docs.join(", ")
            ));
        }
    }
    highlights
}

fn workflow_has_token(name: &str, token: &str) -> bool {
    let stem = name
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(name)
        .to_ascii_lowercase();
    stem.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| part == token)
}

fn is_cla_or_dco_workflow(name: &str) -> bool {
    workflow_has_token(name, "cla")
        || workflow_has_token(name, "easycla")
        || workflow_has_token(name, "dco")
}

fn detect_workspace_scopes(
    client: &GitHubClient,
    owner: &str,
    repo: &str,
    root_entries: &[String],
    git_ref: &str,
) -> Vec<String> {
    let mut raw_patterns: Vec<String> = Vec::new();

    if let Ok(Some(cargo_toml)) =
        fetch_exact_case(client, owner, repo, "", root_entries, "cargo.toml", git_ref)
        && let Ok(val) = toml::from_str::<toml::Value>(&cargo_toml)
        && let Some(members) = val
            .get("workspace")
            .and_then(|w| w.get("members"))
            .and_then(toml::Value::as_array)
    {
        for item in members {
            if let Some(s) = item.as_str() {
                raw_patterns.push(s.to_string());
            }
        }
    }

    if let Ok(Some(pkg_json)) = fetch_exact_case(
        client,
        owner,
        repo,
        "",
        root_entries,
        "package.json",
        git_ref,
    ) && let Ok(val) = serde_json::from_str::<Value>(&pkg_json)
    {
        let arr = val.get("workspaces").and_then(|w| {
            w.as_array()
                .or_else(|| w.get("packages").and_then(Value::as_array))
        });
        if let Some(items) = arr {
            for item in items {
                if let Some(s) = item.as_str() {
                    raw_patterns.push(s.to_string());
                }
            }
        }
    }

    let mut scopes = BTreeSet::new();
    let mut glob_lookups = 0usize;
    for raw in raw_patterns {
        let mut pat = raw.trim();
        while let Some(rest) = pat.strip_prefix("./") {
            pat = rest;
        }
        let pat = pat.trim_matches('/');
        if pat.is_empty()
            || pat.starts_with('!')
            || pat == "."
            || pat.split('/').any(|seg| seg == "." || seg == "..")
        {
            continue;
        }
        if let Some(dir_prefix) = pat.strip_suffix("/*")
            && !dir_prefix.contains('*')
            && !dir_prefix.is_empty()
            && glob_lookups < 2
        {
            glob_lookups += 1;
            if let Ok(names) = client.list_subdir_names(owner, repo, dir_prefix, Some(git_ref)) {
                for n in names {
                    let clean = sanitize_inline(&n).text;
                    if !clean.is_empty() && !clean.starts_with('.') {
                        scopes.insert(clean);
                    }
                }
            }
            continue;
        }
        if pat.contains('*') {
            continue;
        }
        if let Some(leaf) = pat.rsplit('/').next() {
            let clean = sanitize_inline(leaf).text;
            if !clean.is_empty() && !clean.starts_with('.') {
                scopes.insert(clean);
            }
        }
    }

    scopes.into_iter().take(24).collect()
}

fn tree_entry_names(tree: Option<&Value>) -> Vec<String> {
    tree.and_then(|t| t.get("entries"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("name").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn fetch_exact_case(
    client: &GitHubClient,
    owner: &str,
    repo: &str,
    dir: &str,
    entries: &[String],
    target_lower: &str,
    git_ref: &str,
) -> Result<Option<String>, AppError> {
    let Some(actual) = entries
        .iter()
        .find(|n| n.eq_ignore_ascii_case(target_lower))
    else {
        return Ok(None);
    };
    let path = if dir.is_empty() {
        actual.clone()
    } else {
        format!("{dir}/{actual}")
    };
    client.fetch_file_text(owner, repo, &path, Some(git_ref))
}

fn median_u64(values: &mut [u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some(values[mid - 1].midpoint(values[mid]))
    }
}
