//! Terminal table, Markdown, versioned JSON, SARIF 2.1.0, and GitHub annotation formatters.

use serde_json::{Value, json};

use crate::brand::{APP_NAME, APP_VERSION, schema_id};
use crate::brief::BriefOutput;
use crate::contract::RepoContract;
use crate::doctor::DoctorReport;
use crate::error::AppError;
use crate::health::{HealthWarning, RepoHealth};
use crate::ledger::{LedgerEntry, LedgerStats, LedgerSyncReport, Stage};
use crate::preflight::{PreflightReport, Severity};
use crate::scout::IssueOpportunity;
use crate::target::TargetRepo;
use crate::time::{format_unix_rfc3339, now_unix_secs};

fn trunc(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let head: String = text.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{head}...")
    }
}

fn to_pretty_json(val: &Value) -> Result<String, AppError> {
    serde_json::to_string_pretty(val)
        .map_err(|e| AppError::Io(format!("Couldn't serialize JSON output: {e}")))
}

// --- targets ---

pub fn format_targets_table(targets: &[TargetRepo]) -> String {
    if targets.is_empty() {
        return "No matching targets.".into();
    }
    let mut lines = vec![
        format!(
            "{:<4} {:<12} {:<26} {:<18} FOCUS",
            "TIER", "GROUP", "REPO", "LANGS"
        ),
        "-".repeat(102),
    ];
    for t in targets {
        let langs = if t.languages.is_empty() {
            "-".to_string()
        } else {
            t.languages.join(",")
        };
        lines.push(format!(
            "T{:<3} {:<12} {:<26} {:<18} {}",
            t.tier,
            trunc(&t.org_group, 12),
            trunc(&t.repo, 26),
            trunc(&langs, 18),
            trunc(&t.focus, 50),
        ));
    }
    lines.join("\n")
}

pub fn format_targets_markdown(source: &str, targets: &[TargetRepo]) -> String {
    let mut lines = vec![
        "# Target Repositories".into(),
        String::new(),
        format!("_Source: `{source}` | Count: {}_", targets.len()),
        String::new(),
        "| Tier | Group | Repo | Languages | Focus |".into(),
        "|---:|---|---|---|---|".into(),
    ];
    for t in targets {
        let langs = if t.languages.is_empty() {
            "-".into()
        } else {
            t.languages.join(", ")
        };
        let focus = t.focus.replace('|', "\\|");
        lines.push(format!(
            "| T{} | `{}` | [{}](https://github.com/{}) | {} | {} |",
            t.tier, t.org_group, t.repo, t.repo, langs, focus
        ));
    }
    lines.join("\n")
}

pub fn format_targets_json(source: &str, targets: &[TargetRepo]) -> Result<String, AppError> {
    to_pretty_json(&json!({
        "schema": schema_id("targets"),
        "source": source,
        "count": targets.len(),
        "targets": targets,
    }))
}

// --- health ---

pub fn format_health_table(items: &[RepoHealth], explain: bool) -> String {
    if items.is_empty() {
        return "No health results.".into();
    }
    let mut lines = vec![
        format!(
            "{:<6} {:<9} {:<24} {:>7} {:>8} {:>7} {:>7} {:<7} SIGNALS",
            "SCORE", "VERDICT", "REPO", "STARS", "EXT/MRG", "OPEN_PR", "MED_HR", "BRANCH"
        ),
        "-".repeat(118),
    ];
    for h in items {
        let ext = format!("{}/{}", h.external_merged_count, h.recent_merged_count);
        let med_hr = h
            .median_merge_hours
            .map(|m| format!("{m:.0}h"))
            .unwrap_or_else(|| "-".into());
        let sig = h
            .notes
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        lines.push(format!(
            "{:<6} {:<9} {:<24} {:>7} {:>8} {:>7} {:>7} {:<7} {}",
            h.receptiveness_score,
            h.verdict,
            trunc(&h.repo, 24),
            h.stars,
            ext,
            h.open_prs,
            med_hr,
            trunc(&h.default_branch, 7),
            trunc(&sig, 42),
        ));
        if explain {
            for b in &h.breakdown {
                let sign = if b.delta >= 0 { "+" } else { "" };
                lines.push(format!(
                    "       {sign}{:<3} {:<16} {}",
                    b.delta, b.factor, b.reason
                ));
            }
        }
    }
    lines.join("\n")
}

pub fn format_health_markdown(items: &[RepoHealth], explain: bool) -> String {
    let now = format_unix_rfc3339(now_unix_secs());
    let mut lines = vec![
        "# Repository Health & External Contributor Receptiveness".into(),
        String::new(),
        format!("_Generated: {now}_"),
        String::new(),
        "| Score | Verdict | Repo | Stars | Lang | Branch | Ext Merged | Open PRs | Med Merge | Med Lines | Signals |".into(),
        "|---:|:---:|---|---:|---|---|---:|---:|---:|---:|---|".into(),
    ];
    for h in items {
        let ext = format!("{}/{}", h.external_merged_count, h.recent_merged_count);
        let med_hr = h
            .median_merge_hours
            .map(|m| format!("{m:.0}h"))
            .unwrap_or_else(|| "-".into());
        let med_ln = h
            .median_pr_lines
            .map(|l| l.to_string())
            .unwrap_or_else(|| "-".into());
        let sig = h.notes.join("; ").replace('|', "\\|");
        lines.push(format!(
            "| **{}** | `{}` | [{}](https://github.com/{}) | {} | {} | `{}` | {} | {} | {} | {} | {} |",
            h.receptiveness_score,
            h.verdict,
            h.repo,
            h.repo,
            h.stars,
            h.language,
            h.default_branch,
            ext,
            h.open_prs,
            med_hr,
            med_ln,
            sig
        ));
    }
    if explain {
        lines.push(String::new());
        lines.push("## Score Breakdown".into());
        for h in items {
            lines.push(String::new());
            lines.push(format!(
                "### {} ({} - {})",
                h.repo, h.receptiveness_score, h.verdict
            ));
            for b in &h.breakdown {
                let sign = if b.delta >= 0 { "+" } else { "" };
                lines.push(format!(
                    "- `{sign}{}` **{}**: {}",
                    b.delta, b.factor, b.reason
                ));
            }
        }
    }
    lines.join("\n")
}

pub fn format_health_json(
    items: &[RepoHealth],
    warnings: &[HealthWarning],
) -> Result<String, AppError> {
    to_pretty_json(&json!({
        "schema": schema_id("health"),
        "count": items.len(),
        "results": items,
        "warnings": warnings,
    }))
}

// --- scout ---

pub fn format_scout_table(opps: &[IssueOpportunity], explain: bool) -> String {
    if opps.is_empty() {
        return "No matching open issue opportunities found above threshold.".into();
    }
    let mut lines = vec![
        format!(
            "{:<5} {:<24} {:<7} {:<50} REASONS",
            "SCORE", "REPO", "ISSUE", "TITLE"
        ),
        "-".repeat(122),
    ];
    for o in opps {
        let mut reasons = o
            .reasons
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if let Some(w) = o.warnings.first() {
            if !reasons.is_empty() {
                reasons.push_str(" | ");
            }
            reasons.push_str("WARN: ");
            reasons.push_str(w);
        }
        lines.push(format!(
            "{:<5} {:<24} #{:<6} {:<50} {}",
            o.score,
            trunc(&o.repo, 24),
            o.number,
            trunc(&o.title, 50),
            trunc(&reasons, 36),
        ));
        if explain {
            for b in &o.breakdown {
                let sign = if b.delta >= 0 { "+" } else { "" };
                lines.push(format!(
                    "      {sign}{:<3} {:<16} {}",
                    b.delta, b.factor, b.reason
                ));
            }
        }
    }
    lines.join("\n")
}

pub fn format_scout_markdown(opps: &[IssueOpportunity], explain: bool) -> String {
    let now = format_unix_rfc3339(now_unix_secs());
    let mut lines = vec![
        "# Scouted Open-Source Opportunities".into(),
        String::new(),
        format!("_Generated: {now} | Candidates: {}_", opps.len()),
        String::new(),
        "| Score | Repo | Issue | Labels | Why It Stands Out | Warnings |".into(),
        "|---:|---|---|---|---|---|".into(),
    ];
    for o in opps {
        let labels = if o.labels.is_empty() {
            "-".into()
        } else {
            o.labels
                .iter()
                .take(4)
                .map(|l| format!("`{l}`"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let why = if o.reasons.is_empty() {
            "-".into()
        } else {
            o.reasons.join("; ").replace('|', "\\|")
        };
        let warn = if o.warnings.is_empty() {
            "-".into()
        } else {
            o.warnings.join("; ").replace('|', "\\|")
        };
        let safe_title = o.title.replace('|', "\\|");
        lines.push(format!(
            "| **{}** | `{}` | [#{}: {}]({}) | {} | {} | {} |",
            o.score, o.repo, o.number, safe_title, o.url, labels, why, warn
        ));
    }
    if explain {
        lines.push(String::new());
        lines.push("## Score Breakdown".into());
        for o in opps {
            lines.push(String::new());
            lines.push(format!("### {}#{} (score {})", o.repo, o.number, o.score));
            for b in &o.breakdown {
                let sign = if b.delta >= 0 { "+" } else { "" };
                lines.push(format!(
                    "- `{sign}{}` **{}**: {}",
                    b.delta, b.factor, b.reason
                ));
            }
        }
    }
    lines.join("\n")
}

pub fn format_scout_json(
    platform: &str,
    opps: &[IssueOpportunity],
    warnings: &[HealthWarning],
) -> Result<String, AppError> {
    to_pretty_json(&json!({
        "schema": schema_id("scout"),
        "platform": platform,
        "count": opps.len(),
        "opportunities": opps,
        "warnings": warnings,
    }))
}

// --- rules ---

pub fn format_rules_text(c: &RepoContract) -> String {
    let mut lines = vec![
        format!("Repository Contract: {}", c.repo),
        "-".repeat(60),
        format!("Base branch:          {}", c.base_branch),
        format!(
            "Conventional titles:  {} ({:.0}% of {} merged PRs)",
            if c.conventional_titles { "yes" } else { "no" },
            c.conventional_title_ratio * 100.0,
            c.sources.sampled_merged_prs
        ),
        format!(
            "Single-scope titles:  {}",
            if c.single_scope { "yes" } else { "no" }
        ),
        format!(
            "Linked issue req:     {}",
            if c.require_linked_issue {
                "yes"
            } else {
                "optional"
            }
        ),
        format!(
            "DCO sign-off:         {}",
            if c.require_dco { "yes" } else { "optional" }
        ),
        format!(
            "Changesets allowed:   {}",
            if c.allow_changesets { "yes" } else { "no" }
        ),
        format!(
            "Median PR size:       {} lines / {} files",
            c.median_diff_lines
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into()),
            c.median_changed_files
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into()),
        ),
    ];

    if !c.recurring_headings.is_empty() {
        lines.push(format!(
            "Recurring headings:   {}",
            c.recurring_headings.join(", ")
        ));
    }
    if !c.workspace_scopes.is_empty() {
        lines.push(format!(
            "Workspace scopes:     {}",
            c.workspace_scopes.join(", ")
        ));
    }
    if !c.guardrails_scripts.is_empty() {
        lines.push(format!(
            "Guardrails scripts:   {}",
            c.guardrails_scripts.join(", ")
        ));
    }
    if !c.forbid_terms.is_empty() {
        lines.push(format!(
            "Forbidden terms:      {}",
            c.forbid_terms.join(", ")
        ));
    }
    if !c.sources.triage_workflows.is_empty() {
        lines.push(format!(
            "Triage workflows:     {}",
            c.sources.triage_workflows.join(", ")
        ));
    }
    if !c.sources.cla_workflows.is_empty() {
        lines.push(format!(
            "CLA/DCO workflows:    {}",
            c.sources.cla_workflows.join(", ")
        ));
    }
    if !c.rule_overrides.is_empty() {
        let pairs: Vec<String> = c
            .rule_overrides
            .iter()
            .map(|(k, v)| format!("{k}={}", v.as_str()))
            .collect();
        lines.push(format!("Rule overrides:       {}", pairs.join(", ")));
    }

    lines.push(String::new());
    lines.push("Highlights:".into());
    for h in &c.highlights {
        lines.push(format!("  - {h}"));
    }
    lines.join("\n")
}

pub fn format_rules_json(c: &RepoContract) -> Result<String, AppError> {
    let val = serde_json::to_value(c)
        .map_err(|e| AppError::Io(format!("Couldn't serialize rules JSON: {e}")))?;
    to_pretty_json(&val)
}

// --- brief ---

pub fn format_brief_text(out: &BriefOutput) -> String {
    let mut lines = vec![
        format!("Brief:    {}", out.brief_path),
        format!(
            "PR draft: {}{}",
            out.pr_draft_path,
            if out.pr_draft_created {
                ""
            } else {
                " (kept existing)"
            }
        ),
        format!("Contract: {}", out.contract_path),
    ];
    if out.stripped_invisible_chars > 0 {
        lines.push(format!(
            "Sanitized {} invisible/bidi control character(s) from external GitHub content.",
            out.stripped_invisible_chars
        ));
    }
    lines.join("\n")
}

pub fn format_brief_json(out: &BriefOutput) -> Result<String, AppError> {
    let val = serde_json::to_value(out)
        .map_err(|e| AppError::Io(format!("Couldn't serialize brief JSON: {e}")))?;
    to_pretty_json(&val)
}

// --- preflight ---

pub fn format_preflight_table(report: &PreflightReport, only_failures: bool) -> String {
    let mut lines = vec![format!(
        "=== {} PREFLIGHT ===",
        APP_NAME.to_ascii_uppercase()
    )];
    if let Some(ref pr) = report.target_pr {
        lines.push(format!("PR: {pr}"));
    }
    if let Some(ref base) = report.base_ref {
        lines.push(format!(
            "Base: {base} | Contract: {}",
            report.contract_source
        ));
    }

    let visible: Vec<&crate::preflight::PreflightFinding> = report
        .findings
        .iter()
        .filter(|f| !only_failures || f.severity != Severity::Pass)
        .collect();

    if !visible.is_empty() {
        lines.push(String::new());
        for f in visible {
            lines.push(format!(
                "[{:<4}] {}: {}",
                f.severity.as_tag(),
                f.check,
                f.message
            ));
            for d in &f.details {
                lines.push(format!("       - {d}"));
            }
        }
    }
    lines.push(String::new());
    let summary = if report.passed {
        "READY"
    } else if report.strict && report.counts.fail == 0 {
        "BLOCKED (--strict treats WARN as failure)"
    } else {
        "BLOCKED (fix FAIL items before pushing)"
    };
    lines.push(format!(
        "Result: {summary} | PASS={} WARN={} FAIL={}",
        report.counts.pass, report.counts.warn, report.counts.fail
    ));
    lines.join("\n")
}

pub fn format_preflight_markdown(report: &PreflightReport, only_failures: bool) -> String {
    let mut lines = vec![format!("## Preflight Result: `{}`", report.status)];
    let visible: Vec<&crate::preflight::PreflightFinding> = report
        .findings
        .iter()
        .filter(|f| !only_failures || f.severity != Severity::Pass)
        .collect();

    if !visible.is_empty() {
        lines.push(String::new());
        lines.push("| Status | Check | Message |".into());
        lines.push("|:---:|---|---|".into());
        for f in visible {
            let msg = f.message.replace('|', "\\|");
            lines.push(format!(
                "| `{}` | `{}` | {} |",
                f.severity.as_tag(),
                f.check,
                msg
            ));
        }
    }
    lines.push(String::new());
    lines.push(format!(
        "PASS={} | WARN={} | FAIL={}",
        report.counts.pass, report.counts.warn, report.counts.fail
    ));
    lines.join("\n")
}

pub fn format_preflight_json(
    report: &PreflightReport,
    only_failures: bool,
) -> Result<String, AppError> {
    let mut val = serde_json::to_value(report)
        .map_err(|e| AppError::Io(format!("Couldn't serialize preflight JSON: {e}")))?;
    if only_failures && let Some(findings) = val.get_mut("findings").and_then(Value::as_array_mut) {
        findings.retain(|f| f.get("severity").and_then(Value::as_str) != Some("PASS"));
    }
    to_pretty_json(&val)
}

pub fn format_preflight_sarif(report: &PreflightReport) -> Result<String, AppError> {
    let mut seen_rules = std::collections::BTreeSet::new();
    let mut rules = Vec::new();
    let mut results = Vec::new();

    let fallback_uri = report
        .primary_file
        .as_deref()
        .and_then(normalize_sarif_uri)
        .or_else(|| {
            if report
                .contract_source
                .ends_with(".github/contributoor.toml")
            {
                Some(".github/contributoor.toml".to_string())
            } else if report.contract_source.ends_with(".contributoor.toml") {
                Some(".contributoor.toml".to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "README.md".to_string());

    for f in &report.findings {
        if f.severity == Severity::Pass {
            continue;
        }
        if seen_rules.insert(f.check.clone()) {
            rules.push(json!({
                "id": f.check,
                "name": f.check,
                "shortDescription": { "text": f.check },
            }));
        }
        let level = match f.severity {
            Severity::Fail => "error",
            Severity::Warn => "warning",
            Severity::Pass => "note",
        };
        let full_text = if f.details.is_empty() {
            f.message.clone()
        } else {
            format!("{} ({})", f.message, f.details.join("; "))
        };
        let uri = report
            .check_locations
            .get(&f.check)
            .and_then(|raw| normalize_sarif_uri(raw))
            .unwrap_or_else(|| fallback_uri.clone());
        results.push(json!({
            "ruleId": f.check,
            "level": level,
            "message": { "text": full_text },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri },
                    "region": { "startLine": 1 }
                }
            }],
        }));
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": APP_NAME,
                    "version": APP_VERSION,
                    "rules": rules,
                }
            },
            "results": results,
        }]
    });
    to_pretty_json(&sarif)
}

fn normalize_sarif_uri(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "<unprintable-path>" {
        return None;
    }
    let norm = trimmed.replace('\\', "/");
    let mut s = norm.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s = s.trim_start_matches('/');
    if s.is_empty() || s.chars().any(|c| c.is_control()) {
        return None;
    }
    // Reject Windows drive prefixes (`C:...`) and relative traversal segments.
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return None;
    }
    let mut segs = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        // RFC 3986 path-noscheme segment-nz-nc allowlist (encoding `:` as `%3A`
        // guarantees segment 0 can never be misinterpreted as a URI scheme, and
        // percent-encoding `[`, `]`, `"`, spaces, and UTF-8 bytes ensures valid URIs).
        let mut encoded = String::with_capacity(seg.len());
        for b in seg.bytes() {
            if b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b'@'
                )
            {
                encoded.push(b as char);
            } else {
                encoded.push_str(&format!("%{b:02X}"));
            }
        }
        segs.push(encoded);
    }
    if segs.is_empty() {
        return None;
    }
    Some(segs.join("/"))
}

pub fn format_preflight_github(report: &PreflightReport) -> String {
    let mut lines = Vec::new();
    for f in &report.findings {
        let level = match f.severity {
            Severity::Fail => "error",
            Severity::Warn => "warning",
            Severity::Pass => continue,
        };
        let body = if f.details.is_empty() {
            f.message.clone()
        } else {
            format!("{} | {}", f.message, f.details.join("; "))
        };
        lines.push(format!(
            "::{level} title={}::{}",
            escape_gh_prop(&f.check),
            escape_gh_data(&body)
        ));
    }
    if lines.is_empty() {
        lines.push(format!(
            "::notice title={APP_NAME}::Preflight READY (PASS={} WARN={} FAIL={})",
            report.counts.pass, report.counts.warn, report.counts.fail
        ));
    }
    lines.join("\n")
}

fn escape_gh_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn escape_gh_prop(s: &str) -> String {
    escape_gh_data(s).replace(':', "%3A").replace(',', "%2C")
}

// --- ledger ---

pub fn format_ledger_table(items: &[LedgerEntry]) -> String {
    if items.is_empty() {
        return format!(
            "Contribution ledger is empty. Run `{APP_NAME} ledger add <owner/repo> <title>` to track work."
        );
    }
    let mut lines = vec![
        format!("{:<17} {:<32} {:<12} TITLE", "STAGE", "ID", "UPDATED"),
        "-".repeat(104),
    ];
    for item in items {
        let updated: String = item.updated_at.chars().take(10).collect();
        lines.push(format!(
            "{:<17} {:<32} {:<12} {}",
            item.stage.as_str(),
            trunc(&item.id, 32),
            updated,
            trunc(&item.title, 44),
        ));
    }
    lines.join("\n")
}

pub fn format_ledger_json(items: &[LedgerEntry]) -> Result<String, AppError> {
    to_pretty_json(&json!({
        "schema": schema_id("ledger"),
        "count": items.len(),
        "items": items,
    }))
}

pub fn format_ledger_entry_json(entry: &LedgerEntry) -> Result<String, AppError> {
    to_pretty_json(&json!({
        "schema": schema_id("ledger"),
        "entry": entry,
    }))
}

pub fn format_ledger_stats_table(stats: &LedgerStats) -> String {
    let mut lines = vec![format!("Total tracked contributions: {}", stats.total)];
    for stage in Stage::ALL {
        if let Some(count) = stats.by_stage.get(stage.as_str()) {
            lines.push(format!("  {:<18} {count}", stage.as_str()));
        }
    }
    lines.join("\n")
}

pub fn format_ledger_stats_json(stats: &LedgerStats) -> Result<String, AppError> {
    to_pretty_json(&json!({
        "schema": schema_id("ledger"),
        "stats": stats,
    }))
}

pub fn format_ledger_sync_table(report: &LedgerSyncReport) -> String {
    let mode = if report.dry_run { " (dry-run)" } else { "" };
    let mut lines = vec![format!(
        "Ledger sync{mode}: checked={} updated={} skipped={}",
        report.checked, report.updated, report.skipped
    )];
    if !report.changes.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "{:<30} {:<8} {:<16} {:<16} STATUS",
            "ID", "REMOTE", "PREVIOUS", "NEW"
        ));
        lines.push("-".repeat(88));
        for c in &report.changes {
            let status = if c.changed {
                if report.dry_run {
                    "would update"
                } else {
                    "updated"
                }
            } else {
                "unchanged"
            };
            lines.push(format!(
                "{:<30} {:<8} {:<16} {:<16} {}",
                trunc(&c.id, 30),
                c.remote_state,
                c.previous_stage.as_str(),
                c.new_stage.as_str(),
                status,
            ));
        }
    }
    lines.join("\n")
}

pub fn format_ledger_sync_json(report: &LedgerSyncReport) -> Result<String, AppError> {
    let val = serde_json::to_value(report)
        .map_err(|e| AppError::Io(format!("Couldn't serialize ledger sync JSON: {e}")))?;
    to_pretty_json(&val)
}

// --- doctor ---

pub fn format_doctor_text(report: &DoctorReport) -> String {
    let mut lines = vec![
        format!(
            "=== {} DOCTOR (v{}) ===",
            APP_NAME.to_ascii_uppercase(),
            report.version
        ),
        String::new(),
    ];
    for c in &report.checks {
        lines.push(format!(
            "[{:<4}] {}: {}",
            c.status.as_tag(),
            c.check,
            c.message
        ));
        for d in &c.details {
            lines.push(format!("       - {d}"));
        }
    }
    lines.push(String::new());
    lines.push(format!(
        "Result: {} (transport={})",
        if report.ok { "OK" } else { "ISSUES FOUND" },
        report.transport_effective
    ));
    lines.join("\n")
}

pub fn format_doctor_json(report: &DoctorReport) -> Result<String, AppError> {
    let val = serde_json::to_value(report)
        .map_err(|e| AppError::Io(format!("Couldn't serialize doctor JSON: {e}")))?;
    to_pretty_json(&val)
}
