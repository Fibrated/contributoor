//! Repository receptiveness scoring across one or more target repos.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::contract::conventional_title_re;
use crate::error::AppError;
use crate::github::{GitHubClient, GitHubTransport};
use crate::parallel::map_bounded;
use crate::sanitize::sanitize_inline;
use crate::target::TargetRepo;
use crate::time::{days_since, hours_between, now_unix_secs};

const HEALTH_QUERY: &str = r#"
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    nameWithOwner
    stargazerCount
    isArchived
    pushedAt
    defaultBranchRef {
      name
    }
    primaryLanguage {
      name
    }
    openIssues: issues(states: OPEN) {
      totalCount
    }
    openPRs: pullRequests(states: OPEN) {
      totalCount
    }
    mergedPRs: pullRequests(states: MERGED, first: 30, orderBy: {field: UPDATED_AT, direction: DESC}) {
      nodes {
        number
        title
        authorAssociation
        createdAt
        mergedAt
        additions
        deletions
        author {
          login
          __typename
        }
      }
    }
    rootTree: object(expression: "HEAD:") {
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
  }
}
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreFactor {
    pub factor: String,
    pub delta: i32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoHealth {
    pub repo: String,
    pub tier: u8,
    pub org_group: String,
    pub stars: u64,
    pub language: String,
    pub default_branch: String,
    pub pushed_at: String,
    pub is_archived: bool,
    pub open_issues: u64,
    pub open_prs: u64,
    pub recent_merged_count: usize,
    pub external_merged_count: usize,
    pub external_merge_ratio: f64,
    pub median_merge_hours: Option<f64>,
    pub median_pr_lines: Option<u64>,
    pub conventional_title_ratio: f64,
    pub has_contributing: bool,
    pub has_agents_md: bool,
    pub has_pr_template: bool,
    pub triage_workflows: Vec<String>,
    pub receptiveness_score: u32,
    pub verdict: String,
    pub notes: Vec<String>,
    pub breakdown: Vec<ScoreFactor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthWarning {
    pub repo: String,
    pub error: String,
}

pub fn analyze_targets_parallel(
    client: &GitHubClient,
    targets: &[TargetRepo],
    max_workers: usize,
) -> (Vec<RepoHealth>, Vec<HealthWarning>) {
    let now_unix = now_unix_secs();
    let results = map_bounded(targets, max_workers, |target| {
        analyze_repo_health(client, target, now_unix)
    });

    let mut health_items = Vec::new();
    let mut warnings = Vec::new();
    for (target, res) in targets.iter().zip(results) {
        match res {
            Ok(h) => health_items.push(h),
            Err(e) => warnings.push(HealthWarning {
                repo: target.repo.clone(),
                error: sanitize_inline(&e.to_string()).text,
            }),
        }
    }

    health_items.sort_by(|a, b| {
        b.receptiveness_score
            .cmp(&a.receptiveness_score)
            .then_with(|| b.external_merged_count.cmp(&a.external_merged_count))
            .then_with(|| a.open_prs.cmp(&b.open_prs))
    });

    (health_items, warnings)
}

pub fn analyze_repo_health(
    client: &GitHubClient,
    target: &TargetRepo,
    now_unix: i64,
) -> Result<RepoHealth, AppError> {
    let spec = target.spec()?;
    let raw = client.graphql_query(
        HEALTH_QUERY,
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

    let merged_nodes = repo
        .get("mergedPRs")
        .and_then(|m| m.get("nodes"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let human_merged: Vec<&Value> = merged_nodes
        .iter()
        .filter(|pr| {
            !pr.is_null()
                && pr
                    .get("author")
                    .and_then(|a| a.get("__typename"))
                    .and_then(Value::as_str)
                    != Some("Bot")
                && !pr
                    .get("author")
                    .and_then(|a| a.get("login"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .ends_with("[bot]")
        })
        .collect();

    let ext_count = human_merged
        .iter()
        .filter(|pr| {
            matches!(
                pr.get("authorAssociation").and_then(Value::as_str),
                Some("CONTRIBUTOR" | "FIRST_TIME_CONTRIBUTOR" | "NONE")
            )
        })
        .count();

    let mut merge_hours = Vec::new();
    let mut pr_lines = Vec::new();
    let mut conv_hits = 0usize;

    for pr in &human_merged {
        if let (Some(c), Some(m)) = (
            pr.get("createdAt").and_then(Value::as_str),
            pr.get("mergedAt").and_then(Value::as_str),
        ) && let Some(hrs) = hours_between(c, m)
        {
            merge_hours.push(hrs);
        }
        let adds = pr.get("additions").and_then(Value::as_u64).unwrap_or(0);
        let dels = pr.get("deletions").and_then(Value::as_u64).unwrap_or(0);
        pr_lines.push(adds.saturating_add(dels));
        let title = pr.get("title").and_then(Value::as_str).unwrap_or("").trim();
        if conventional_title_re().is_match(title) {
            conv_hits += 1;
        }
    }

    let median_merge_hours = median_f64(&mut merge_hours).map(|h| (h * 10.0).round() / 10.0);
    let median_pr_lines = median_u64(&mut pr_lines);
    let recent_count = human_merged.len();
    let ext_ratio = if recent_count > 0 {
        (ext_count as f64 / recent_count as f64 * 100.0).round() / 100.0
    } else {
        0.0
    };
    let conv_ratio = if recent_count > 0 {
        (conv_hits as f64 / recent_count as f64 * 100.0).round() / 100.0
    } else {
        0.0
    };

    let root_names = lowercase_tree_names(repo.get("rootTree"));
    let gh_names = lowercase_tree_names(repo.get("githubTree"));
    let wf_names = raw_tree_names(repo.get("workflowsTree"));

    let has_contributing =
        root_names.contains("contributing.md") || gh_names.contains("contributing.md");
    let has_agents_md = root_names.contains("agents.md") || root_names.contains("claude.md");
    let has_pr_template = gh_names.iter().any(|n| n.contains("pull_request_template"));

    let mut triage_workflows: Vec<String> = wf_names
        .into_iter()
        .filter(|w| {
            let l = w.to_ascii_lowercase();
            l.contains("triage")
                || l.contains("slop")
                || l.contains("standard")
                || l.contains("guardrail")
                || l.contains("contributor")
        })
        .map(|w| sanitize_inline(&w).text)
        .collect();
    triage_workflows.sort();

    let is_archived = repo
        .get("isArchived")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let open_issues = repo
        .get("openIssues")
        .and_then(|o| o.get("totalCount"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let open_prs = repo
        .get("openPRs")
        .and_then(|o| o.get("totalCount"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let pushed_at = repo
        .get("pushedAt")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let days_idle = days_since(&pushed_at, now_unix).unwrap_or(999);

    let mut score: i32 = 0;
    let mut notes = Vec::new();
    let mut breakdown = Vec::new();

    // 1. Maintenance pulse (0-20)
    if is_archived {
        notes.push("Archived repository".into());
        breakdown.push(ScoreFactor {
            factor: "activity".into(),
            delta: 0,
            reason: "repository is archived".into(),
        });
    } else if days_idle <= 7 {
        score += 20;
        breakdown.push(ScoreFactor {
            factor: "activity".into(),
            delta: 20,
            reason: format!("pushed {days_idle}d ago"),
        });
    } else if days_idle <= 30 {
        score += 10;
        breakdown.push(ScoreFactor {
            factor: "activity".into(),
            delta: 10,
            reason: format!("pushed {days_idle}d ago"),
        });
    } else {
        notes.push(format!("Quiet repo ({days_idle}d since push)"));
        breakdown.push(ScoreFactor {
            factor: "activity".into(),
            delta: 0,
            reason: format!("quiet ({days_idle}d since push)"),
        });
    }

    // 2. External merge pulse (0-30)
    let (ext_pts, ext_note) = if ext_count >= 10 {
        (
            30,
            format!("Strong external merges ({ext_count}/{recent_count})"),
        )
    } else if ext_count >= 4 {
        (
            22,
            format!("Active external merges ({ext_count}/{recent_count})"),
        )
    } else if ext_count >= 1 {
        (
            12,
            format!("Selective external merges ({ext_count}/{recent_count})"),
        )
    } else {
        (0, "Mostly core-team merges recently".into())
    };
    score += ext_pts;
    notes.push(ext_note.clone());
    breakdown.push(ScoreFactor {
        factor: "external-merges".into(),
        delta: ext_pts,
        reason: ext_note,
    });

    // 3. Open PR queue manageability (0-25)
    let (queue_pts, queue_reason, push_note) = if open_prs <= 25 {
        (25, format!("Clean PR queue ({open_prs} open)"), true)
    } else if open_prs <= 100 {
        (18, format!("Moderate PR queue ({open_prs} open)"), false)
    } else if open_prs <= 400 {
        (10, format!("Busy PR queue ({open_prs} open)"), true)
    } else {
        (
            4,
            format!("Crowded PR queue ({open_prs} open) - surgical fixes only"),
            true,
        )
    };
    score += queue_pts;
    if push_note {
        notes.push(queue_reason.clone());
    }
    breakdown.push(ScoreFactor {
        factor: "pr-queue".into(),
        delta: queue_pts,
        reason: queue_reason,
    });

    // 4. Merge speed (0-15)
    if let Some(med_h) = median_merge_hours {
        let speed_pts = if med_h <= 24.0 {
            15
        } else if med_h <= 96.0 {
            10
        } else if med_h <= 240.0 {
            5
        } else {
            0
        };
        score += speed_pts;
        breakdown.push(ScoreFactor {
            factor: "merge-speed".into(),
            delta: speed_pts,
            reason: format!("median merge time {med_h:.1}h"),
        });
    }

    // 5. Contributor docs (0-10)
    if has_contributing || has_agents_md {
        score += 10;
        breakdown.push(ScoreFactor {
            factor: "docs".into(),
            delta: 10,
            reason: "CONTRIBUTING.md or AGENTS.md present".into(),
        });
    } else {
        breakdown.push(ScoreFactor {
            factor: "docs".into(),
            delta: 0,
            reason: "no CONTRIBUTING.md or AGENTS.md found".into(),
        });
    }

    if !triage_workflows.is_empty() {
        let top: Vec<&str> = triage_workflows
            .iter()
            .take(3)
            .map(String::as_str)
            .collect();
        notes.push(format!("Automated PR gates: {}", top.join(", ")));
    }
    if conv_ratio >= 0.7 {
        notes.push("Uses conventional PR titles".into());
    }

    let final_score = score.clamp(0, 100) as u32;
    let verdict = if is_archived {
        "HARD"
    } else if final_score >= 75 {
        "PRIME"
    } else if final_score >= 55 {
        "GOOD"
    } else if final_score >= 35 {
        "SELECTIVE"
    } else {
        "HARD"
    }
    .to_string();

    let name_with_owner = repo
        .get("nameWithOwner")
        .and_then(Value::as_str)
        .map(|s| sanitize_inline(s).text)
        .unwrap_or_else(|| spec.full_name());

    Ok(RepoHealth {
        repo: name_with_owner,
        tier: target.tier,
        org_group: target.org_group.clone(),
        stars: repo
            .get("stargazerCount")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        language: sanitize_inline(
            repo.get("primaryLanguage")
                .and_then(|l| l.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("Unknown"),
        )
        .text,
        default_branch: sanitize_inline(
            repo.get("defaultBranchRef")
                .and_then(|b| b.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("main"),
        )
        .text,
        pushed_at: sanitize_inline(&pushed_at).text,
        is_archived,
        open_issues,
        open_prs,
        recent_merged_count: recent_count,
        external_merged_count: ext_count,
        external_merge_ratio: ext_ratio,
        median_merge_hours,
        median_pr_lines,
        conventional_title_ratio: conv_ratio,
        has_contributing,
        has_agents_md,
        has_pr_template,
        triage_workflows,
        receptiveness_score: final_score,
        verdict,
        notes,
        breakdown,
    })
}

fn raw_tree_names(tree: Option<&Value>) -> Vec<String> {
    tree.and_then(|t| t.get("entries"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("name").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn lowercase_tree_names(tree: Option<&Value>) -> BTreeSet<String> {
    raw_tree_names(tree)
        .into_iter()
        .map(|n| n.to_ascii_lowercase())
        .collect()
}

fn median_f64(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(|a, b| a.total_cmp(b));
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some((values[mid - 1] + values[mid]) / 2.0)
    }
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
