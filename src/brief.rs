//! Sanitized contribution brief generator (`BRIEF.md`, `PR_DRAFT.md`, `contract.json`).

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Value, json};

use crate::brand::{APP_NAME, DEFAULT_BRIEF_DIR, schema_id};
use crate::cache::atomic_write_file;
use crate::contract::synthesize_repo_contract;
use crate::error::AppError;
use crate::github::{GitHubClient, GitHubTransport};
use crate::sanitize::{fence_untrusted, sanitize_inline, strip_invisible};
use crate::target::TargetSpec;
use crate::time::{format_unix_rfc3339, now_unix_secs};

const ISSUE_DETAIL_QUERY: &str = r#"
query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    issue(number: $number) {
      number
      title
      url
      state
      createdAt
      updatedAt
      author {
        login
      }
      labels(first: 15) {
        nodes {
          name
        }
      }
      body
      comments(first: 25) {
        nodes {
          author {
            login
          }
          authorAssociation
          createdAt
          body
        }
      }
      timelineItems(itemTypes: [CROSS_REFERENCED_EVENT], first: 15) {
        nodes {
          ... on CrossReferencedEvent {
            source {
              __typename
              ... on PullRequest {
                number
                state
                title
                url
              }
            }
          }
        }
      }
    }
  }
}
"#;

#[derive(Debug, Clone, Serialize)]
pub struct BriefOutput {
    pub schema: String,
    pub repo: String,
    pub issue: Option<u64>,
    pub out_dir: String,
    pub brief_path: String,
    pub pr_draft_path: String,
    pub contract_path: String,
    pub pr_draft_created: bool,
    pub stripped_invisible_chars: usize,
}

pub fn generate_brief(
    client: &GitHubClient,
    spec: &TargetSpec,
    out_root: Option<&Path>,
    force_draft: bool,
) -> Result<BriefOutput, AppError> {
    let harvested = synthesize_repo_contract(client, spec)?;
    let contract = &harvested.contract;
    let mut stripped_total = 0usize;

    let now_str = format_unix_rfc3339(now_unix_secs());
    let heading_suffix = spec.issue.map(|n| format!(" #{n}")).unwrap_or_default();

    let clean_repo = sanitize_inline(&contract.repo);
    stripped_total += clean_repo.stripped_count;
    let clean_branch = sanitize_inline(&contract.base_branch);
    stripped_total += clean_branch.stripped_count;

    let mut lines = vec![
        format!("# Contribution Brief: {}{heading_suffix}", clean_repo.text),
        String::new(),
        format!("- **Generated:** {now_str}"),
        format!("- **Target Branch:** `{}`", clean_branch.text),
        format!(
            "- **Conventional PR Titles:** {} ({:.0}% of {} sampled merged PRs)",
            if contract.conventional_titles {
                "Yes"
            } else {
                "Mixed"
            },
            contract.conventional_title_ratio * 100.0,
            contract.sources.sampled_merged_prs
        ),
        format!(
            "- **Single-Scope Titles:** {}",
            if contract.single_scope { "Yes" } else { "No" }
        ),
        format!(
            "- **Linked Issue Required:** {}",
            if contract.require_linked_issue {
                "Yes"
            } else {
                "Optional"
            }
        ),
        format!(
            "- **DCO Sign-Off Required:** {}",
            if contract.require_dco {
                "Yes (`git commit -s`)"
            } else {
                "Optional"
            }
        ),
    ];

    if !contract.workspace_scopes.is_empty() {
        let formatted: Vec<String> = contract
            .workspace_scopes
            .iter()
            .take(12)
            .map(|w| {
                let s = sanitize_inline(w);
                stripped_total += s.stripped_count;
                format!("`{}`", s.text)
            })
            .collect();
        lines.push(format!("- **Workspace Scopes:** {}", formatted.join(", ")));
    }

    if !contract.recurring_headings.is_empty() {
        let formatted: Vec<String> = contract
            .recurring_headings
            .iter()
            .map(|h| {
                let s = sanitize_inline(h);
                stripped_total += s.stripped_count;
                format!("`## {}`", s.text)
            })
            .collect();
        lines.push(format!(
            "- **Recurring Merged PR Headings:** {}",
            formatted.join(", ")
        ));
    }
    if let Some(med) = contract.median_diff_lines {
        lines.push(format!("- **Median Merged PR Size:** ~{med} lines"));
    }
    if !contract.sources.triage_workflows.is_empty() {
        let formatted: Vec<String> = contract
            .sources
            .triage_workflows
            .iter()
            .map(|w| {
                let s = sanitize_inline(w);
                stripped_total += s.stripped_count;
                format!("`{}`", s.text)
            })
            .collect();
        lines.push(format!(
            "- **Triage / Gate Workflows:** {}",
            formatted.join(", ")
        ));
    }
    if !contract.forbid_terms.is_empty() {
        let formatted: Vec<String> = contract
            .forbid_terms
            .iter()
            .map(|t| {
                let s = sanitize_inline(t);
                stripped_total += s.stripped_count;
                format!("`{}`", s.text)
            })
            .collect();
        lines.push(format!("- **Forbidden Terms:** {}", formatted.join(", ")));
    }

    lines.push(String::new());
    lines.push("## Synthesized Repo Rules".into());
    lines.push(String::new());
    for h in &contract.highlights {
        let s = sanitize_inline(h);
        stripped_total += s.stripped_count;
        lines.push(format!("- {}", s.text));
    }

    if let Some(issue_num) = spec.issue {
        let issue_raw = client.graphql_query(
            ISSUE_DETAIL_QUERY,
            &json!({ "owner": spec.owner, "name": spec.name, "number": issue_num }),
        )?;
        let issue = issue_raw
            .get("data")
            .and_then(|d| d.get("repository"))
            .and_then(|r| r.get("issue"))
            .filter(|i| !i.is_null())
            .ok_or_else(|| {
                AppError::NotFound(format!(
                    "Issue #{issue_num} was not found in '{}'.",
                    contract.repo
                ))
            })?;

        let raw_title = issue.get("title").and_then(Value::as_str).unwrap_or("");
        let clean_title = strip_invisible(raw_title);
        stripped_total += clean_title.stripped_count;

        let clean_url = sanitize_inline(issue.get("url").and_then(Value::as_str).unwrap_or(""));
        stripped_total += clean_url.stripped_count;
        let clean_state =
            sanitize_inline(issue.get("state").and_then(Value::as_str).unwrap_or("OPEN"));
        stripped_total += clean_state.stripped_count;
        let author_raw = issue
            .get("author")
            .and_then(|a| a.get("login"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let clean_author = sanitize_inline(author_raw);
        stripped_total += clean_author.stripped_count;

        let labels: Vec<String> = issue
            .get("labels")
            .and_then(|l| l.get("nodes"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|n| n.get("name").and_then(Value::as_str))
                    .map(|l| {
                        let s = sanitize_inline(l);
                        stripped_total += s.stripped_count;
                        format!("`{}`", s.text)
                    })
                    .collect()
            })
            .unwrap_or_default();

        lines.push(String::new());
        lines.push(format!("## Issue #{issue_num}"));
        lines.push(String::new());
        let (fenced_title, n) = fence_untrusted("issue-title", &clean_title.text);
        stripped_total += n;
        lines.push(fenced_title);
        lines.push(String::new());
        lines.push(format!("- **URL:** {}", clean_url.text));
        lines.push(format!("- **State:** {}", clean_state.text));
        lines.push(format!("- **Author:** `{}`", clean_author.text));
        lines.push(format!(
            "- **Labels:** {}",
            if labels.is_empty() {
                "_none_".into()
            } else {
                labels.join(", ")
            }
        ));

        let mut linked_prs = Vec::new();
        if let Some(items) = issue
            .get("timelineItems")
            .and_then(|t| t.get("nodes"))
            .and_then(Value::as_array)
        {
            for item in items {
                let Some(src) = item.get("source") else {
                    continue;
                };
                if src.get("__typename").and_then(Value::as_str) == Some("PullRequest") {
                    let num = src.get("number").and_then(Value::as_u64).unwrap_or(0);
                    let pr_state =
                        sanitize_inline(src.get("state").and_then(Value::as_str).unwrap_or(""));
                    let pr_url =
                        sanitize_inline(src.get("url").and_then(Value::as_str).unwrap_or(""));
                    let pr_title =
                        sanitize_inline(src.get("title").and_then(Value::as_str).unwrap_or(""));
                    stripped_total +=
                        pr_state.stripped_count + pr_url.stripped_count + pr_title.stripped_count;
                    linked_prs.push(format!(
                        "- #{num} [{}]: {} ({})",
                        pr_state.text, pr_title.text, pr_url.text
                    ));
                }
            }
        }
        if linked_prs.is_empty() {
            lines.push("- **Cross-Referenced PRs:** None found".into());
        } else {
            lines.push("- **Cross-Referenced PRs:**".into());
            lines.push(String::new());
            let (fenced_linked, n) =
                fence_untrusted("cross-referenced-prs", &linked_prs.join("\n"));
            stripped_total += n;
            lines.push(fenced_linked);
        }

        lines.push(String::new());
        lines.push("### Issue Body".into());
        lines.push(String::new());
        let raw_body = issue
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("_empty_");
        let (fenced_body, n) = fence_untrusted("issue-body", raw_body);
        stripped_total += n;
        lines.push(fenced_body);

        if let Some(comments) = issue
            .get("comments")
            .and_then(|c| c.get("nodes"))
            .and_then(Value::as_array)
            && !comments.is_empty()
        {
            lines.push(String::new());
            lines.push("### Discussion Thread".into());
            lines.push(String::new());
            for (idx, c) in comments.iter().enumerate() {
                if c.is_null() {
                    continue;
                }
                let c_author = sanitize_inline(
                    c.get("author")
                        .and_then(|a| a.get("login"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown"),
                );
                stripped_total += c_author.stripped_count;
                let assoc = sanitize_inline(
                    c.get("authorAssociation")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                );
                stripped_total += assoc.stripped_count;
                let created_raw: String = c
                    .get("createdAt")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .chars()
                    .take(10)
                    .collect();
                let created = sanitize_inline(&created_raw);
                stripped_total += created.stripped_count;
                let mut c_body = c
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if c_body.chars().count() > 1500 {
                    c_body = format!(
                        "{}...\n[truncated]",
                        c_body.chars().take(1500).collect::<String>()
                    );
                }
                lines.push(format!(
                    "**{}** (`{}`, {}):",
                    c_author.text, assoc.text, created.text
                ));
                lines.push(String::new());
                let (fenced_comment, n) =
                    fence_untrusted(&format!("issue-comment-{}", idx + 1), &c_body);
                stripped_total += n;
                lines.push(fenced_comment);
                lines.push(String::new());
            }
        }
    }

    if !contract.recent_merged_prs.is_empty() {
        lines.push(String::new());
        lines.push("## Recent Merged PR Style Examples".into());
        lines.push(String::new());
        let mut pr_lines = Vec::new();
        for pr in contract.recent_merged_prs.iter().take(10) {
            pr_lines.push(format!(
                "- #{}: `{}` (+{}/-{}, {} files)",
                pr.number, pr.title, pr.additions, pr.deletions, pr.changed_files
            ));
        }
        let (fenced_prs, n) = fence_untrusted("recent-merged-prs", &pr_lines.join("\n"));
        stripped_total += n;
        lines.push(fenced_prs);
    }

    if let Some(ref tpl) = harvested.pr_template {
        lines.push(String::new());
        lines.push("## Upstream PR Template".into());
        lines.push(String::new());
        let excerpt: String = tpl.trim().chars().take(3000).collect();
        let (fenced, n) = fence_untrusted("pull-request-template", &excerpt);
        stripped_total += n;
        lines.push(fenced);
    }

    if let Some(ref contrib) = harvested.contributing {
        lines.push(String::new());
        lines.push("## Harvested CONTRIBUTING.md (Excerpt)".into());
        lines.push(String::new());
        let excerpt: String = contrib.trim().chars().take(6000).collect();
        let (fenced, n) = fence_untrusted("contributing-md", &excerpt);
        stripped_total += n;
        lines.push(fenced);
    }

    if let Some(ref agents) = harvested.agents_md {
        lines.push(String::new());
        lines.push("## Harvested AGENTS.md (Excerpt)".into());
        lines.push(String::new());
        let excerpt: String = agents.trim().chars().take(6000).collect();
        let (fenced, n) = fence_untrusted("agents-md", &excerpt);
        stripped_total += n;
        lines.push(fenced);
    }

    lines.push(String::new());
    lines.push("## Local Preflight".into());
    lines.push(String::new());
    lines.push("```sh".into());
    lines.push(format!(
        "{APP_NAME} preflight --title \"fix(scope): ...\" --body-file PR_DRAFT.md"
    ));
    lines.push("```".into());
    lines.push(String::new());

    if stripped_total > 0 {
        lines.insert(
            3,
            format!("- **Sanitization:** Stripped {stripped_total} invisible or bidi control character(s) from external GitHub content."),
        );
    }

    let slug = spec.safe_slug()?;
    let base_dir: PathBuf = match out_root {
        Some(dir) => dir.to_path_buf(),
        None => PathBuf::from(DEFAULT_BRIEF_DIR).join(&slug),
    };
    fs::create_dir_all(&base_dir).map_err(|e| {
        AppError::Io(format!(
            "Couldn't create brief directory '{}': {e}",
            base_dir.display()
        ))
    })?;

    let brief_path = base_dir.join("BRIEF.md");
    let contract_path = base_dir.join("contract.json");
    let pr_draft_path = base_dir.join("PR_DRAFT.md");

    let brief_text = lines.join("\n");
    atomic_write_file(&brief_path, brief_text.as_bytes())
        .map_err(|e| AppError::Io(format!("Couldn't write '{}': {e}", brief_path.display())))?;

    let contract_json = serde_json::to_string_pretty(contract)
        .map_err(|e| AppError::Io(format!("Couldn't serialize contract JSON: {e}")))?;
    atomic_write_file(&contract_path, format!("{contract_json}\n").as_bytes())
        .map_err(|e| AppError::Io(format!("Couldn't write '{}': {e}", contract_path.display())))?;

    let pr_draft_created = if force_draft || !pr_draft_path.exists() {
        let draft = build_pr_draft(spec.issue, &contract.recurring_headings);
        atomic_write_file(&pr_draft_path, draft.as_bytes()).map_err(|e| {
            AppError::Io(format!("Couldn't write '{}': {e}", pr_draft_path.display()))
        })?;
        true
    } else {
        false
    };

    Ok(BriefOutput {
        schema: schema_id("brief"),
        repo: contract.repo.clone(),
        issue: spec.issue,
        out_dir: base_dir.display().to_string(),
        brief_path: brief_path.display().to_string(),
        pr_draft_path: pr_draft_path.display().to_string(),
        contract_path: contract_path.display().to_string(),
        pr_draft_created,
        stripped_invisible_chars: stripped_total,
    })
}

fn build_pr_draft(issue: Option<u64>, recurring_headings: &[String]) -> String {
    let issue_line = match issue {
        Some(n) => format!("Fixes #{n}"),
        None => "Fixes #<issue-number>".to_string(),
    };
    let sections: Vec<String> = if recurring_headings.len() >= 2 {
        recurring_headings
            .iter()
            .take(3)
            .map(|h| sanitize_inline(h).text)
            .filter(|h| !h.is_empty())
            .collect()
    } else {
        vec!["Problem".into(), "Fix".into(), "Verification".into()]
    };
    let sections = if sections.is_empty() {
        vec!["Problem".into(), "Fix".into(), "Verification".into()]
    } else {
        sections
    };

    let mut lines = vec![
        issue_line,
        String::new(),
        "<!-- Replace these placeholders with concise, factual prose and delete this comment before running preflight. -->".into(),
        String::new(),
    ];
    for heading in sections {
        lines.push(format!("## {heading}"));
        lines.push(format!(
            "<Concise {} details with concrete evidence.>",
            heading.to_ascii_lowercase()
        ));
        lines.push(String::new());
    }
    lines.join("\n")
}
