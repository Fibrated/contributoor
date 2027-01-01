//! Type-enforced read-only GitHub transport (`gh` CLI or pure-Rust `ureq` HTTP).
//!
//! Only `get_json` and validated read-only `graphql_query` exist on
//! `GitHubTransport`. Mutating HTTP verbs and GraphQL mutations/subscriptions
//! are impossible at the type boundary and blocked by lexical validation.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine;
use clap::ValueEnum;
use serde_json::{Value, json};

use crate::brand::{ENV_GITHUB_API_URL, USER_AGENT};
use crate::cache::{CacheLookup, FileCache};
use crate::error::AppError;
use crate::time::format_unix_rfc3339;

const DEFAULT_API_BASE: &str = "https://api.github.com";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TransportMode {
    Auto,
    Gh,
    Http,
}

/// Strictly read-only GitHub API interface. No mutating operations exist here.
pub trait GitHubTransport: Sync {
    fn get_json(&self, path: &str) -> Result<Value, AppError>;
    fn graphql_query(&self, query: &str, variables: &Value) -> Result<Value, AppError>;
}

enum TransportBackend {
    GhCli,
    Http {
        agent: ureq::Agent,
        api_base: String,
        token: Option<String>,
    },
}

pub struct GitHubClient {
    backend: TransportBackend,
    cache: FileCache,
    cache_scope: String,
}

impl GitHubClient {
    pub fn new(mode: TransportMode, cache: FileCache) -> Result<Self, AppError> {
        let env_api_url = std::env::var(ENV_GITHUB_API_URL)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let selected = match mode {
            TransportMode::Gh => TransportMode::Gh,
            TransportMode::Http => TransportMode::Http,
            TransportMode::Auto => {
                if env_api_url.is_some() {
                    TransportMode::Http
                } else if gh_is_authenticated() {
                    TransportMode::Gh
                } else {
                    TransportMode::Http
                }
            }
        };

        match selected {
            TransportMode::Gh => Ok(Self {
                backend: TransportBackend::GhCli,
                cache,
                cache_scope: "gh".to_string(),
            }),
            TransportMode::Http | TransportMode::Auto => {
                let api_base = match env_api_url {
                    Some(url) => validate_api_base_url(&url)?,
                    None => DEFAULT_API_BASE.to_string(),
                };
                let token = detect_http_token_env()
                    .and_then(|name| std::env::var(name).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());

                let agent = ureq::AgentBuilder::new()
                    .timeout(Duration::from_secs(30))
                    .build();
                let cache_scope = format!("http:{api_base}");
                Ok(Self {
                    backend: TransportBackend::Http {
                        agent,
                        api_base,
                        token,
                    },
                    cache,
                    cache_scope,
                })
            }
        }
    }

    pub fn fetch_file_text(
        &self,
        owner: &str,
        repo: &str,
        file_path: &str,
        git_ref: Option<&str>,
    ) -> Result<Option<String>, AppError> {
        let encoded_path = encode_repo_subpath(file_path)?;
        let mut endpoint = format!("repos/{owner}/{repo}/contents/{encoded_path}");
        if let Some(r) = git_ref
            && !r.is_empty()
        {
            endpoint.push_str("?ref=");
            endpoint.push_str(&percent_encode_query_value(r));
        }

        let data = match self.get_json(&endpoint) {
            Ok(v) => v,
            Err(AppError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };

        let Some(obj) = data.as_object() else {
            return Ok(None);
        };
        if obj.get("encoding").and_then(Value::as_str) != Some("base64") {
            return Ok(None);
        }
        let raw_b64 = obj.get("content").and_then(Value::as_str).unwrap_or("");
        let compact: String = raw_b64.chars().filter(|c| !c.is_whitespace()).collect();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .map_err(|e| {
                AppError::GitHub(format!(
                    "Couldn't decode base64 file '{file_path}' from {owner}/{repo}: {e}"
                ))
            })?;
        Ok(Some(String::from_utf8_lossy(&decoded).into_owned()))
    }

    pub fn list_dir_names(
        &self,
        owner: &str,
        repo: &str,
        dir_path: &str,
        git_ref: Option<&str>,
    ) -> Result<Vec<String>, AppError> {
        let trimmed = dir_path.trim_matches('/');
        let mut endpoint = if trimmed.is_empty() {
            format!("repos/{owner}/{repo}/contents")
        } else {
            let encoded = encode_repo_subpath(trimmed)?;
            format!("repos/{owner}/{repo}/contents/{encoded}")
        };
        if let Some(r) = git_ref
            && !r.is_empty()
        {
            endpoint.push_str("?ref=");
            endpoint.push_str(&percent_encode_query_value(r));
        }

        let data = match self.get_json(&endpoint) {
            Ok(v) => v,
            Err(AppError::NotFound(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };

        let Some(arr) = data.as_array() else {
            return Ok(Vec::new());
        };
        Ok(arr
            .iter()
            .filter_map(|item| item.get("name").and_then(Value::as_str).map(String::from))
            .collect())
    }

    pub fn list_subdir_names(
        &self,
        owner: &str,
        repo: &str,
        dir_path: &str,
        git_ref: Option<&str>,
    ) -> Result<Vec<String>, AppError> {
        let trimmed = dir_path.trim_matches('/');
        let mut endpoint = if trimmed.is_empty() {
            format!("repos/{owner}/{repo}/contents")
        } else {
            let encoded = encode_repo_subpath(trimmed)?;
            format!("repos/{owner}/{repo}/contents/{encoded}")
        };
        if let Some(r) = git_ref
            && !r.is_empty()
        {
            endpoint.push_str("?ref=");
            endpoint.push_str(&percent_encode_query_value(r));
        }

        let data = match self.get_json(&endpoint) {
            Ok(v) => v,
            Err(AppError::NotFound(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };

        let Some(arr) = data.as_array() else {
            return Ok(Vec::new());
        };
        Ok(arr
            .iter()
            .filter(|item| item.get("type").and_then(Value::as_str) == Some("dir"))
            .filter_map(|item| item.get("name").and_then(Value::as_str).map(String::from))
            .collect())
    }
}

impl GitHubTransport for GitHubClient {
    fn get_json(&self, path: &str) -> Result<Value, AppError> {
        let clean_path = validate_readonly_rest_path(path)?;
        let cache_key = format!("{}:GET:{clean_path}", self.cache_scope);

        let stale_etag = match self.cache.lookup(&cache_key) {
            CacheLookup::Fresh(body) => {
                return parse_json_body(&body, &clean_path);
            }
            CacheLookup::StaleWithEtag { etag, body } => Some((etag, body)),
            CacheLookup::Miss => None,
        };

        let etag_ref = stale_etag.as_ref().map(|(e, _)| e.as_str());
        let response = match &self.backend {
            TransportBackend::GhCli => gh_get_rest(&clean_path, etag_ref)?,
            TransportBackend::Http {
                agent,
                api_base,
                token,
            } => http_get_rest(agent, api_base, token.as_deref(), &clean_path, etag_ref)?,
        };

        match response {
            RawResponse::NotModified => {
                if let Some((etag, cached_body)) = stale_etag {
                    self.cache.store(&cache_key, &cached_body, Some(etag));
                    parse_json_body(&cached_body, &clean_path)
                } else {
                    Err(AppError::GitHub(format!(
                        "Received unexpected 304 Not Modified for '{clean_path}' without a cached body."
                    )))
                }
            }
            RawResponse::Ok { body, etag } => {
                let parsed = parse_json_body(&body, &clean_path)?;
                self.cache.store(&cache_key, &body, etag);
                Ok(parsed)
            }
        }
    }

    fn graphql_query(&self, query: &str, variables: &Value) -> Result<Value, AppError> {
        validate_readonly_graphql(query)?;

        let payload = json!({
            "query": query,
            "variables": variables,
        });
        let payload_str = serde_json::to_string(&payload)
            .map_err(|e| AppError::GitHub(format!("Couldn't serialize GraphQL payload: {e}")))?;

        let cache_key = format!("{}:GQL:{payload_str}", self.cache_scope);
        if let CacheLookup::Fresh(body) = self.cache.lookup(&cache_key) {
            return parse_graphql_json(&body);
        }

        let body = match &self.backend {
            TransportBackend::GhCli => gh_post_graphql(&payload_str)?,
            TransportBackend::Http {
                agent,
                api_base,
                token,
            } => http_post_graphql(agent, api_base, token.as_deref(), &payload_str)?,
        };

        let parsed = parse_graphql_json(&body)?;
        let has_errors = parsed
            .get("errors")
            .and_then(Value::as_array)
            .is_some_and(|errs| !errs.is_empty());
        let has_data = parsed.get("data").is_some_and(|d| !d.is_null());
        if !has_errors && has_data {
            self.cache.store(&cache_key, &body, None);
        }
        Ok(parsed)
    }
}

enum RawResponse {
    Ok { body: String, etag: Option<String> },
    NotModified,
}

fn parse_json_body(body: &str, context: &str) -> Result<Value, AppError> {
    serde_json::from_str(body).map_err(|e| {
        AppError::GitHub(format!(
            "Received invalid JSON from GitHub API ({context}): {e}"
        ))
    })
}

fn data_is_effectively_empty(data: Option<&Value>) -> bool {
    match data {
        None | Some(Value::Null) => true,
        Some(Value::Object(map)) => map.values().all(|v| data_is_effectively_empty(Some(v))),
        _ => false,
    }
}

fn parse_graphql_json(body: &str) -> Result<Value, AppError> {
    let data: Value = serde_json::from_str(body)
        .map_err(|e| AppError::GitHub(format!("Received invalid JSON from GitHub GraphQL: {e}")))?;
    if let Some(errors) = data.get("errors").and_then(Value::as_array)
        && !errors.is_empty()
    {
        let has_fatal_type = errors.iter().any(|e| {
            matches!(
                e.get("type").and_then(Value::as_str),
                Some("RATE_LIMITED" | "FORBIDDEN" | "INSUFFICIENT_SCOPES")
            )
        });
        let msg = errors
            .iter()
            .filter_map(|e| e.get("message").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("; ");
        let lower = msg.to_ascii_lowercase();
        let is_rate_limit = errors
            .iter()
            .any(|e| e.get("type").and_then(Value::as_str) == Some("RATE_LIMITED"))
            || lower.contains("rate limit");

        if is_rate_limit {
            return Err(AppError::RateLimit(format!(
                "GitHub GraphQL rate limit exceeded ({msg}); authenticate with 'gh auth login', set GITHUB_TOKEN, or retry later."
            )));
        }

        if has_fatal_type || data_is_effectively_empty(data.get("data")) {
            if lower.contains("could not resolve to a repository")
                || lower.contains("could not resolve to an issue")
            {
                return Err(AppError::NotFound(format!(
                    "GitHub resource not found: {msg}"
                )));
            }
            return Err(AppError::GitHub(format!("GitHub GraphQL error: {msg}")));
        }
    }

    // Reject REST-style error envelopes (e.g. `{"message":"API rate limit exceeded"}`)
    // that omit GraphQL's `data` field so they are never misreported as NotFound or cached.
    if data.get("data").is_none() {
        let msg = data
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("response missing `data` field");
        let lower = msg.to_ascii_lowercase();
        if lower.contains("rate limit") {
            return Err(AppError::RateLimit(format!(
                "GitHub GraphQL rate limit exceeded ({msg}); authenticate with 'gh auth login', set GITHUB_TOKEN, or retry later."
            )));
        }
        if lower.contains("bad credentials") || lower.contains("requires authentication") {
            return Err(AppError::GitHub(format!(
                "GitHub API authentication failed ({msg}); run `gh auth login` or set GITHUB_TOKEN."
            )));
        }
        return Err(AppError::GitHub(format!("GitHub GraphQL error: {msg}")));
    }

    Ok(data)
}

pub fn detect_http_token_env() -> Option<&'static str> {
    ["GITHUB_TOKEN", "GH_TOKEN"].into_iter().find(|name| {
        std::env::var(name)
            .ok()
            .is_some_and(|s| !s.trim().is_empty())
    })
}

pub fn probe_gh_auth() -> bool {
    gh_is_authenticated()
}

fn gh_is_authenticated() -> bool {
    Command::new("gh")
        .args(["auth", "token"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|out| {
            out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty()
        })
}

fn gh_get_rest(clean_path: &str, etag: Option<&str>) -> Result<RawResponse, AppError> {
    let mut cmd = Command::new("gh");
    cmd.args([
        "api",
        "--method",
        "GET",
        "--include",
        "-H",
        "Accept: application/vnd.github+json",
    ]);
    if let Some(tag) = etag {
        let clean_tag = tag.replace(['\r', '\n'], "");
        cmd.args(["-H", &format!("If-None-Match: {clean_tag}")]);
    }
    cmd.arg("--").arg(clean_path);
    cmd.stdin(Stdio::null());

    let output = cmd.output().map_err(|e| {
        AppError::GitHub(format!(
            "Couldn't run `gh` CLI ({e}); install GitHub CLI or pass --transport http with GITHUB_TOKEN."
        ))
    })?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    if let Some(resp) = split_http_response(&stdout) {
        if resp.status == 304 {
            return Ok(RawResponse::NotModified);
        }
        if (200..300).contains(&resp.status) {
            let etag = find_header(&resp.headers, "etag");
            return Ok(RawResponse::Ok {
                body: resp.body,
                etag,
            });
        }
        return Err(classify_http_error(
            resp.status,
            &resp.headers,
            &resp.body,
            &stderr,
            clean_path,
        ));
    }

    if !output.status.success() {
        return Err(classify_gh_stderr(&stderr, &stdout, clean_path));
    }

    Ok(RawResponse::Ok {
        body: stdout,
        etag: None,
    })
}

fn gh_post_graphql(payload_json: &str) -> Result<String, AppError> {
    let mut child = Command::new("gh")
        .args(["api", "graphql", "--input", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            AppError::GitHub(format!(
                "Couldn't run `gh` CLI ({e}); install GitHub CLI or pass --transport http with GITHUB_TOKEN."
            ))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload_json.as_bytes())
            .map_err(|e| AppError::GitHub(format!("Couldn't pass GraphQL payload to `gh`: {e}")))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| AppError::GitHub(format!("Couldn't read output from `gh`: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    if !output.status.success() {
        // `gh api graphql` sometimes prints structured GraphQL `errors` JSON to stdout on non-zero exit.
        // Only treat stdout as a GraphQL payload if it contains a non-empty `"errors"` array;
        // otherwise classify the HTTP/REST failure from stderr/stdout directly.
        if let Ok(val) = serde_json::from_str::<Value>(&stdout)
            && val
                .get("errors")
                .and_then(Value::as_array)
                .is_some_and(|e| !e.is_empty())
        {
            return Ok(stdout);
        }
        return Err(classify_gh_stderr(&stderr, &stdout, "graphql"));
    }

    Ok(stdout)
}

fn http_get_rest(
    agent: &ureq::Agent,
    api_base: &str,
    token: Option<&str>,
    clean_path: &str,
    etag: Option<&str>,
) -> Result<RawResponse, AppError> {
    let url = format!("{}/{}", api_base.trim_end_matches('/'), clean_path);
    let mut req = agent
        .get(&url)
        .set("User-Agent", USER_AGENT)
        .set("Accept", "application/vnd.github+json")
        .set("X-GitHub-Api-Version", "2022-11-28");
    if let Some(tok) = token {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }
    if let Some(tag) = etag {
        req = req.set("If-None-Match", tag);
    }

    match req.call() {
        Ok(resp) => {
            let status = resp.status();
            let headers = collect_ureq_headers(&resp);
            if status == 304 {
                return Ok(RawResponse::NotModified);
            }
            let body = resp.into_string().map_err(|e| {
                AppError::GitHub(format!(
                    "Couldn't read response body for '{clean_path}': {e}"
                ))
            })?;
            let etag = find_header(&headers, "etag");
            Ok(RawResponse::Ok { body, etag })
        }
        Err(ureq::Error::Status(304, _)) => Ok(RawResponse::NotModified),
        Err(ureq::Error::Status(status, resp)) => {
            let headers = collect_ureq_headers(&resp);
            let body = resp.into_string().unwrap_or_default();
            Err(classify_http_error(status, &headers, &body, "", clean_path))
        }
        Err(ureq::Error::Transport(e)) => Err(AppError::GitHub(format!(
            "HTTP GET request to '{clean_path}' failed: {e}; check network connectivity or pass --transport gh."
        ))),
    }
}

fn http_post_graphql(
    agent: &ureq::Agent,
    api_base: &str,
    token: Option<&str>,
    payload_json: &str,
) -> Result<String, AppError> {
    // Wire-level POST is strictly confined to `/graphql` AFTER validate_readonly_graphql.
    let url = format!("{}/graphql", api_base.trim_end_matches('/'));
    let mut req = agent
        .post(&url)
        .set("User-Agent", USER_AGENT)
        .set("Accept", "application/vnd.github+json")
        .set("Content-Type", "application/json");
    if let Some(tok) = token {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }

    match req.send_string(payload_json) {
        Ok(resp) => resp
            .into_string()
            .map_err(|e| AppError::GitHub(format!("Couldn't read GitHub GraphQL response: {e}"))),
        Err(ureq::Error::Status(status, resp)) => {
            let headers = collect_ureq_headers(&resp);
            let body = resp.into_string().unwrap_or_default();
            Err(classify_http_error(status, &headers, &body, "", "graphql"))
        }
        Err(ureq::Error::Transport(e)) => Err(AppError::GitHub(format!(
            "GitHub GraphQL request failed: {e}; check network connectivity or pass --transport gh."
        ))),
    }
}

fn collect_ureq_headers(resp: &ureq::Response) -> Vec<(String, String)> {
    resp.headers_names()
        .into_iter()
        .filter_map(|name| {
            resp.header(&name)
                .map(|val| (name.to_ascii_lowercase(), val.to_string()))
        })
        .collect()
}

fn find_header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_string())
}

struct ParsedHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

fn split_http_response(raw: &str) -> Option<ParsedHttpResponse> {
    let trimmed = raw.trim_start_matches('\u{feff}');
    if !trimmed.starts_with("HTTP/") {
        return None;
    }
    // Choose whichever header/body terminator occurs earliest (`gh api --include`
    // can emit `\n\r\n` when a status line has no extra headers).
    let candidates = [
        trimmed.find("\r\n\r\n").map(|i| (i, 4usize)),
        trimmed.find("\n\n").map(|i| (i, 2usize)),
        trimmed.find("\n\r\n").map(|i| (i, 3usize)),
    ];
    let (sep_idx, sep_len) = candidates.into_iter().flatten().min_by_key(|(i, _)| *i)?;
    let head = &trimmed[..sep_idx];
    let body = trimmed[sep_idx + sep_len..].to_string();

    let mut lines = head.lines();
    let status_line = lines.next()?;
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Some(ParsedHttpResponse {
        status,
        headers,
        body,
    })
}

fn classify_http_error(
    status: u16,
    headers: &[(String, String)],
    body: &str,
    stderr: &str,
    endpoint: &str,
) -> AppError {
    let remaining = find_header(headers, "x-ratelimit-remaining");
    let reset_unix = find_header(headers, "x-ratelimit-reset").and_then(|s| s.parse::<i64>().ok());
    let retry_after = find_header(headers, "retry-after");
    let api_message = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(String::from))
        .unwrap_or_default();

    let is_rate_limit = status == 429
        || (status == 403
            && (remaining.as_deref() == Some("0")
                || api_message.to_ascii_lowercase().contains("rate limit")
                || api_message.to_ascii_lowercase().contains("secondary rate")));

    if is_rate_limit {
        let reset_hint = match (reset_unix, retry_after) {
            (Some(ts), _) => format!(" (resets at {})", format_unix_rfc3339(ts)),
            (None, Some(ra)) => format!(" (retry after {ra}s)"),
            (None, None) => String::new(),
        };
        return AppError::RateLimit(format!(
            "GitHub API rate limit exceeded{reset_hint}; authenticate with `gh auth login`, set GITHUB_TOKEN, or retry later."
        ));
    }

    if status == 401 {
        return AppError::GitHub(
            "GitHub API authentication failed (HTTP 401); run `gh auth login` or export a valid GITHUB_TOKEN.".into(),
        );
    }

    if status == 404 {
        return AppError::NotFound(format!(
            "GitHub resource not found for '{endpoint}' (HTTP 404)."
        ));
    }

    let detail = if !api_message.is_empty() {
        api_message
    } else if !stderr.trim().is_empty() {
        stderr.trim().to_string()
    } else {
        format!("HTTP {status}")
    };

    AppError::GitHub(format!("GitHub API request '{endpoint}' failed: {detail}"))
}

fn classify_gh_stderr(stderr: &str, stdout: &str, endpoint: &str) -> AppError {
    let combined = format!("{stderr} {stdout}").to_ascii_lowercase();
    if combined.contains("rate limit") || combined.contains("http 429") {
        return AppError::RateLimit(
            "GitHub API rate limit exceeded; authenticate with `gh auth login`, set GITHUB_TOKEN, or retry later.".into(),
        );
    }
    if combined.contains("http 404") || combined.contains("not found") {
        return AppError::NotFound(format!("GitHub resource not found for '{endpoint}'."));
    }
    if combined.contains("auth login") || combined.contains("http 401") {
        return AppError::GitHub(
            "GitHub authentication required; run `gh auth login` or set GITHUB_TOKEN with --transport http.".into(),
        );
    }
    let msg = stderr.trim();
    let msg = if msg.is_empty() { stdout.trim() } else { msg };
    AppError::GitHub(format!("`gh api {endpoint}` failed: {msg}"))
}

pub fn validate_api_base_url(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('\\')
    {
        return Err(AppError::Security(format!(
            "Refused unsafe API base URL '{trimmed}'; userinfo, query/fragment, and control characters are not allowed."
        )));
    }

    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(AppError::Usage(format!(
            "Invalid API base URL '{trimmed}'; expected https://..."
        )));
    };

    let authority = rest.split('/').next().unwrap_or("");
    let host = parse_valid_authority_host(authority).ok_or_else(|| {
        AppError::Security(format!(
            "Refused malformed API base URL authority '{authority}' in '{trimmed}'."
        ))
    })?;

    if !is_https {
        let is_loopback =
            host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
        if !is_loopback {
            return Err(AppError::Security(format!(
                "Refused cleartext HTTP API base '{trimmed}'; use https:// (http:// is allowed only for loopback)."
            )));
        }
    }

    Ok(trimmed.to_string())
}

fn parse_valid_authority_host(authority: &str) -> Option<&str> {
    if authority.is_empty() {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let host = &authority[..=close_idx + 1];
        let rem = &after_open[close_idx + 1..];
        if !rem.is_empty() {
            let port_str = rem.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
        }
        return Some(host);
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return None;
            }
            (h, Some(p))
        }
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return None;
    }
    if let Some(port_str) = port_opt {
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
    }
    Some(host)
}

/// Validates that a REST endpoint is a safe relative read-only GitHub API path.
pub fn validate_readonly_rest_path(path: &str) -> Result<String, AppError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(AppError::Security(
            "GitHub API path cannot be empty.".into(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(AppError::Security(format!(
            "Refused GitHub API path '{trimmed}'; leading '-' could inject CLI flags."
        )));
    }
    if trimmed.contains("://")
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.contains('#')
        || trimmed.contains('{')
        || trimmed.contains('}')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::Security(format!(
            "Refused unsafe GitHub API path '{trimmed}'."
        )));
    }

    let clean = trimmed.strip_prefix('/').unwrap_or(trimmed);
    let path_only = clean.split('?').next().unwrap_or(clean);
    let lower_path = path_only.to_ascii_lowercase();
    if lower_path.contains("%2e")
        || lower_path.contains("%2f")
        || lower_path.contains("%5c")
        || lower_path.contains("%00")
    {
        return Err(AppError::Security(format!(
            "Refused encoded traversal sequence in GitHub API path '{trimmed}'."
        )));
    }
    for segment in path_only.split('/') {
        if segment == "." || segment == ".." {
            return Err(AppError::Security(format!(
                "Refused path traversal segment in GitHub API path '{trimmed}'."
            )));
        }
    }

    let allowed = clean.starts_with("repos/") || clean == "rate_limit";
    if !allowed {
        return Err(AppError::Security(format!(
            "Refused GitHub API path '{trimmed}'; only read-only repository and rate_limit endpoints are permitted."
        )));
    }

    Ok(clean.to_string())
}

/// Lexically validates that a GraphQL document contains ONLY read-only `query`
/// operations and `fragment` definitions. Rejects `mutation`, `subscription`,
/// SDL definitions, multi-operation smuggling, and malformed syntax.
pub fn validate_readonly_graphql(query: &str) -> Result<(), AppError> {
    let bytes = query.strip_prefix('\u{feff}').unwrap_or(query).as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut expecting_def_start = true;
    let mut current_def_is_query = false;
    let mut saw_query_selection = false;
    // Tracks header words allowed between `query`/`fragment` and its `{` body.
    let mut saw_op_name = false;
    let mut saw_fragment_on = false;
    let mut saw_fragment_type = false;
    let mut after_at = false;

    while i < len {
        let b = bytes[i];
        // Skip GraphQL ignored characters: whitespace and insignificant commas.
        if b.is_ascii_whitespace() || b == b',' {
            i += 1;
            continue;
        }
        // Skip `# ...` line comments.
        if b == b'#' {
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        // Skip block strings `""" ... """` and normal strings `"..."`.
        if b == b'"' {
            if i + 2 < len && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                i += 3;
                let mut closed = false;
                while i + 2 < len {
                    if bytes[i] == b'\\'
                        && i + 3 < len
                        && bytes[i + 1] == b'"'
                        && bytes[i + 2] == b'"'
                        && bytes[i + 3] == b'"'
                    {
                        i += 4;
                        continue;
                    }
                    if bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                        i += 3;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err(AppError::Security(
                        "Rejected GraphQL document with unterminated block string.".into(),
                    ));
                }
            } else {
                i += 1;
                let mut closed = false;
                while i < len {
                    match bytes[i] {
                        b'\\' => i += 2,
                        b'"' => {
                            i += 1;
                            closed = true;
                            break;
                        }
                        b'\n' | b'\r' => {
                            return Err(AppError::Security(
                                "Rejected GraphQL document with unterminated string literal."
                                    .into(),
                            ));
                        }
                        _ => i += 1,
                    }
                }
                if !closed {
                    return Err(AppError::Security(
                        "Rejected GraphQL document with unterminated string literal.".into(),
                    ));
                }
            }
            if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 && expecting_def_start {
                return Err(AppError::Security(
                    "Rejected GraphQL document with unexpected top-level string.".into(),
                ));
            }
            continue;
        }

        match b {
            b'{' => {
                if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                    if expecting_def_start {
                        current_def_is_query = true;
                    }
                    if current_def_is_query {
                        saw_query_selection = true;
                    }
                    expecting_def_start = false;
                    after_at = false;
                }
                brace_depth += 1;
                i += 1;
            }
            b'}' => {
                if brace_depth == 0 {
                    return Err(AppError::Security(
                        "Rejected GraphQL document with unbalanced '}'.".into(),
                    ));
                }
                brace_depth -= 1;
                if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                    expecting_def_start = true;
                    current_def_is_query = false;
                    saw_op_name = false;
                    saw_fragment_on = false;
                    saw_fragment_type = false;
                    after_at = false;
                }
                i += 1;
            }
            b'(' => {
                if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 && expecting_def_start
                {
                    return Err(AppError::Security(
                        "Blocked unexpected top-level '(' in GraphQL document.".into(),
                    ));
                }
                paren_depth += 1;
                after_at = false;
                i += 1;
            }
            b')' => {
                if paren_depth == 0 {
                    return Err(AppError::Security(
                        "Rejected GraphQL document with unbalanced ')'.".into(),
                    ));
                }
                paren_depth -= 1;
                i += 1;
            }
            b'[' => {
                if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 && expecting_def_start
                {
                    return Err(AppError::Security(
                        "Blocked unexpected top-level '[' in GraphQL document.".into(),
                    ));
                }
                bracket_depth += 1;
                i += 1;
            }
            b']' => {
                if bracket_depth == 0 {
                    return Err(AppError::Security(
                        "Rejected GraphQL document with unbalanced ']'.".into(),
                    ));
                }
                bracket_depth -= 1;
                i += 1;
            }
            b'@' => {
                if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                    if expecting_def_start {
                        return Err(AppError::Security(
                            "Blocked unexpected top-level GraphQL directive.".into(),
                        ));
                    }
                    after_at = true;
                }
                i += 1;
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = std::str::from_utf8(&bytes[start..i]).unwrap_or("");
                if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                    if expecting_def_start {
                        if word == "query" {
                            expecting_def_start = false;
                            current_def_is_query = true;
                            saw_op_name = false;
                        } else if word == "fragment" {
                            expecting_def_start = false;
                            current_def_is_query = false;
                            saw_op_name = false;
                            saw_fragment_on = false;
                            saw_fragment_type = false;
                        } else if word.eq_ignore_ascii_case("mutation")
                            || word.eq_ignore_ascii_case("subscription")
                        {
                            return Err(AppError::Security(format!(
                                "Blocked non-read-only GraphQL operation '{word}'; only read-only queries are allowed."
                            )));
                        } else {
                            return Err(AppError::Security(format!(
                                "Blocked unsupported top-level GraphQL definition '{word}'; only read-only queries and fragments are allowed."
                            )));
                        }
                    } else if after_at {
                        after_at = false;
                    } else if current_def_is_query {
                        if !saw_op_name {
                            if word.eq_ignore_ascii_case("mutation")
                                || word.eq_ignore_ascii_case("subscription")
                            {
                                return Err(AppError::Security(format!(
                                    "Blocked ambiguous GraphQL operation name '{word}'."
                                )));
                            }
                            saw_op_name = true;
                        } else {
                            return Err(AppError::Security(format!(
                                "Blocked unexpected top-level GraphQL token '{word}' in query header."
                            )));
                        }
                    } else if !saw_op_name {
                        saw_op_name = true;
                    } else if !saw_fragment_on && word == "on" {
                        saw_fragment_on = true;
                    } else if saw_fragment_on && !saw_fragment_type {
                        saw_fragment_type = true;
                    } else {
                        return Err(AppError::Security(format!(
                            "Blocked unexpected top-level GraphQL token '{word}' in fragment header."
                        )));
                    }
                }
            }
            _ => {
                if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 && expecting_def_start
                {
                    return Err(AppError::Security(format!(
                        "Blocked unexpected top-level GraphQL token '{}'.",
                        b as char
                    )));
                }
                i += 1;
            }
        }
    }

    if brace_depth != 0 || paren_depth != 0 || bracket_depth != 0 {
        return Err(AppError::Security(
            "Rejected GraphQL document with unbalanced delimiters.".into(),
        ));
    }
    if !saw_query_selection {
        return Err(AppError::Security(
            "Rejected empty GraphQL query document.".into(),
        ));
    }
    if !expecting_def_start {
        return Err(AppError::Security(
            "Rejected incomplete top-level GraphQL definition.".into(),
        ));
    }
    Ok(())
}

fn encode_repo_subpath(raw_path: &str) -> Result<String, AppError> {
    let mut encoded_segments = Vec::new();
    for seg in raw_path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(AppError::Security(format!(
                "Refused traversal segment in repository path '{raw_path}'."
            )));
        }
        encoded_segments.push(percent_encode_query_value(seg));
    }
    if encoded_segments.is_empty() {
        return Err(AppError::Security(
            "Repository file path cannot be empty.".into(),
        ));
    }
    Ok(encoded_segments.join("/"))
}

fn percent_encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
