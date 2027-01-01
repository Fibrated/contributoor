//! Unicode sanitization, untrusted-content fencing, and path confinement.

use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;

use crate::error::AppError;

const FENCE_TOKEN: &str = "UNTRUSTED GITHUB CONTENT";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedText {
    pub text: String,
    pub stripped_count: usize,
}

/// Returns true for Trojan-Source bidi overrides, zero-width/invisible format
/// characters, Unicode tag characters, and unexpected control characters.
pub fn is_dangerous_invisible(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        // C0 controls other than \t (0x09), \n (0x0A), \r (0x0D)
        0x0000..=0x0008
            | 0x000B..=0x000C
            | 0x000E..=0x001F
            // DEL and C1 controls
            | 0x007F..=0x009F
            // Soft hyphen, Combining Grapheme Joiner, Arabic Letter Mark, Hangul fillers, Khmer invisible vowels, Mongolian variation selectors & vowel separator
            | 0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            // Zero-width space/non-joiner/joiner, LRM, RLM
            | 0x200B..=0x200F
            // Line/paragraph separator and Trojan-Source bidi embeddings/overrides
            | 0x2028..=0x202E
            // Word joiner, invisible math operators, bidi isolates, deprecated format controls
            | 0x2060..=0x206F
            // Hangul Filler & Halfwidth Hangul Filler
            | 0x3164
            | 0xFFA0
            // BMP Variation Selectors
            | 0xFE00..=0xFE0F
            // BOM / zero-width no-break space
            | 0xFEFF
            // Reserved default-ignorable & interlinear annotation controls
            | 0xFFF0..=0xFFFB
            // Shorthand / Musical format controls
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            // Invisible Unicode Tag block, Variation Selectors Supplement, and reserved Plane 14 ignorables
            | 0xE0000..=0xE0FFF
    )
}

pub fn strip_invisible(input: &str) -> SanitizedText {
    let mut out = String::with_capacity(input.len());
    let mut stripped_count = 0usize;
    for ch in input.chars() {
        if is_dangerous_invisible(ch) {
            stripped_count += 1;
        } else {
            out.push(ch);
        }
    }
    SanitizedText {
        text: out,
        stripped_count,
    }
}

/// Strips dangerous invisible characters and neutralizes line breaks and backticks
/// so untrusted inline metadata cannot break Markdown headings or code spans.
pub fn sanitize_inline(input: &str) -> SanitizedText {
    let base = strip_invisible(input);
    let mut out = String::with_capacity(base.text.len());
    for ch in base.text.chars() {
        match ch {
            '\r' | '\n' | '\t' | '`' => out.push(' '),
            _ => out.push(ch),
        }
    }
    SanitizedText {
        text: out.trim().to_string(),
        stripped_count: base.stripped_count,
    }
}

/// Sanitizes external GitHub text and wraps it in explicit untrusted-content
/// delimiters, neutralizing any attempt inside the payload to forge a closing fence.
pub fn fence_untrusted(label: &str, raw: &str) -> (String, usize) {
    let clean_label: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect();
    let label = if clean_label.is_empty() {
        "external"
    } else {
        clean_label.as_str()
    };

    let sanitized = strip_invisible(raw);
    let neutralized = neutralize_fence_markers(&sanitized.text);
    let body = neutralized.trim_end();

    let fenced = format!(
        "<!-- BEGIN {FENCE_TOKEN}: {label} -->\n{body}\n<!-- END {FENCE_TOKEN}: {label} -->"
    );
    (fenced, sanitized.stripped_count)
}

fn neutralize_fence_markers(text: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)untrusted[\s_-]+github[\s_-]+content").expect("valid fence regex")
    });
    re.replace_all(text, "[fenced-marker]").into_owned()
}

/// Validates a single directory/file name slug (no traversal, separators, or
/// Windows reserved device names).
pub fn validate_safe_slug(slug: &str) -> Result<String, AppError> {
    let trimmed = slug.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(AppError::Security(
            "Output slug cannot be empty or a relative path segment.".into(),
        ));
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        return Err(AppError::Security(format!(
            "Unsafe output slug '{trimmed}'; path separators and '..' are not allowed."
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::Security(format!(
            "Unsafe output slug '{trimmed}'; only ASCII letters, digits, '.', '-', and '_' are allowed."
        )));
    }
    if trimmed.ends_with('.') || trimmed.ends_with(' ') {
        return Err(AppError::Security(format!(
            "Unsafe output slug '{trimmed}'; trailing dot is not allowed."
        )));
    }
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_uppercase();
    if is_windows_reserved_name(&stem) {
        return Err(AppError::Security(format!(
            "Unsafe output slug '{trimmed}'; reserved OS device name is not allowed."
        )));
    }
    Ok(trimmed.to_string())
}

fn is_windows_reserved_name(upper_stem: &str) -> bool {
    matches!(
        upper_stem,
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates syntactically that `relative` is a safe repo-relative path without
/// traversal, root anchors, or Windows drive prefixes (before checking existence).
pub fn validate_relative_path_syntax(relative: &str) -> Result<(), AppError> {
    if relative.is_empty() || relative.contains('\0') {
        return Err(AppError::Security(
            "Script path cannot be empty or contain null bytes.".into(),
        ));
    }
    // Enforce OS-independent checks before `Path::components()` so Windows traversal,
    // drive prefixes, and UNC paths are also rejected on Linux and macOS.
    if relative.starts_with('/') || relative.starts_with('\\') {
        return Err(AppError::Security(format!(
            "Refused absolute or root-relative path '{relative}'; paths must be relative to the repository root."
        )));
    }
    let bytes = relative.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(AppError::Security(format!(
            "Refused drive-prefixed path '{relative}'; paths must be relative to the repository root."
        )));
    }
    if relative.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(AppError::Security(format!(
            "Refused path '{relative}'; traversal segments are blocked."
        )));
    }
    let rel_path = Path::new(relative);
    if rel_path.is_absolute() {
        return Err(AppError::Security(format!(
            "Refused absolute path '{relative}'; paths must be relative to the repository root."
        )));
    }
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AppError::Security(format!(
                    "Refused path '{relative}'; traversal or root/drive-relative paths are blocked."
                )));
            }
        }
    }
    Ok(())
}

/// Ensures a relative path stays strictly inside `root` even after resolving symlinks.
pub fn resolve_confined_path(root: &Path, relative: &str) -> Result<PathBuf, AppError> {
    validate_relative_path_syntax(relative)?;
    let rel_path = Path::new(relative);

    let canon_root = root.canonicalize().map_err(|e| {
        AppError::Io(format!(
            "Couldn't resolve repository root '{}': {e}",
            root.display()
        ))
    })?;
    let candidate = canon_root.join(rel_path);
    let canon_candidate = candidate.canonicalize().map_err(|e| {
        AppError::NotFound(format!(
            "Couldn't find '{}' inside repository: {e}",
            relative
        ))
    })?;

    if !canon_candidate.starts_with(&canon_root) {
        return Err(AppError::Security(format!(
            "Refused '{}' because it resolves outside the repository root.",
            relative
        )));
    }
    Ok(canon_candidate)
}

/// Strips Windows `\\?\` verbatim prefixes so external tools (`pwsh`, MSYS2 `bash`)
/// receive a normal path after canonical confinement has already been verified.
pub fn strip_windows_verbatim(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}
