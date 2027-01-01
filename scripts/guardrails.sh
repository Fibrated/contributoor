#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

failures=0

# 1. Crate-root #![forbid(unsafe_code)] and zero unsafe blocks in src/.
for root_file in src/lib.rs src/main.rs; do
  if ! grep -Fq '#![forbid(unsafe_code)]' "$root_file"; then
    echo "FAIL: Missing #![forbid(unsafe_code)] in $root_file" >&2
    failures=$((failures + 1))
  fi
done

if grep -rnE '(^|[^A-Za-z0-9_])unsafe([[:space:]]*\{|[[:space:]]+fn([^A-Za-z0-9_]|$))' src/; then
  echo "FAIL: unsafe code is forbidden in src/" >&2
  failures=$((failures + 1))
fi

# 2. Zero leaked local user paths in source, assets, scripts, workflows, or root docs.
scan_targets=()
for p in src assets schemas .github scripts Cargo.toml README.md CONTRIBUTING.md CHANGELOG.md AGENTS.md SECURITY.md deny.toml action.yml install.sh install.ps1; do
  if [[ -e "$p" ]]; then
    scan_targets+=("$p")
  fi
done

# Run Windows (case-insensitive) and Unix scans separately so a Windows match cannot
# consume a delimiter before an adjacent Unix path; evaluate every token individually.
PLACEHOLDER_END_RE='(\\{1,2}|/)(Users|home)(\\{1,2}|/)(user|username|yourname|your-user|your_user|example|placeholder|public|default)(\\{1,2}|/|['\''"`[:space:]),;:])?$'
PLACEHOLDER_QUOTED_PROSE_RE='^[^:]+:[0-9]+:['\''"`][A-Za-z]:(\\{1,2}|/)Users(\\{1,2}|/)(user|username|yourname|your-user|your_user|example|placeholder|public|default) .*['\''"`]$'
WIN_BS='[A-Za-z]:\\{1,2}Users\\{1,2}'
WIN_FS='[A-Za-z]:/Users/'
WIN_PFX='[A-Za-z]:(\\{1,2}|/)Users(\\{1,2}|/)'
WIN_MULTI='[A-Za-z0-9._-]+( [A-Za-z0-9._-]+){1,2}'
WIN_RE="(\"${WIN_PFX}${WIN_MULTI}\"|'${WIN_PFX}${WIN_MULTI}'|\`${WIN_PFX}${WIN_MULTI}\`|${WIN_BS}${WIN_MULTI}\\\\{1,2}|${WIN_FS}${WIN_MULTI}/|${WIN_PFX}[A-Za-z0-9._-]+(\\\\{1,2}|/|['\"\`[:space:]),;:]|\$))"

while IFS= read -r token; do
  [[ -z "$token" ]] && continue
  if printf '%s\n' "$token" | grep -qiE "$PLACEHOLDER_END_RE"; then
    continue
  fi
  if printf '%s\n' "$token" | grep -qiE "$PLACEHOLDER_QUOTED_PROSE_RE"; then
    continue
  fi
  echo "FAIL: leaked local Windows path: $token" >&2
  failures=$((failures + 1))
done < <(grep -rnEoiI "$WIN_RE" "${scan_targets[@]}" || true)

while IFS= read -r token; do
  [[ -z "$token" ]] && continue
  if printf '%s\n' "$token" | grep -qiE "$PLACEHOLDER_END_RE"; then
    continue
  fi
  echo "FAIL: leaked local Unix path: $token" >&2
  failures=$((failures + 1))
done < <(grep -rnEoI '(^|[[:space:]'\''"(=:,`;]|[Ff][Ii][Ll][Ee]://)/(Users|home)/[A-Za-z0-9._-]+' "${scan_targets[@]}" || true)

# 3. Ensure banned dependencies are absent from Cargo.toml.
for banned in tokio openssl native-tls reqwest; do
  if grep -qE "^[[:space:]]*${banned}[[:space:]]*=" Cargo.toml; then
    echo "FAIL: Cargo.toml contains banned dependency '$banned'" >&2
    failures=$((failures + 1))
  fi
done

# 4. Formatting check when cargo is on PATH.
if command -v cargo >/dev/null 2>&1; then
  if ! cargo fmt --check; then
    echo "FAIL: cargo fmt --check failed" >&2
    failures=$((failures + 1))
  fi
fi

if [[ "$failures" -gt 0 ]]; then
  exit 1
fi

echo "guardrails.sh passed"
