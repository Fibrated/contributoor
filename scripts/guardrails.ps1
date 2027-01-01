#!/usr/bin/env pwsh
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $failures = [System.Collections.Generic.List[string]]::new()

    # 1. Verify #![forbid(unsafe_code)] is present at crate roots and zero unsafe blocks exist in src/.
    foreach ($rootFile in @("src/lib.rs", "src/main.rs")) {
        $content = Get-Content -Raw -Path $rootFile
        if ($content -notmatch '#!\[forbid\(unsafe_code\)\]') {
            $failures.Add("Missing #![forbid(unsafe_code)] in $rootFile")
        }
    }

    $srcFiles = Get-ChildItem -Path "src" -Recurse -Filter "*.rs" -File
    foreach ($f in $srcFiles) {
        $rel = [System.IO.Path]::GetRelativePath($repoRoot, $f.FullName)
        $lines = @(Get-Content -Path $f.FullName)
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            if ($line -match '\bunsafe\s*\{' -or $line -match '\bunsafe\s+fn\b') {
                $failures.Add("${rel}:$($i + 1): unsafe code is forbidden")
            }
            if ($line -match 'Command::new\(\s*["''](cmd|sh|powershell|pwsh)["'']\s*\)' -and $line -match '(/c|-c)') {
                $failures.Add("${rel}:$($i + 1): shell invocation via cmd /c or sh -c is forbidden")
            }
        }
    }

    # 2. Verify zero leaked personal local paths in tracked source/docs/workflows/scripts.
    $scanDirs = @("src", "assets", "schemas", ".github", "scripts")
    $scanFiles = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
    foreach ($d in $scanDirs) {
        if (Test-Path $d) {
            Get-ChildItem -Path $d -Recurse -File | ForEach-Object { $scanFiles.Add($_) }
        }
    }
    foreach ($top in @("Cargo.toml", "README.md", "CONTRIBUTING.md", "CHANGELOG.md", "AGENTS.md", "SECURITY.md", "deny.toml", "action.yml", "install.sh", "install.ps1")) {
        if (Test-Path $top) {
            $scanFiles.Add((Get-Item $top))
        }
    }

    # Match space-containing Windows usernames (2-3 words) only when closed by the same separator
    # style used after Users (preventing prose `/` like `Linux/macOS` from closing a `\` path) or
    # when enclosed in matching quotes immediately around the path (skipping quoted placeholder prose).
    $winPathRe = [regex]'(?i)(?:(?<q>[''"`])[A-Z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)(?<u1>[A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+){1,2})\k<q>|(?<![A-Za-z0-9_])[A-Z]:\\{1,2}Users\\{1,2}(?<u2>[A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+){1,2})(?=\\{1,2})|(?<![A-Za-z0-9_])[A-Z]:/Users/(?<u3>[A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+){1,2})(?=/)|(?<![A-Za-z0-9_])[A-Z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)(?<u4>[A-Za-z0-9._-]+)(?=\\{1,2}|/|[''"`\s),;:]|$))'
    $unixPathRe = [regex]'(?:(?<=^)|(?<=[\s''"(=:,`;])|(?<=(?i)file://))/(?:Users|home)/(?<u>[A-Za-z0-9._-]+)(?=/|$|[\s''"`),;:])'
    $placeholders = @("user", "username", "yourname", "your-user", "your_user", "example", "placeholder", "public", "default")

    foreach ($f in $scanFiles) {
        $rel = [System.IO.Path]::GetRelativePath($repoRoot, $f.FullName)
        $lines = @(Get-Content -Path $f.FullName)
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            foreach ($m in $winPathRe.Matches($line)) {
                if ($m.Groups['u1'].Success) {
                    $u = $m.Groups['u1'].Value
                    $firstWord = ($u -split ' ')[0].ToLowerInvariant()
                    if ($placeholders -contains $firstWord) { continue }
                } elseif ($m.Groups['u2'].Success) {
                    $u = $m.Groups['u2'].Value
                } elseif ($m.Groups['u3'].Success) {
                    $u = $m.Groups['u3'].Value
                } else {
                    $u = $m.Groups['u4'].Value
                }
                if ($placeholders -notcontains $u.ToLowerInvariant()) {
                    $failures.Add("${rel}:$($i + 1): leaked local Windows path '$($m.Value)'")
                }
            }
            foreach ($m in $unixPathRe.Matches($line)) {
                $u = $m.Groups['u'].Value.ToLowerInvariant()
                if ($placeholders -notcontains $u) {
                    $failures.Add("${rel}:$($i + 1): leaked local Unix path '$($m.Value.Trim())'")
                }
            }
        }
    }

    # 3. Verify Cargo.toml does not pull forbidden heavy/non-Rust TLS crates.
    $cargoToml = Get-Content -Raw -Path "Cargo.toml"
    foreach ($banned in @("tokio", "openssl", "native-tls", "reqwest")) {
        if ($cargoToml -match "(?m)^\s*$banned\s*=") {
            $failures.Add("Cargo.toml contains banned dependency '$banned'")
        }
    }

    # 4. Verify formatting via cargo fmt --check if cargo is available.
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        & cargo fmt --check
        if ($LASTEXITCODE -ne 0) {
            $failures.Add("cargo fmt --check failed")
        }
    }

    if ($failures.Count -gt 0) {
        foreach ($item in $failures) {
            Write-Error $item -ErrorAction Continue
        }
        exit 1
    }

    Write-Host "guardrails.ps1 passed"
}
finally {
    Pop-Location
}
