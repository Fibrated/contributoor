#!/usr/bin/env pwsh
<#
.SYNOPSIS
Verified installer for contributoor on Windows (x86_64 / aarch64).
Downloads the release zip and SHA256SUMS over HTTPS and verifies the SHA-256 checksum before installing.

Environment overrides:
  CONTRIBUTOOR_VERSION      Tag to install (default: latest, e.g. v0.2.0)
  CONTRIBUTOOR_INSTALL_DIR  Target bin directory (default: %LOCALAPPDATA%\Programs\contributoor\bin)
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoUrl = "https://github.com/Fibrated/contributoor"
$Version = if ($env:CONTRIBUTOOR_VERSION) { $env:CONTRIBUTOOR_VERSION.Trim() } else { "latest" }
$InstallDir = if ($env:CONTRIBUTOOR_INSTALL_DIR) {
    $env:CONTRIBUTOOR_INSTALL_DIR.Trim()
} else {
    Join-Path $env:LOCALAPPDATA "Programs\contributoor\bin"
}

if ($Version -ne "latest" -and $Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$') {
    throw "Invalid CONTRIBUTOOR_VERSION '$Version'; expected 'latest' or a release tag like 'v0.2.0'."
}

$archRaw = $null
try {
    $archRaw = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
} catch {
    $archRaw = $env:PROCESSOR_ARCHITECTURE
}

switch -Regex ($archRaw) {
    '^(X64|AMD64)$' { $Target = "x86_64-pc-windows-msvc" }
    '^(Arm64|ARM64)$' { $Target = "aarch64-pc-windows-msvc" }
    default {
        throw "Unsupported Windows architecture '$archRaw'. Install from source with: cargo install --git $RepoUrl --locked"
    }
}

if ($Version -eq "latest") {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/Fibrated/contributoor/releases/latest" -Headers @{ "User-Agent" = "contributoor-installer" }
    $Version = [string]$release.tag_name
    if ($Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$') {
        throw "Could not resolve latest release tag (got '$Version')."
    }
}

$Asset = "contributoor-$Version-$Target.zip"
$BaseDl = "$RepoUrl/releases/download/$Version"

$TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("contributoor-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempRoot -Force | Out-Null

try {
    $ArchivePath = Join-Path $TempRoot $Asset
    $SumsPath = Join-Path $TempRoot "SHA256SUMS"

    Write-Host "Downloading contributoor $Version ($Target)..."
    Invoke-WebRequest -Uri "$BaseDl/$Asset" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseDl/SHA256SUMS" -OutFile $SumsPath -UseBasicParsing

    $Expected = $null
    foreach ($line in @(Get-Content -Path $SumsPath)) {
        if ($line -match '^\s*([A-Fa-f0-9]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $Asset) {
                $Expected = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $Expected) {
        throw "SHA256SUMS does not contain an entry for $Asset; aborting install."
    }

    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 mismatch for $Asset (expected $Expected, got $Actual)."
    }

    $ExtractDir = Join-Path $TempRoot "extracted"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    $BinSrc = Join-Path $ExtractDir "contributoor-$Version-$Target\contributoor.exe"
    if (-not (Test-Path -Path $BinSrc -PathType Leaf)) {
        throw "Archive $Asset did not contain expected contributoor.exe binary."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestPath = Join-Path $InstallDir "contributoor.exe"
    Copy-Item -Path $BinSrc -Destination $DestPath -Force

    Write-Host "Installed contributoor $Version to $DestPath (SHA-256 verified)."
    $pathEntries = ($env:PATH -split ';') | ForEach-Object { $_.Trim().TrimEnd('\') }
    $normInstall = $InstallDir.Trim().TrimEnd('\')
    if ($pathEntries -notcontains $normInstall) {
        Write-Host "Add $InstallDir to your user PATH to run 'contributoor' directly:"
        Write-Host "  `$u = [Environment]::GetEnvironmentVariable('Path', 'User'); [Environment]::SetEnvironmentVariable('Path', ((@(`$u, '$InstallDir') | Where-Object { `$_ }) -join ';'), 'User')"
    }
}
finally {
    if (Test-Path -Path $TempRoot) {
        Remove-Item -Path $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
