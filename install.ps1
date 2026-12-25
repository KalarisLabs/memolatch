$ErrorActionPreference = "Stop"

$Repo = "KalarisLabs/memolatch"
$InstallDir = if ($env:MEMOLATCH_BIN_DIR) { $env:MEMOLATCH_BIN_DIR } else { Join-Path $env:USERPROFILE ".local\bin" }

Write-Host "Installing MemoLatch (local, zero-LLM agent memory)..."

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$Arch = if ([Environment]::Is64BitOperatingSystem) { "x86_64" } else { throw "Unsupported architecture" }
$Asset = "memolatch-windows-$Arch.zip"
$DownloadUrl = "https://github.com/$Repo/releases/latest/download/$Asset"
$TargetBin = Join-Path $InstallDir "memolatch.exe"

$Installed = $false
try {
    $TmpZip = Join-Path $env:TEMP $Asset
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $TmpZip -UseBasicParsing
    Expand-Archive -Path $TmpZip -DestinationPath $InstallDir -Force
    Remove-Item $TmpZip -Force -ErrorAction SilentlyContinue
    $Installed = Test-Path $TargetBin
} catch {
    $Installed = $false
}

if (-not $Installed) {
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        Write-Host "No prebuilt release found; building native Windows binary via cargo..."
        cargo install --git "https://github.com/$Repo.git" --locked --root (Join-Path $env:USERPROFILE ".local")
    } else {
        throw "No prebuilt release binary found and Rust/cargo is not installed. Install Rust from https://rustup.rs and re-run."
    }
}

$env:PATH = "$InstallDir;$env:USERPROFILE\.cargo\bin;$env:PATH"

# Zero-ceremony global setup: auto-bootstrap %USERPROFILE%\.memolatch, install universal SKILL.md, wire detected harnesses.
& memolatch connect all
& memolatch doctor

Write-Host ""
Write-Host "Done! Ensure $InstallDir is in your User PATH."
