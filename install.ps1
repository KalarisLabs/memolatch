# MemoLatch native Windows PowerShell installer
# Verifies SHA-256 checksums against SHA256SUMS.txt via Get-FileHash before installing.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = if ($env:MEMOLATCH_REPO) { $env:MEMOLATCH_REPO } else { 'KalarisLabs/memolatch' }
$Version = if ($env:MEMOLATCH_VERSION) { $env:MEMOLATCH_VERSION } else { 'latest' }
$InstallDir = if ($env:MEMOLATCH_INSTALL_DIR) {
    $env:MEMOLATCH_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA 'memolatch\bin'
}

if ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
    throw "Invalid MEMOLATCH_REPO '$Repo'."
}

if ($Version -ne 'latest' -and $Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$') {
    throw "Invalid MEMOLATCH_VERSION '$Version' (expected 'latest' or semver tag like 'v0.1.0')."
}

function Get-WindowsTarget {
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) {
        $arch = $env:PROCESSOR_ARCHITEW6432
    }
    switch ($arch.ToUpperInvariant()) {
        'AMD64' { return 'x86_64-pc-windows-msvc' }
        'X64'   { return 'x86_64-pc-windows-msvc' }
        'ARM64' { return 'aarch64-pc-windows-msvc' }
        default { throw "Unsupported Windows architecture: $arch" }
    }
}

$Target = Get-WindowsTarget
$Archive = "memolatch-$Target.zip"
$BaseUrl = if ($Version -eq 'latest') {
    "https://github.com/$Repo/releases/latest/download"
} else {
    "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path ([IO.Path]::GetTempPath()) ("memolatch-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

function Invoke-HttpsDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile
    )
    if (-not $Uri.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing non-HTTPS download URI: $Uri"
    }
    $response = Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing -PassThru
    $finalUri = $null
    if ($response -and $response.PSObject.Properties['BaseResponse'] -and $response.BaseResponse) {
        $base = $response.BaseResponse
        if ($base.PSObject.Properties['ResponseUri'] -and $base.ResponseUri) {
            $finalUri = $base.ResponseUri
        } elseif (
            $base.PSObject.Properties['RequestMessage'] -and
            $base.RequestMessage -and
            $base.RequestMessage.PSObject.Properties['RequestUri'] -and
            $base.RequestMessage.RequestUri
        ) {
            $finalUri = $base.RequestMessage.RequestUri
        }
    }
    if (-not $finalUri -or -not $finalUri.Scheme.Equals('https', [StringComparison]::OrdinalIgnoreCase)) {
        if (Test-Path -Path $OutFile) {
            Remove-Item -Path $OutFile -Force -ErrorAction SilentlyContinue
        }
        $reported = if ($finalUri) { $finalUri.AbsoluteUri } else { '<unknown>' }
        throw "Refusing insecure redirect target (expected https://): $reported"
    }
}

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir 'SHA256SUMS.txt'

    Write-Host "Downloading MemoLatch ($Target, $Version)..."
    try {
        Invoke-HttpsDownload -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
    } catch {
        throw "Failed to download $BaseUrl/$Archive ($($_.Exception.Message)). If no binary release exists yet, build from source with: cargo install --git https://github.com/$Repo --locked memolatch-cli"
    }

    try {
        Invoke-HttpsDownload -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath
    } catch {
        throw "Failed to download $BaseUrl/SHA256SUMS.txt ($($_.Exception.Message)) — refusing to install unverified binary."
    }

    $ExpectedHash = $null
    foreach ($line in Get-Content -Path $SumsPath) {
        $trimmed = $line.Trim()
        if (-not $trimmed) { continue }
        $parts = $trimmed -split '\s+', 2
        if ($parts.Length -eq 2) {
            $fileName = $parts[1].TrimStart('*')
            if ($fileName.StartsWith('./')) {
                $fileName = $fileName.Substring(2)
            }
            if ($fileName -eq $Archive) {
                $ExpectedHash = $parts[0].ToLowerInvariant()
                break
            }
        }
    }

    if (-not $ExpectedHash) {
        throw "Checksum entry for '$Archive' not found in SHA256SUMS.txt."
    }

    $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 mismatch for ${Archive}: expected $ExpectedHash, got $ActualHash."
    }
    Write-Host "Verified SHA-256 checksum ($ActualHash)."

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $ExtractDir = Join-Path $TmpDir 'extract'
    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    $ExtractedBin = Join-Path $ExtractDir 'memolatch.exe'

    $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        $targetEntry = $null
        foreach ($entry in $zip.Entries) {
            $entryName = $entry.FullName
            if (
                $entryName.StartsWith('/') -or
                $entryName.StartsWith('\') -or
                ($entryName -match '^[A-Za-z]:') -or
                $entryName.Contains('..')
            ) {
                throw "Refusing to extract archive with unsafe path entry: $entryName"
            }
            if (
                -not $entryName.EndsWith('/') -and
                -not $entryName.EndsWith('\') -and
                $entry.Name.Equals('memolatch.exe', [StringComparison]::OrdinalIgnoreCase)
            ) {
                if (-not $targetEntry) {
                    $targetEntry = $entry
                }
            }
        }
        if (-not $targetEntry) {
            throw "Archive did not contain 'memolatch.exe'."
        }
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($targetEntry, $ExtractedBin, $true)
    } finally {
        $zip.Dispose()
    }

    $FullExtractRoot = [IO.Path]::GetFullPath($ExtractDir).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    $FullExtractedBin = [IO.Path]::GetFullPath($ExtractedBin)
    if (-not $FullExtractedBin.StartsWith($FullExtractRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Extracted binary path escaped temporary directory."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestPath = Join-Path $InstallDir 'memolatch.exe'
    $TmpDest = Join-Path $InstallDir (".memolatch.tmp." + [Guid]::NewGuid().ToString('N') + ".exe")
    Copy-Item -Path $ExtractedBin -Destination $TmpDest -Force
    Move-Item -Path $TmpDest -Destination $DestPath -Force

    # Add $InstallDir to user PATH idempotently while preserving REG_EXPAND_SZ (%VAR% entries)
    $NormalizedInstall = $InstallDir.TrimEnd('\')
    $EnvKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        if (-not $EnvKey) {
            throw 'Unable to open HKCU:\Environment registry key.'
        }
        $RawUserPath = $EnvKey.GetValue(
            'Path',
            '',
            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
        )
        $Entries = @()
        if ($RawUserPath) {
            $Entries = @($RawUserPath -split ';' | Where-Object { $_ -and $_.Trim() -ne '' })
        }
        $AlreadyInUserPath = $false
        foreach ($entry in $Entries) {
            $expandedEntry = [Environment]::ExpandEnvironmentVariables($entry).TrimEnd('\')
            if (
                $entry.TrimEnd('\').Equals($NormalizedInstall, [StringComparison]::OrdinalIgnoreCase) -or
                $expandedEntry.Equals($NormalizedInstall, [StringComparison]::OrdinalIgnoreCase)
            ) {
                $AlreadyInUserPath = $true
                break
            }
        }
        if (-not $AlreadyInUserPath) {
            $UpdatedEntries = @($Entries) + @($InstallDir)
            $NewUserPath = $UpdatedEntries -join ';'
            $EnvKey.SetValue('Path', $NewUserPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
            Write-Host "Added $InstallDir to your User PATH (restart open shells to pick up PATH changes)."
        }
    } finally {
        if ($EnvKey) {
            $EnvKey.Close()
        }
    }

    $SessionEntries = @()
    if ($env:Path) {
        $SessionEntries = @($env:Path -split ';' | Where-Object { $_ -and $_.Trim() -ne '' })
    }
    $AlreadyInSessionPath = $false
    foreach ($entry in $SessionEntries) {
        if ($entry.TrimEnd('\').Equals($NormalizedInstall, [StringComparison]::OrdinalIgnoreCase)) {
            $AlreadyInSessionPath = $true
            break
        }
    }
    if (-not $AlreadyInSessionPath) {
        $env:Path = (@($InstallDir) + $SessionEntries) -join ';'
    }

    Write-Host "Installed MemoLatch to $DestPath"
    & $DestPath --version
    Write-Host ""
    Write-Host "Next step: run 'memolatch init' to create %USERPROFILE%\.memolatch and connect your coding agents."
} finally {
    if (Test-Path -Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
