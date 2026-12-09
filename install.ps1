[CmdletBinding()]
param(
    [string]$Repo = $(if ($env:AGY_UNLOCK_REPO) { $env:AGY_UNLOCK_REPO } else { "whiteboxlab/agy-unlock" }),
    [string]$Version = $(if ($env:AGY_UNLOCK_VERSION) { $env:AGY_UNLOCK_VERSION } else { "latest" }),
    [string]$InstallDir = $(if ($env:AGY_UNLOCK_INSTALL_DIR) { $env:AGY_UNLOCK_INSTALL_DIR } else { Join-Path $env:USERPROFILE ".local\bin" })
)

$ErrorActionPreference = "Stop"

$archRaw = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
switch ($archRaw) {
    "x64"   { $arch = "x86_64" }
    "arm64" { $arch = "aarch64" }
    default { throw "Unsupported Windows architecture: $archRaw" }
}

$asset = "agy-unlock-windows-$arch.zip"
if ($Version -eq "latest") {
    $url = "https://github.com/$Repo/releases/latest/download/$asset"
    $sumUrl = "https://github.com/$Repo/releases/latest/download/SHA256SUMS.txt"
} else {
    $url = "https://github.com/$Repo/releases/download/$Version/$asset"
    $sumUrl = "https://github.com/$Repo/releases/download/$Version/SHA256SUMS.txt"
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-unlock-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $zipPath = Join-Path $tmpDir $asset
    Write-Host "Downloading $asset from $Repo..."
    Invoke-WebRequest -Uri $url -OutFile $zipPath -UseBasicParsing

    try {
        $sumPath = Join-Path $tmpDir "SHA256SUMS.txt"
        Invoke-WebRequest -Uri $sumUrl -OutFile $sumPath -UseBasicParsing
        $line = Get-Content $sumPath | Where-Object { $_ -match ("\s+" + [regex]::Escape($asset) + "$") } | Select-Object -First 1
        if ($line) {
            $expected = ($line -split "\s+")[0].Trim().ToLowerInvariant()
            $actual = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -ne $expected) {
                throw "SHA-256 mismatch for ${asset}: expected $expected, got $actual"
            }
            Write-Host "SHA-256 verified: $actual"
        }
    } catch {
        if ($_.Exception.Message -like "SHA-256 mismatch*") { throw }
        Write-Warning "Could not verify SHA256SUMS.txt: $($_.Exception.Message)"
    }

    $extractDir = Join-Path $tmpDir "out"
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $dest = Join-Path $InstallDir "agy-unlock.exe"
    $srcBin = Join-Path $extractDir "agy-unlock.exe"
    $oldBin = "$dest.old"
    if (Test-Path $oldBin) { Remove-Item $oldBin -Force -ErrorAction SilentlyContinue }
    try {
        Copy-Item -Path $srcBin -Destination $dest -Force
    } catch {
        # Sidecar may be running with restart_policy="always": rename aside first, place new binary, then recycle sidecar.
        Move-Item -Path $dest -Destination $oldBin -Force
        Copy-Item -Path $srcBin -Destination $dest -Force
        Stop-Process -Name agy-unlock -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 350
        Remove-Item $oldBin -Force -ErrorAction SilentlyContinue
    }

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $segments = @()
    if ($userPath) { $segments = $userPath -split ";" | Where-Object { $_ -ne "" } }
    $normInstall = $InstallDir.TrimEnd("\").ToLowerInvariant()
    $already = $segments | Where-Object { $_.TrimEnd("\").ToLowerInvariant() -eq $normInstall }
    if (-not $already) {
        $newPath = (($segments + $InstallDir) -join ";")
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        $env:Path = "$InstallDir;$env:Path"
        Write-Host "Added $InstallDir to user PATH (open a new terminal if needed)."
    }

    Write-Host ""
    Write-Host "✓ Installed: $dest" -ForegroundColor Green
    Write-Host "  Run 'agy-unlock' to start the step-by-step menu."
    Write-Host "  Quick start:"
    Write-Host "    agy-unlock apply           # patch Desktop & CLI in place (hot-swaps while running)"
    Write-Host "    agy-unlock plugin install  # native side panel + auto hot-patch + loopback CDP hints"
    Write-Host "    agy-unlock shim install    # <1ms auto-heal before running agy"
} finally {
    if (Test-Path $tmpDir) {
        Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
    }
}
