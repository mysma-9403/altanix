# Installs the latest Altanix release binary on Windows.
#
#   irm https://raw.githubusercontent.com/mysma-9403/altanix/main/install.ps1 | iex
#
# Environment variables: ALTANIX_VERSION (default latest), ALTANIX_INSTALL_DIR (default %LOCALAPPDATA%\Programs\altanix), ALTANIX_REPO
$ErrorActionPreference = "Stop"

$repo = if ($env:ALTANIX_REPO) { $env:ALTANIX_REPO } else { "mysma-9403/altanix" }
$version = if ($env:ALTANIX_VERSION) { $env:ALTANIX_VERSION } else { "latest" }
$installDir = if ($env:ALTANIX_INSTALL_DIR) { $env:ALTANIX_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\altanix" }

$arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq "Arm64") { "arm64" } else { "amd64" }
if ($arch -eq "arm64") {
    Write-Host "[altanix] no prebuilt Windows arm64 binary yet; installing with cargo if available"
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        cargo install --locked --git "https://github.com/$repo" altanix
        exit $LASTEXITCODE
    }
    throw "Install Rust (https://rustup.rs) and run: cargo install --locked --git https://github.com/$repo altanix"
}

$asset = "altanix-windows-$arch.zip"
$baseUrl = if ($version -eq "latest") { "https://github.com/$repo/releases/latest/download" } else { "https://github.com/$repo/releases/download/$version" }

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("altanix-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
New-Item -ItemType Directory -Force -Path $installDir | Out-Null

Write-Host "[altanix] downloading $asset ($version) from github.com/$repo"
Invoke-WebRequest -Uri "$baseUrl/$asset" -OutFile (Join-Path $tmp $asset)

try {
    Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS" -OutFile (Join-Path $tmp "SHA256SUMS")
    $expected = (Get-Content (Join-Path $tmp "SHA256SUMS") | Where-Object { $_ -match " $asset$" } | ForEach-Object { ($_ -split "\s+")[0] })
    if ($expected) {
        $actual = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $asset)).Hash.ToLower()
        if ($actual -ne $expected.ToLower()) { throw "checksum mismatch for $asset" }
        Write-Host "[altanix] checksum verified"
    }
} catch [System.Net.WebException] {
    Write-Host "[altanix] SHA256SUMS not available; continuing without verification"
}

Expand-Archive -Path (Join-Path $tmp $asset) -DestinationPath $tmp -Force
Copy-Item (Join-Path $tmp "altanix.exe") (Join-Path $installDir "altanix.exe") -Force
Remove-Item -Recurse -Force $tmp

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not ($userPath -split ";" | Where-Object { $_ -eq $installDir })) {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$installDir", "User")
    $env:Path = "$env:Path;$installDir"
    Write-Host "[altanix] added $installDir to the user PATH (open a new terminal to pick it up)"
}

& (Join-Path $installDir "altanix.exe") --version
Write-Host "[altanix] next: cd your-repo; altanix scan --local    (set GEMINI_API_KEY or LLM_BASE_URL to enable the AI review)"
