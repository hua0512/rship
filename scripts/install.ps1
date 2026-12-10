<#
.SYNOPSIS
Universal installer for rship on Windows (x86_64).

.DESCRIPTION
Downloads the release archive and verifies it before installing:

1. Integrity: the archive's SHA-256 must match SHA256SUMS.txt from the same release.
   That file is published next to the archive, so this catches a corrupted or
   truncated download, not a release whose files were replaced together.
2. Build provenance (releases after v0.1.1): if the GitHub CLI `gh` is installed and
   logged in, `gh attestation verify` checks the Sigstore-signed attestation that
   hua0512/rship's release workflow (.github/workflows/release.yml) created for the
   archive when it built the release tag. If that check fails, nothing is installed.
   If `gh` is missing, too old, or not logged in, the installer says that provenance
   was not checked and continues, unless RSHIP_REQUIRE_ATTESTATION=1 is set.

Environment variables (for `irm | iex`, which cannot pass parameters):
  RSHIP_VERSION, RSHIP_INSTALL_DIR, RSHIP_NO_VERIFY=1 (skip all verification),
  RSHIP_NO_ATTESTATION=1 (skip the provenance check, keep the checksum),
  RSHIP_REQUIRE_ATTESTATION=1 (fail unless provenance is verified), RSHIP_NO_MODIFY_PATH=1.

.EXAMPLE
irm https://hua0512.github.io/rship/install.ps1 | iex
#>
[CmdletBinding()]
param(
  [string]$Version = $env:RSHIP_VERSION,
  [string]$InstallDir = $env:RSHIP_INSTALL_DIR,
  [switch]$NoVerify = ($env:RSHIP_NO_VERIFY -eq '1'),
  [switch]$NoAttestation = ($env:RSHIP_NO_ATTESTATION -eq '1'),
  [switch]$RequireAttestation = ($env:RSHIP_REQUIRE_ATTESTATION -eq '1'),
  [switch]$NoModifyPath = ($env:RSHIP_NO_MODIFY_PATH -eq '1')
)

$ErrorActionPreference = 'Stop'

# Enable TLS 1.2 on older Windows PowerShell 5.1 hosts
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
  # Ignore if platform restricts manual protocol flags
}

$Repo = 'hua0512/rship'
# Releases up to and including this version were published before the release workflow
# signed build provenance, so they have no attestation to check.
$LastUnattestedVersion = [version]'0.1.1'

function Write-Info([string]$Message) {
  Write-Host "[rship] $Message"
}

function Resolve-WindowsArch {
  $arch = $null
  try {
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
  } catch {
    # Fallback for older .NET Framework runtimes
  }

  if (-not $arch) {
    if ($env:PROCESSOR_ARCHITEW6432 -eq 'AMD64' -or $env:PROCESSOR_ARCHITECTURE -eq 'AMD64') {
      $arch = 'X64'
    } else {
      $arch = $env:PROCESSOR_ARCHITECTURE
    }
  }

  switch ($arch.ToUpperInvariant()) {
    'X64' { return 'x86_64-pc-windows-msvc' }
    'AMD64' { return 'x86_64-pc-windows-msvc' }
    default {
      throw "Unsupported Windows architecture '$arch'. Prebuilt archives are published at https://github.com/$Repo/releases/latest"
    }
  }
}

function Resolve-LatestTag {
  try {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{
      'User-Agent' = 'rship-installer'
      'Accept'     = 'application/vnd.github+json'
    }
    if ($release.tag_name) {
      return [string]$release.tag_name
    }
  } catch {
    # Fallback via redirect URL if GitHub API is rate-limited
  }

  $req = [System.Net.HttpWebRequest]::Create("https://github.com/$Repo/releases/latest")
  $req.Method = 'HEAD'
  $req.AllowAutoRedirect = $true
  $req.UserAgent = 'rship-installer'
  $resp = $req.GetResponse()
  try {
    $finalUri = $resp.ResponseUri.AbsolutePath
    $tag = ($finalUri.TrimEnd('/') -split '/')[-1]
    if ($tag -and $tag -ne 'latest') {
      return $tag
    }
  } finally {
    $resp.Close()
  }

  throw "Could not resolve latest release tag from https://github.com/$Repo/releases/latest"
}

# True if release tag $Tag is newer than $LastUnattestedVersion, i.e. it was published with a
# signed build-provenance attestation. A tag that does not parse counts as attested, so an
# odd tag name cannot be used to skip the check.
function Test-ReleaseIsAttested([string]$Tag) {
  $core = ($Tag.TrimStart('v') -split '[-+]', 2)[0]
  if ($core -notmatch '^\d+\.\d+\.\d+$') {
    return $true
  }
  return ([version]$core -gt $LastUnattestedVersion)
}

# Provenance could not be checked (as opposed to failing the check).
function Write-ProvenanceUnchecked([string]$Reason, [bool]$Attested) {
  if ($RequireAttestation) {
    throw "Build provenance of $Archive could not be verified: $Reason (RSHIP_REQUIRE_ATTESTATION=1 / -RequireAttestation is set)"
  }
  Write-Info "Build provenance NOT verified: $Reason."
  Write-Info 'Only the SHA-256 checksum was verified. SHA256SUMS.txt comes from the same release as the'
  Write-Info 'archive, so this proves the download is intact, not who built it.'
  if ($Attested) {
    Write-Info 'To check provenance yourself (needs the GitHub CLI):'
    Write-Info "  gh attestation verify $Archive --repo $Repo --signer-workflow $Repo/.github/workflows/release.yml"
  }
}

function Test-BuildProvenance([string]$ArchivePath) {
  if ($NoAttestation) {
    Write-ProvenanceUnchecked 'skipped by RSHIP_NO_ATTESTATION=1 / -NoAttestation' $true
    return
  }
  if (-not (Test-ReleaseIsAttested $Version)) {
    Write-ProvenanceUnchecked "$Version was published before rship releases carried signed build provenance" $false
    return
  }
  if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    Write-ProvenanceUnchecked 'the GitHub CLI (gh) is not installed' $true
    return
  }

  # Native stderr must not become a terminating error under $ErrorActionPreference = 'Stop'
  # (Windows PowerShell 5.1), and gh must talk to github.com whatever GH_HOST says.
  $prevEap = $ErrorActionPreference
  $prevGhHost = $env:GH_HOST
  $ErrorActionPreference = 'Continue'
  $env:GH_HOST = 'github.com'
  try {
    $help = (& gh attestation verify --help 2>&1 | ForEach-Object { "$_" }) -join "`n"
    foreach ($flag in @('--signer-workflow', '--source-ref', '--deny-self-hosted-runners')) {
      if (-not $help.Contains($flag)) {
        $ErrorActionPreference = $prevEap
        Write-ProvenanceUnchecked "the installed gh does not support 'gh attestation verify $flag' (update gh)" $true
        return
      }
    }

    Write-Info 'Verifying build provenance with gh attestation verify...'
    $ghOutput = & gh attestation verify $ArchivePath `
      --repo $Repo `
      --signer-workflow "$Repo/.github/workflows/release.yml" `
      --source-ref "refs/tags/$Version" `
      --deny-self-hosted-runners 2>&1 | ForEach-Object { "$_" }
    $ghStatus = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $prevEap
    if ($null -eq $prevGhHost) {
      Remove-Item Env:GH_HOST -ErrorAction SilentlyContinue
    } else {
      $env:GH_HOST = $prevGhHost
    }
  }

  if ($ghStatus -eq 0) {
    Write-Info "Verified build provenance: $Archive was built by $Repo's release workflow from tag $Version."
  } elseif ($ghStatus -eq 4) {
    # gh exits 4 when it has no credentials; the attestation API needs a login.
    Write-ProvenanceUnchecked "gh is not logged in (run 'gh auth login' or set GH_TOKEN)" $true
  } else {
    foreach ($line in $ghOutput) {
      Write-Host "[rship]   gh: $line"
    }
    throw "Build provenance verification FAILED for $Archive; nothing was installed. The archive may have been tampered with. If you are sure this is a gh or network problem, set RSHIP_NO_ATTESTATION=1 to install with checksum verification only."
  }
}

if ($RequireAttestation -and ($NoVerify -or $NoAttestation)) {
  throw 'RSHIP_REQUIRE_ATTESTATION cannot be combined with RSHIP_NO_VERIFY or RSHIP_NO_ATTESTATION'
}

$Target = Resolve-WindowsArch

if ([string]::IsNullOrWhiteSpace($Version)) {
  Write-Info 'Resolving latest release...'
  $Version = Resolve-LatestTag
} else {
  $trimmed = $Version.Trim()
  $Version = if ($trimmed.StartsWith('v')) { $trimmed } else { "v$trimmed" }
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
  $InstallDir = Join-Path $env:LOCALAPPDATA 'rship\bin'
}

$Stem = "rship-$Version-$Target"
$Archive = "$Stem.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("rship-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
  $ArchivePath = Join-Path $TempDir $Archive
  $ExtractDir = Join-Path $TempDir 'extract'

  Write-Info "Downloading $Archive..."
  Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing

  if (-not $NoVerify) {
    Write-Info 'Verifying SHA-256 checksum...'
    $SumsPath = Join-Path $TempDir 'SHA256SUMS.txt'
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing
    $SumsContent = Get-Content -Path $SumsPath -Raw
    $Match = [regex]::Match($SumsContent, '(?m)^([a-fA-F0-9]{64})\s+\*?' + [regex]::Escape($Archive) + '\r?$')
    if (-not $Match.Success) {
      throw "Checksum entry for $Archive not found in SHA256SUMS.txt"
    }
    $ExpectedSha = $Match.Groups[1].Value.ToLowerInvariant()
    $ActualSha = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
      throw "Checksum mismatch for $Archive (expected $ExpectedSha, got $ActualSha)"
    }
    Test-BuildProvenance $ArchivePath
  } else {
    Write-Info "WARNING: RSHIP_NO_VERIFY set; neither the checksum nor the build provenance of $Archive was verified."
  }

  Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

  $SourceExe = Join-Path $ExtractDir "$Stem\rship.exe"
  if (-not (Test-Path $SourceExe)) {
    $Found = Get-ChildItem -Path $ExtractDir -Filter 'rship.exe' -Recurse | Select-Object -First 1
    if (-not $Found) {
      throw "rship.exe not found inside $Archive"
    }
    $SourceExe = $Found.FullName
  }

  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  $DestExe = Join-Path $InstallDir 'rship.exe'
  Copy-Item -Path $SourceExe -Destination $DestExe -Force

  if (-not $NoModifyPath) {
    $NormalizedInstallDir = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $PathEntries = if ($UserPath) { $UserPath -split ';' | Where-Object { $_.Trim() -ne '' } } else { @() }
    $AlreadyInPath = $false
    foreach ($entry in $PathEntries) {
      try {
        if ([System.IO.Path]::GetFullPath($entry.Trim()).TrimEnd('\').Equals($NormalizedInstallDir, [System.StringComparison]::OrdinalIgnoreCase)) {
          $AlreadyInPath = $true
          break
        }
      } catch {
        # Ignore malformed existing PATH entries
      }
    }

    if (-not $AlreadyInPath) {
      $NewUserPath = if ($UserPath) { "$($UserPath.TrimEnd(';'));$InstallDir" } else { $InstallDir }
      [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
      Write-Info "Added $InstallDir to your user PATH (open a new terminal if needed)."
    }

    if (-not (($env:Path -split ';') -contains $InstallDir)) {
      $env:Path = "$InstallDir;$env:Path"
    }
  }

  $InstalledVer = (& $DestExe --version) -join ''
  Write-Info "Installed $InstalledVer to $DestExe"
} finally {
  if (Test-Path $TempDir) {
    Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}
