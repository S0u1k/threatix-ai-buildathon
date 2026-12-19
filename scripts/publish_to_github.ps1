<#
.SYNOPSIS
    Threatix AI - Safe One-Click GitHub Publisher
.DESCRIPTION
    Performs comprehensive preflight checks (Git availability, remote/branch alignment,
    secret scanning, file size limits, .gitignore verification, unrelated history merge
    safety) before asking explicit confirmation to commit and push to GitHub.
    Destructive history rewriting and force-pushing are strictly prohibited.
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [string]$CommitMessage = "",
    [string]$TargetRemoteOverride = "",
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"

$ProjectName   = "Threatix AI"
$RepoWebUrl    = "https://github.com/RupanjanDutta2006/Threatix-AI"
$RepoRemoteUrl = if ($TargetRemoteOverride) { $TargetRemoteOverride } else { "https://github.com/RupanjanDutta2006/Threatix-AI.git" }
$TargetBranch  = "main"
$DefaultInitialCommit = "feat: publish Threatix AI project source"
$DefaultUpdateCommit  = "chore: update Threatix AI project"

$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $ProjectRoot

function Write-Header([string]$Title) {
    Write-Host ""
    Write-Host "===============================================================================" -ForegroundColor Cyan
    Write-Host ("  " + $Title) -ForegroundColor White
    Write-Host "===============================================================================" -ForegroundColor Cyan
}

function Fail-Safely([string]$Message, [int]$Code = 1) {
    Write-Host ""
    Write-Host "[ERROR] $Message" -ForegroundColor Red
    Write-Host "[SAFE ABORT] No destructive Git actions were taken." -ForegroundColor Yellow
    exit $Code
}

function Invoke-GitSafe([string[]]$GitArgs) {
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $raw = & git @GitArgs 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    $lines = @($raw | ForEach-Object { "$_" } | Where-Object { $_ -ne $null -and $_ -ne "" })
    return [PSCustomObject]@{
        ExitCode = $code
        Output   = ($lines -join "`n").Trim()
        Lines    = $lines
    }
}

function Normalize-GitUrl([string]$Url) {
    if (-not $Url) { return "" }
    $u = $Url.Trim().TrimEnd('/')
    if ($u.EndsWith(".git", [System.StringComparison]::OrdinalIgnoreCase)) {
        $u = $u.Substring(0, $u.Length - 4)
    }
    return $u.ToLowerInvariant()
}

Write-Header "$ProjectName - ONE-CLICK GITHUB PUBLISHER"
Write-Host "  Project Root  : $ProjectRoot"
Write-Host "  Target Repo   : $RepoWebUrl"
Write-Host "  Remote URL    : $RepoRemoteUrl"
Write-Host "  Target Branch : $TargetBranch"
Write-Host ("  Mode          : " + $(if ($DryRun) { "DRY-RUN (Preflight Only - No Commit / Push)" } else { "INTERACTIVE PUBLISH" })) -ForegroundColor Yellow
Write-Host ""

# -----------------------------------------------------------------------------
# 1. Verify Git Installation & Project Directory
# -----------------------------------------------------------------------------
Write-Host "[1/8] Checking Git installation and project root..." -ForegroundColor Cyan
$gitCmd = Get-Command git -ErrorAction SilentlyContinue
if (-not $gitCmd) {
    Fail-Safely "Git is not installed or not found in PATH. Install Git for Windows (https://git-scm.com/download/win) and retry."
}
$gitVersionRes = Invoke-GitSafe @('--version')
Write-Host "      $($gitVersionRes.Output)"

$requiredMarkers = @("backend\app\main.py", "frontend\package.json", "README.md", "LICENSE", ".gitignore")
foreach ($marker in $requiredMarkers) {
    if (-not (Test-Path (Join-Path $ProjectRoot $marker))) {
        Fail-Safely "Expected project file missing: $marker. Please run from the Threatix AI root directory."
    }
}
Write-Host "      Project markers verified." -ForegroundColor Green

# -----------------------------------------------------------------------------
# 2. Inspect Local Git State, Branch, Remote & Author Identity
# -----------------------------------------------------------------------------
Write-Host "[2/8] Checking Git repository, remote, and branch..." -ForegroundColor Cyan
$hasGitRepo = Test-Path (Join-Path $ProjectRoot ".git")
$hasExistingCommits = $false
$originExists = $false
$originMismatch = $false
$originUrl = ""

if ($hasGitRepo) {
    $branchRes = Invoke-GitSafe @('branch', '--show-current')
    if ($branchRes.ExitCode -ne 0) {
        Fail-Safely "Unable to read current Git branch: $($branchRes.Output)"
    }
    $currentBranch = $branchRes.Output
    if ($currentBranch -and ($currentBranch -ne $TargetBranch)) {
        Fail-Safely "Current branch is '$currentBranch', expected '$TargetBranch'. Switch to '$TargetBranch' before publishing."
    }

    $headCheck = Invoke-GitSafe @('rev-parse', '--verify', 'HEAD')
    if ($headCheck.ExitCode -eq 0) {
        $hasExistingCommits = $true
    }

    $remotesRes = Invoke-GitSafe @('remote')
    if ($remotesRes.ExitCode -ne 0) {
        Fail-Safely "Unable to inspect Git remotes: $($remotesRes.Output)"
    }
    $remoteNames = @($remotesRes.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    if ($remoteNames -contains "origin") {
        $originExists = $true
        $originUrlRes = Invoke-GitSafe @('remote', 'get-url', 'origin')
        if ($originUrlRes.ExitCode -ne 0) {
            Fail-Safely "Remote 'origin' exists but its URL could not be read: $($originUrlRes.Output)"
        }
        $originUrl = $originUrlRes.Output
        if ((Normalize-GitUrl $originUrl) -ne (Normalize-GitUrl $RepoRemoteUrl)) {
            $originMismatch = $true
            Write-Host "      [WARN] Remote 'origin' currently points to: $originUrl" -ForegroundColor Yellow
            Write-Host "             Expected target repository URL    : $RepoRemoteUrl" -ForegroundColor Yellow
            if ($DryRun) {
                Fail-Safely "Existing remote 'origin' points to '$originUrl' instead of '$RepoRemoteUrl'. Explicit confirmation required to change it."
            }
        } else {
            Write-Host "      Remote 'origin' verified: $originUrl" -ForegroundColor Green
        }
    } else {
        Write-Host "      Remote 'origin' is not configured yet (will be added as $RepoRemoteUrl upon publish)." -ForegroundColor Yellow
    }

    Write-Host ("      Branch: " + $(if ($currentBranch) { $currentBranch } else { "$TargetBranch (unborn)" }) + $(if ($hasExistingCommits) { " [existing history]" } else { " [initialized, 0 commits]" }))
} else {
    Write-Host "      Local .git directory does not exist yet (will initialize '$TargetBranch' upon publish)." -ForegroundColor Yellow
}

$nameRes = Invoke-GitSafe @('config', 'user.name')
$emailRes = Invoke-GitSafe @('config', 'user.email')
$gitUserName = $nameRes.Output
$gitUserEmail = $emailRes.Output
if (-not $gitUserName -or -not $gitUserEmail) {
    if ($DryRun) {
        Write-Host "      [WARN] Git author identity (user.name / user.email) is not configured yet." -ForegroundColor Yellow
    } else {
        Fail-Safely "Git author identity is missing. Configure it once using:`n  git config --global user.name `"Your Name`"`n  git config --global user.email `"your-email@example.com`""
    }
} else {
    Write-Host "      Git author: $gitUserName <$gitUserEmail>"
}

# -----------------------------------------------------------------------------
# 3. Verify Remote Reachability & Existing Remote Content (Read-Only)
# -----------------------------------------------------------------------------
Write-Host "[3/8] Querying target GitHub remote..." -ForegroundColor Cyan
$lsRemoteRes = Invoke-GitSafe @('ls-remote', $RepoRemoteUrl, "refs/heads/$TargetBranch")
$remoteReachable = ($lsRemoteRes.ExitCode -eq 0)
$remoteMainSha = $null
if ($remoteReachable -and $lsRemoteRes.Lines.Count -gt 0) {
    $firstLine = $lsRemoteRes.Lines[0].Trim()
    if ($firstLine -match '^([0-9a-f]{40})\s+') {
        $remoteMainSha = $Matches[1]
        Write-Host "      Remote origin/$TargetBranch exists (HEAD: $($remoteMainSha.Substring(0,8)))." -ForegroundColor Green
    } else {
        Write-Host "      Remote repository is reachable and currently empty on branch '$TargetBranch'." -ForegroundColor Green
    }
} elseif ($remoteReachable) {
    Write-Host "      Remote repository is reachable (branch '$TargetBranch' not created yet)." -ForegroundColor Green
} else {
    if ($DryRun) {
        Write-Host "      [WARN] Could not contact remote ($($lsRemoteRes.Output)). Authentication or network may be needed before push." -ForegroundColor Yellow
    } else {
        Fail-Safely "Failed to reach remote '$RepoRemoteUrl'. Check network connectivity and GitHub authentication.`nDetails: $($lsRemoteRes.Output)"
    }
}

# -----------------------------------------------------------------------------
# 4. Evaluate Files to Upload & Excluded Files via Real Git .gitignore Engine
# -----------------------------------------------------------------------------
Write-Host "[4/8] Evaluating .gitignore rules and candidate upload files..." -ForegroundColor Cyan
$candidateFiles = @()
$excludedEntries = @()

if ($hasGitRepo) {
    $lsFilesRes = Invoke-GitSafe @('ls-files', '-c', '-o', '--exclude-standard')
    $delRes = Invoke-GitSafe @('ls-files', '-d')
    $deletedSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($d in $delRes.Lines) { if ($d) { [void]$deletedSet.Add($d) } }
    foreach ($f in $lsFilesRes.Lines) {
        if ($f -and (-not $deletedSet.Contains($f)) -and (Test-Path (Join-Path $ProjectRoot $f))) {
            $candidateFiles += $f
        }
    }
    $exRes = Invoke-GitSafe @('ls-files', '-o', '-i', '--exclude-standard', '--directory')
    $excludedEntries = @($exRes.Lines)
} else {
    $tempGitDir = Join-Path $env:TEMP ("threatix_preflight_" + [guid]::NewGuid().ToString("N"))
    try {
        $null = Invoke-GitSafe @('init', '-q', '--bare', $tempGitDir)
        $candRes = Invoke-GitSafe @("--git-dir=$tempGitDir", "--work-tree=$ProjectRoot", 'ls-files', '-o', '--exclude-standard')
        $exRes = Invoke-GitSafe @("--git-dir=$tempGitDir", "--work-tree=$ProjectRoot", 'ls-files', '-o', '-i', '--exclude-standard', '--directory')
        $candidateFiles = @($candRes.Lines)
        $excludedEntries = @($exRes.Lines)
    } finally {
        if (Test-Path $tempGitDir) {
            Remove-Item -Path $tempGitDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

$candidateFiles = $candidateFiles | Sort-Object -Unique
if (-not $candidateFiles -or $candidateFiles.Count -eq 0) {
    Fail-Safely "No uploadable files detected after applying .gitignore rules."
}

# -----------------------------------------------------------------------------
# 5. Secret, Credential & Sensitive File Checks
# -----------------------------------------------------------------------------
Write-Host "[5/8] Scanning candidate files for secrets, credentials, and banned files..." -ForegroundColor Cyan
$bannedPathPatterns = @(
    '(^|/)\.env$',
    '(^|/)\.env\.(?!example$)[^/]+$',
    '(^|/)API\.env$',
    '\.(key|pem|p12|pfx|crt)$',
    '\.(db|sqlite|sqlite3|db-wal|db-shm|db-journal)$',
    '(^|/)\.cybershield_pids\.json$',
    '(^|/)(node_modules|\.venv|venv|__pycache__|\.pytest_cache|\.mypy_cache|dist|build|coverage)(/|$)'
)

$secretLineRegexes = @(
    @{ Name = "OpenAI-style secret key";      Pattern = 'sk-[A-Za-z0-9]{20,}' },
    @{ Name = "Groq API key";                 Pattern = 'gsk_[A-Za-z0-9]{20,}' },
    @{ Name = "Google API key";               Pattern = 'AIza[0-9A-Za-z\-_]{30,}' },
    @{ Name = "GitHub personal access token"; Pattern = 'ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}' },
    @{ Name = "PEM private key block";        Pattern = '-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----' },
    @{ Name = "Hardcoded secret assignment";  Pattern = '(?i)^[ \t]*(?:export[ \t]+)?(?:GROQ_API_KEY|GEMINI_API_KEY|OPENAI_API_KEY|URLHAUS_AUTH_KEY|PHISHTANK_APP_KEY|GENIFFY_API_KEY|BLOCKCHAIN_PRIVATE_KEY|DEPLOYER_PRIVATE_KEY|REGISTRAR_PRIVATE_KEY)[ \t]*[:=][ \t]*[''"]?(?!your_|placeholder|0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80)[A-Za-z0-9_\-]{20,}[''"]?[ \t]*$' }
)

$textExtensions = @('.py', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.json', '.md', '.txt', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.bat', '.cmd', '.ps1', '.sh', '.html', '.css', '.sol', '.example')
$securityViolations = New-Object System.Collections.Generic.List[string]

foreach ($rel in $candidateFiles) {
    $norm = $rel.Replace('\', '/')
    foreach ($bp in $bannedPathPatterns) {
        if ($norm -match $bp) {
            $securityViolations.Add("Sensitive/excluded path matched in upload list: $norm (rule: $bp)")
        }
    }

    $full = Join-Path $ProjectRoot $rel
    if (-not (Test-Path $full -PathType Leaf)) { continue }
    $ext = [System.IO.Path]::GetExtension($full).ToLowerInvariant()
    if (($textExtensions -contains $ext) -or ($norm -like '*.env*')) {
        if ($norm -eq 'scripts/publish_to_github.ps1' -or $norm -eq 'backend/tests/security_audit.py') { continue }
        $lines = Get-Content -Path $full -ErrorAction SilentlyContinue
        if ($lines) {
            for ($idx = 0; $idx -lt $lines.Count; $idx++) {
                $lineText = $lines[$idx]
                foreach ($rule in $secretLineRegexes) {
                    if ($lineText -match $rule.Pattern) {
                        $securityViolations.Add("Potential secret ($($rule.Name)) detected in: $norm line $($idx + 1)")
                    }
                }
            }
        }
    }
}

if ($securityViolations.Count -gt 0) {
    Write-Host ""
    foreach ($v in $securityViolations) {
        Write-Host "  [SECURITY BLOCK] $v" -ForegroundColor Red
    }
    Fail-Safely "Security scan detected $($securityViolations.Count) violation(s). Remove secrets or update .gitignore before publishing."
}
Write-Host "      Passed secret & sensitive-file scan ($($candidateFiles.Count) files checked, 0 violations)." -ForegroundColor Green

# -----------------------------------------------------------------------------
# 6. Check File Sizes (GitHub 50 MB Warn / 100 MB Hard Limit)
# -----------------------------------------------------------------------------
Write-Host "[6/8] Checking file sizes..." -ForegroundColor Cyan
$sizeInfos = @()
$oversizeFiles = @()
$warnLargeFiles = @()

foreach ($rel in $candidateFiles) {
    $full = Join-Path $ProjectRoot $rel
    if (Test-Path $full -PathType Leaf) {
        $len = (Get-Item $full).Length
        $sizeInfos += [PSCustomObject]@{ Path = $rel; Bytes = $len }
        if ($len -ge 100MB) {
            $oversizeFiles += "$rel ($([math]::Round($len/1MB,2)) MB)"
        } elseif ($len -ge 50MB) {
            $warnLargeFiles += "$rel ($([math]::Round($len/1MB,2)) MB)"
        }
    }
}

if ($oversizeFiles.Count -gt 0) {
    Fail-Safely ("Files exceed GitHub's 100 MB hard limit: " + ($oversizeFiles -join ", "))
}
if ($warnLargeFiles.Count -gt 0) {
    Write-Host ("      [WARN] Files >= 50 MB detected: " + ($warnLargeFiles -join ", ")) -ForegroundColor Yellow
}
$totalBytes = ($sizeInfos | Measure-Object -Property Bytes -Sum).Sum
$largest = $sizeInfos | Sort-Object Bytes -Descending | Select-Object -First 5
Write-Host ("      Total upload size: {0:N2} MB across {1} files." -f ($totalBytes / 1MB), $candidateFiles.Count) -ForegroundColor Green
Write-Host "      Largest candidate files:"
foreach ($item in $largest) {
    Write-Host ("        - {0,-65} {1,8:N1} KB" -f $item.Path, ($item.Bytes / 1KB))
}

# -----------------------------------------------------------------------------
# 7. Display Upload File List & Excluded Summary
# -----------------------------------------------------------------------------
Write-Host "[7/8] Files staged/queued for GitHub upload ($($candidateFiles.Count) files):" -ForegroundColor Cyan
foreach ($f in $candidateFiles) {
    Write-Host "      + $f"
}

Write-Host ""
Write-Host "      Excluded paths ignored by .gitignore ($($excludedEntries.Count) top-level entries):" -ForegroundColor DarkYellow
if ($excludedEntries.Count -eq 0) {
    Write-Host "        (none detected on disk right now)"
} else {
    foreach ($ex in $excludedEntries) {
        Write-Host "      - $ex" -ForegroundColor DarkGray
    }
}

# Determine if working tree has changes to commit
$needCommit = $true
if ($hasGitRepo -and $hasExistingCommits) {
    $statusRes = Invoke-GitSafe @('status', '--porcelain')
    if (-not $statusRes.Output) {
        $needCommit = $false
    }
}

# Determine commit message
if (-not $CommitMessage) {
    if (-not $hasExistingCommits) {
        $CommitMessage = $DefaultInitialCommit
    } else {
        $CommitMessage = $DefaultUpdateCommit
    }
}

Write-Host ""
Write-Header "PUBLISH SUMMARY"
Write-Host "  Repository : $RepoWebUrl"
Write-Host "  Branch     : $TargetBranch"
Write-Host "  Files      : $($candidateFiles.Count) approved file(s)"
Write-Host "  Excluded   : $($excludedEntries.Count) ignored path(s)"
Write-Host ("  Commit Msg : " + $(if ($needCommit) { $CommitMessage } else { "(no working-tree changes; push existing commits if ahead)" }))

if ($DryRun) {
    Write-Host ""
    Write-Host "[DRY-RUN COMPLETE] Preflight validation passed. No files were committed or pushed." -ForegroundColor Green
    exit 0
}

# If repo has commits and nothing changed locally AND already synced with origin/main
if ($hasGitRepo -and $hasExistingCommits -and (-not $needCommit)) {
    $localHeadRes = Invoke-GitSafe @('rev-parse', 'HEAD')
    if ($remoteMainSha -and ($localHeadRes.Output -eq $remoteMainSha)) {
        Write-Host ""
        Write-Host "[UP TO DATE] Working tree is clean and local '$TargetBranch' matches origin/$TargetBranch. No new commit necessary." -ForegroundColor Green
        exit 0
    }
}

if ($hasExistingCommits -and $needCommit -and ($PSBoundParameters.ContainsKey('CommitMessage') -eq $false)) {
    Write-Host ""
    $customInput = Read-Host "Enter commit message (press Enter to use '$CommitMessage')"
    if ($customInput -and $customInput.Trim()) {
        $CommitMessage = $customInput.Trim()
    }
}

# -----------------------------------------------------------------------------
# 8. Explicit Confirmation -> Safe Init/Origin -> Commit -> Merge -> Push
# -----------------------------------------------------------------------------
if ($originMismatch) {
    Write-Host ""
    Write-Host "[ORIGIN MISMATCH] Local remote 'origin' currently points to: $originUrl" -ForegroundColor Yellow
    Write-Host "                  Expected target repository URL         : $RepoRemoteUrl" -ForegroundColor Yellow
    $originConfirm = Read-Host "Type UPDATE_ORIGIN to update 'origin' URL before publishing (anything else cancels)"
    if ($originConfirm -cne "UPDATE_ORIGIN") {
        Fail-Safely "Origin URL mismatch was not approved for update. Existing remote '$originUrl' left untouched."
    }
}

Write-Host ""
$confirm = Read-Host "Type YES to commit and push to $RepoWebUrl ($TargetBranch)"
if ($confirm -cne "YES") {
    Write-Host ""
    Write-Host "[CANCELLED] Explicit 'YES' not received. Nothing was committed or pushed." -ForegroundColor Yellow
    exit 0
}

# Step 8.1: Initialize repository on 'main' if .git does not exist
if (-not (Test-Path (Join-Path $ProjectRoot ".git"))) {
    Write-Host "[RUN] Initializing local Git repository on branch '$TargetBranch'..." -ForegroundColor Cyan
    $initRes = Invoke-GitSafe @('init', '-b', $TargetBranch)
    if ($initRes.ExitCode -ne 0) { Fail-Safely "git init failed: $($initRes.Output)" }
}

# Step 8.2: Inspect remotes safely using `git remote` and configure `origin`
$remotesAfterRes = Invoke-GitSafe @('remote')
if ($remotesAfterRes.ExitCode -ne 0) { Fail-Safely "Failed to list Git remotes: $($remotesAfterRes.Output)" }
$remotesAfter = @($remotesAfterRes.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })

if ($remotesAfter -notcontains "origin") {
    Write-Host "[RUN] Adding remote 'origin' -> $RepoRemoteUrl..." -ForegroundColor Cyan
    $addRes = Invoke-GitSafe @('remote', 'add', 'origin', $RepoRemoteUrl)
    if ($addRes.ExitCode -ne 0) { Fail-Safely "git remote add origin failed: $($addRes.Output)" }
} elseif ($originMismatch) {
    Write-Host "[RUN] Updating approved remote 'origin' -> $RepoRemoteUrl..." -ForegroundColor Cyan
    $setRes = Invoke-GitSafe @('remote', 'set-url', 'origin', $RepoRemoteUrl)
    if ($setRes.ExitCode -ne 0) { Fail-Safely "git remote set-url origin failed: $($setRes.Output)" }
}

# Step 8.3: Verify configured remote URL after setup
$verifyOriginRes = Invoke-GitSafe @('remote', 'get-url', 'origin')
if ($verifyOriginRes.ExitCode -ne 0 -or ((Normalize-GitUrl $verifyOriginRes.Output) -ne (Normalize-GitUrl $RepoRemoteUrl))) {
    Fail-Safely "Remote 'origin' verification failed. Expected '$RepoRemoteUrl', got '$($verifyOriginRes.Output)'."
}
Write-Host "[OK] Remote 'origin' verified: $($verifyOriginRes.Output)" -ForegroundColor Green

# Step 8.4: Stage and commit only if changes exist (avoiding empty or duplicate commits)
$headNow = Invoke-GitSafe @('rev-parse', '--verify', 'HEAD')
$statusNow = Invoke-GitSafe @('status', '--porcelain')
if (($headNow.ExitCode -ne 0) -or $statusNow.Output) {
    Write-Host "[RUN] Staging approved files (git add -A)..." -ForegroundColor Cyan
    $addFilesRes = Invoke-GitSafe @('add', '-A')
    if ($addFilesRes.ExitCode -ne 0) { Fail-Safely "git add failed: $($addFilesRes.Output)" }

    $cachedStatus = Invoke-GitSafe @('diff', '--cached', '--name-only')
    if ($cachedStatus.Lines.Count -gt 0) {
        Write-Host "[RUN] Creating commit: $CommitMessage" -ForegroundColor Cyan
        $commitRes = Invoke-GitSafe @('commit', '-m', $CommitMessage)
        if ($commitRes.ExitCode -ne 0) { Fail-Safely "git commit failed: $($commitRes.Output)" }
    } else {
        Write-Host "[INFO] Nothing new staged to commit." -ForegroundColor Cyan
    }
}

# Step 8.5: Fetch origin/$TargetBranch and merge safely (preserving remote LICENSE)
if ($remoteMainSha) {
    Write-Host "[RUN] Fetching origin/$TargetBranch..." -ForegroundColor Cyan
    $fetchRes = Invoke-GitSafe @('fetch', 'origin', $TargetBranch)
    if ($fetchRes.ExitCode -ne 0) { Fail-Safely "git fetch origin $TargetBranch failed: $($fetchRes.Output)" }

    $mergeBaseRes = Invoke-GitSafe @('merge-base', 'HEAD', "origin/$TargetBranch")
    if ($mergeBaseRes.ExitCode -ne 0) {
        Write-Host "[RUN] Merging unrelated remote history cleanly (preserving existing remote LICENSE)..." -ForegroundColor Cyan
        $mergeRes = Invoke-GitSafe @('merge', "origin/$TargetBranch", '--allow-unrelated-histories', '--no-edit')
        if ($mergeRes.ExitCode -ne 0) {
            $null = Invoke-GitSafe @('merge', '--abort')
            Fail-Safely "Merge conflict detected against remote origin/$TargetBranch. Aborted merge cleanly; resolve conflicts manually before pushing.`nDetails: $($mergeRes.Output)"
        }
    } else {
        $behindRes = Invoke-GitSafe @('rev-list', '--count', "HEAD..origin/$TargetBranch")
        $behindCount = if ($behindRes.ExitCode -eq 0 -and $behindRes.Output -match '^\d+$') { [int]$behindRes.Output } else { 0 }
        if ($behindCount -gt 0) {
            Write-Host "[RUN] Integrating $behindCount remote commit(s) safely..." -ForegroundColor Cyan
            $mergeRes = Invoke-GitSafe @('merge', "origin/$TargetBranch", '--no-edit')
            if ($mergeRes.ExitCode -ne 0) {
                $null = Invoke-GitSafe @('merge', '--abort')
                Fail-Safely "Merge conflict detected while integrating remote origin/$TargetBranch. Aborted merge cleanly.`nDetails: $($mergeRes.Output)"
            }
        }
    }
}

# Step 8.6: Push safely (non-force) and verify remote HEAD matches local HEAD
Write-Host "[RUN] Pushing to origin/$TargetBranch (non-force)..." -ForegroundColor Cyan
$pushRes = Invoke-GitSafe @('push', '-u', 'origin', $TargetBranch)
if ($pushRes.ExitCode -ne 0) {
    Fail-Safely "git push failed. Check GitHub credentials/authentication or branch rules.`nDetails: $($pushRes.Output)"
}

$localHeadFinal = (Invoke-GitSafe @('rev-parse', 'HEAD')).Output
$remoteCheckRes = Invoke-GitSafe @('ls-remote', 'origin', "refs/heads/$TargetBranch")
if ($remoteCheckRes.ExitCode -eq 0 -and $remoteCheckRes.Output -match "^$localHeadFinal\s+") {
    Write-Header "PUBLISH SUCCESSFUL"
    Write-Host "  Local HEAD  : $localHeadFinal" -ForegroundColor Green
    Write-Host "  Remote HEAD : $localHeadFinal (verified on origin/$TargetBranch)" -ForegroundColor Green
    Write-Host "  GitHub URL  : $RepoWebUrl" -ForegroundColor Cyan
} else {
    Fail-Safely "Push completed, but remote SHA verification did not match local HEAD ($localHeadFinal)."
}
