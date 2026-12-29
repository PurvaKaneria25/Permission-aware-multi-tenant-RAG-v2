<#
.SYNOPSIS
    Runs Sprint 2 security guardrails locally:
      - Spring Boot ArchUnit + Security unit tests
      - PITest mutation testing scoped to com.rag.v2.security.* and com.rag.v2.rls.*
      - FastAPI security pytest suite (+ coverage for app/security)
      - mutmut check (runs if available, or prints WSL/CI hint on native Windows)
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$BackendDir = Join-Path $RepoRoot "backend"
$AiServiceDir = Join-Path $RepoRoot "ai-service"

function Resolve-Maven {
    $cmd = Get-Command mvn -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $mvnw = Join-Path $BackendDir "mvnw.cmd"
    if (Test-Path $mvnw) { return $mvnw }

    $wrapperRoot = Join-Path $env:USERPROFILE ".m2\wrapper\dists"
    if (Test-Path $wrapperRoot) {
        $found = Get-ChildItem -Path $wrapperRoot -Filter "mvn.cmd" -Recurse -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($found) { return $found.FullName }
    }

    throw "Maven (mvn) not found on PATH or in %USERPROFILE%\.m2\wrapper\dists."
}

$Mvn = Resolve-Maven
Write-Host "=== [1/4] Spring Boot Tests + ArchUnit ===" -ForegroundColor Cyan
Write-Host "Using Maven: $Mvn"
Push-Location $BackendDir
try {
    & $Mvn -B test
    if ($LASTEXITCODE -ne 0) { throw "Maven tests / ArchUnit failed (exit $LASTEXITCODE)" }

    Write-Host "`n=== [2/4] PITest Mutation Testing (security.* & rls.*) ===" -ForegroundColor Cyan
    & $Mvn -B org.pitest:pitest-maven:mutationCoverage
    if ($LASTEXITCODE -ne 0) { throw "PITest mutation coverage failed (exit $LASTEXITCODE)" }
    Write-Host "PITest HTML report: $BackendDir\target\pit-reports\index.html" -ForegroundColor Green
} finally {
    Pop-Location
}

Write-Host "`n=== [3/4] FastAPI Security Tests (pytest) ===" -ForegroundColor Cyan
Push-Location $AiServiceDir
try {
    python -m pytest --cov=app/security --cov-report=term-missing
    if ($LASTEXITCODE -ne 0) { throw "FastAPI pytest suite failed (exit $LASTEXITCODE)" }

    Write-Host "`n=== [4/4] Python Mutation Testing (mutmut) ===" -ForegroundColor Cyan
    $mutmut = Get-Command mutmut -ErrorAction SilentlyContinue
    if ($mutmut -and $IsLinux) {
        & mutmut run
        if ($LASTEXITCODE -ne 0) { throw "mutmut failed (exit $LASTEXITCODE)" }
    } else {
        Write-Host "NOTE: mutmut requires POSIX fork() and is not supported natively on Windows." -ForegroundColor Yellow
        Write-Host "      Config is ready in ai-service/pyproject.toml ([tool.mutmut])." -ForegroundColor Yellow
        Write-Host "      Run in WSL/Linux/CI: cd ai-service && mutmut run" -ForegroundColor Yellow
    }
} finally {
    Pop-Location
}

Write-Host "`nAll Sprint 2 local security checks passed." -ForegroundColor Green
