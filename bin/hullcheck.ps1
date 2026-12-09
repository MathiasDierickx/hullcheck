# hullcheck via Docker Desktop (Windows PowerShell or pwsh).
#   .\hullcheck.ps1 [repo] [options]        report lands in <repo>\.hullcheck\
param([string]$Target = ".", [Parameter(ValueFromRemainingArguments = $true)] $Rest)
$ErrorActionPreference = "Stop"
$Image = if ($env:HULLCHECK_IMAGE) { $env:HULLCHECK_IMAGE } else { "ghcr.io/mathiasdierickx/hullcheck:latest" }
if ($Target.StartsWith("-")) { $Rest = @($Target) + $Rest; $Target = "." }
$Full = (Resolve-Path $Target).Path
# A GitHub token raises the rate limit for maintainer advisories; only sent to api.github.com.
if (-not $env:GITHUB_TOKEN -and (Get-Command gh -ErrorAction SilentlyContinue)) {
  $env:GITHUB_TOKEN = (gh auth token 2>$null)
}
docker run --rm --pull always -v "${Full}:/src" -v hullcheck-cache:/cache `
  -e "HULLCHECK_HOST_OUT=$Full\.hullcheck\report.html" -e GITHUB_TOKEN $Image /src @Rest
exit $LASTEXITCODE
