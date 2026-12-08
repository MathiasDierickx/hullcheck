# hullcheck via Docker Desktop (Windows PowerShell or pwsh).
#   .\hullcheck.ps1 [repo] [options]        report lands in <repo>\.hullcheck\
param([string]$Target = ".", [Parameter(ValueFromRemainingArguments = $true)] $Rest)
$ErrorActionPreference = "Stop"
$Image = if ($env:HULLCHECK_IMAGE) { $env:HULLCHECK_IMAGE } else { "ghcr.io/mathiasdierickx/hullcheck:latest" }
if ($Target.StartsWith("-")) { $Rest = @($Target) + $Rest; $Target = "." }
$Full = (Resolve-Path $Target).Path
docker run --rm -v "${Full}:/src" -v hullcheck-cache:/cache `
  -e "HULLCHECK_HOST_OUT=$Full\.hullcheck\report.html" $Image /src @Rest
exit $LASTEXITCODE
