param(
    [string]$Output = "$PSScriptRoot/../certs",
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$project = Join-Path $repoRoot "Tools/CertificateProvisioner/CertificateProvisioner.csproj"

if (-not (Test-Path $project)) {
    throw "CertificateProvisioner project not found at $project"
}

$outputPath = Resolve-Path -LiteralPath $Output -ErrorAction SilentlyContinue
if (-not $outputPath) {
    New-Item -ItemType Directory -Path $Output -Force | Out-Null
    $outputPath = Resolve-Path -LiteralPath $Output
}

Write-Host "Ensuring certificate assets at $outputPath" -ForegroundColor Cyan

$argsList = @("--output", $outputPath)
if ($Force) {
    $argsList += "--force"
}

dotnet run --project $project -- @argsList

