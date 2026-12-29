param(
  [int]$Port = 4173,
  [switch]$NoOpen
)

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot '..\..')
Set-Location $repoRoot

$env:DEMO_PORT = "$Port"
$extraArgs = @()
if ($NoOpen) {
  $extraArgs += '--no-open'
}

$tsxCmd = Join-Path $repoRoot 'node_modules\.bin\tsx.cmd'
if (Test-Path $tsxCmd) {
  & $tsxCmd 'bench\ml-demo\server.ts' @extraArgs
} else {
  & npx tsx 'bench\ml-demo\server.ts' @extraArgs
}
