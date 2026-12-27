param([int]$Vus = 50, [string]$Duration = '10m', [switch]$LeaveRunning, [string]$Python = 'python', [switch]$Published)
$ErrorActionPreference = 'Stop'
if ($Vus -lt 1 -or $Vus -gt 50) { throw 'Vus must be 1–50' }
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
$envFile = Join-Path $root 'deploy/compose/ci/compose.env'
$compose = @('compose', '--env-file', $envFile, '-p', 'ai-order-perf', '-f', 'compose.yaml', '-f', 'deploy/compose/isolated.yml')
if ($Published) { $compose += @('-f', 'deploy/compose/published.yml') }
$results = Join-Path $root 'load/results'
$projectLabel = 'label=com.docker.compose.project=ai-order-perf'
foreach ($kind in 'container', 'volume', 'network') {
    $argsList = @($kind, 'ls', '-q', '--filter', $projectLabel)
    if ($kind -eq 'container') { $argsList += '--all' }
    $existing = & docker @argsList
    if ($LASTEXITCODE -ne 0) { throw "Could not inspect perf $kind resources" }
    if ($existing) { throw "Existing ai-order-perf $kind resources must be reviewed before starting" }
}
New-Item -ItemType Directory -Force -Path $results | Out-Null
if (-not $Published) {
    & docker @compose build gateway agent
    if ($LASTEXITCODE -ne 0) { throw 'Could not build the applications' }
}
try {
    & docker @compose up -d --wait mysql redis
    if ($LASTEXITCODE -ne 0) { throw 'Perf dependencies failed' }
    & (Join-Path $PSScriptRoot 'operations/provision-db-user.ps1') -ProjectName ai-order-perf -EnvPath $envFile
    & docker @compose up --no-build -d --wait --wait-timeout 180
    if ($LASTEXITCODE -ne 0) { throw 'Perf application failed readiness' }
    $sessions = & $Python scripts/acceptance/prepare-load-users.py --project ai-order-perf --count $Vus --output -
    if ($LASTEXITCODE -ne 0) { throw 'Could not prepare independent sessions' }
    $sessions | & docker run --rm -i --network ai-order-perf_web --tmpfs /fixtures:mode=1777 `
        -v "${root}/load/k6-order-flow.js:/scripts/k6-order-flow.js:ro" -v "${results}:/results" `
        -e BASE_URL=http://gateway:9090 -e "VUS=$Vus" -e "DURATION=$Duration" --entrypoint sh `
        grafana/k6@sha256:a98db15eb83dfc4dbded9653a15f53557c011400019eba715a9cd15b0ab709d9 `
        -ec 'umask 077; cat > /fixtures/bench-users.json; exec k6 run /scripts/k6-order-flow.js'
    $k6Exit = $LASTEXITCODE
    & $Python scripts/check-load-invariants.py --project ai-order-perf --env-file $envFile --output "$results/stock-invariants.json"
    if ($LASTEXITCODE -ne 0) { throw 'Post-load inventory invariants failed' }
    if ($k6Exit -ne 0) { throw 'k6 request/consistency/performance thresholds failed' }
    Write-Host "Isolated load test passed: $results"
}
finally {
    if (-not $LeaveRunning) {
        & docker @compose down -v
        if ($LASTEXITCODE -ne 0) { throw 'Could not retire ai-order-perf services and volumes' }
    }
}
