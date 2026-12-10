# Run SOCify's tests on Linux, as CI does, from a Windows checkout: the isolated analysis service in its own hardened
# container, the tests in a second container without network, the working tree copied in. See run_tests_docker.sh.
#
#   .\scripts\run_tests_docker.ps1 fast tests/integration/test_containment.py -x
#   .\scripts\run_tests_docker.ps1 unit
#   .\scripts\run_tests_docker.ps1 e2e
#   .\scripts\run_tests_docker.ps1 e2e tests/e2e/test_containment_panel.py
#   .\scripts\run_tests_docker.ps1 geometry
param(
    [ValidateSet("fast", "unit", "e2e", "geometry")][string]$Mode = "fast",
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$PytestArgs = @()
)
$ErrorActionPreference = "Stop"
$workers = if ($env:SOCIFY_E2E_WORKERS) { $env:SOCIFY_E2E_WORKERS } else { "4" }
# The tests run on Linux: a path typed the Windows way (tests\e2e\test_x.py, .\tests\...) reaches pytest with forward
# slashes, or pytest would look for a file with backslashes in its name.
$PytestArgs = @($PytestArgs | ForEach-Object { if ($_ -match '^(\.\\)?tests\\') { ($_ -replace '^\.\\', '') -replace '\\', '/' } else { $_ } })
switch ($Mode) {
    "unit" { $PytestArgs = @("-n", "auto", "--cov=socify", "--cov-branch", "--cov-report=term-missing:skip-covered", "--cov-fail-under=90") + $PytestArgs }
    "e2e" {
        # The whole browser suite unless a test path is given: "e2e tests/e2e/test_x.py" runs that file alone. pytest
        # itself decides what a path is: testpaths applies only when none is given.
        $PytestArgs = @("-m", "e2e", "-n", $workers, "--dist", "loadscope", "-o", "testpaths=tests/e2e") + $PytestArgs
    }
    "geometry" { $PytestArgs = @("-m", "e2e", "-n", $workers, "tests/e2e/test_visual_geometry_audit.py") + $PytestArgs }
}
# Shows the pytest arguments a mode builds, one per line, without starting anything (tests/unit/test_deployment_transport.py).
if ($env:SOCIFY_TESTS_SHOW_ARGS -eq "1") { $PytestArgs | ForEach-Object { Write-Output $_ }; exit 0 }
# A script run from a prompt shares the session: an environment variable or a location it set would outlive it, and a
# COMPOSE_PROJECT_NAME left behind would put the next `docker compose up` of the real stack into the test project. So
# the project is named on each command line, and the location is restored when the run ends.
$compose = @("compose", "--project-name", "socify-test", "-f", "docker-compose.test.yml")
# Behind a proxy that re-signs TLS, SOCIFY_BUILD_CA names the CA bundle: the images take it as their build_ca secret
# (docker-compose.test.build-ca.yml, docs/operations.md). Unset, the build is the usual one.
if ($env:SOCIFY_BUILD_CA) { $compose += @("-f", "docker-compose.test.build-ca.yml") }
$scratch = Join-Path ([IO.Path]::GetTempPath()) ("socify-test-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $scratch | Out-Null
$snapshot = Join-Path $scratch "socify-tree.tar"
$status = 1
$clock = [Diagnostics.Stopwatch]::StartNew()
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    & docker @compose build --quiet; if ($LASTEXITCODE) { throw "image build failed" }
    & docker @compose up --detach --wait tests; if ($LASTEXITCODE) { throw "test stack did not start" }
    & python -m tools.test_snapshot $snapshot; if ($LASTEXITCODE) { throw "snapshot failed" }
    $container = (& docker @compose ps --quiet tests).Trim()
    # Windows PowerShell pipes text, not bytes: the tar reaches docker cp as standard input of its own process.
    $copy = Start-Process docker -ArgumentList @("cp", "--archive", "-", "${container}:/work") -RedirectStandardInput $snapshot -NoNewWindow -Wait -PassThru
    if ($copy.ExitCode) { throw "copying the tree into the test container failed" }
    Write-Host "ready in $([int]$clock.Elapsed.TotalSeconds) s; running: pytest $($PytestArgs -join ' ')"
    # The image carries the production service settings; the tests run with the development defaults, as in CI.
    & docker @compose exec -T tests env -u SOCIFY_ENV -u SOCIFY_DATABASE -u SOCIFY_HOST -u SOCIFY_PORT python -m pytest -q @PytestArgs
    $status = $LASTEXITCODE
    Write-Host "pytest exit $status after $([int]$clock.Elapsed.TotalSeconds) s"
}
finally {
    # Windows PowerShell 5.1 turns each line a native command writes to a redirected stderr into an error record, and
    # under "Stop" the first one ends this block: compose writes its progress there, so the clean-up runs with
    # "Continue", or the stack, the snapshot and pytest's exit status would be left behind.
    $ErrorActionPreference = "Continue"
    & docker @compose down --volumes --remove-orphans *> $null
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
    Pop-Location
}
exit $status
