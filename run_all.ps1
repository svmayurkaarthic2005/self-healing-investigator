# Investigate every incident bundle: .\run_all.ps1 [folder] [--no-model] [--copy-to DIR]
# Checks Python, makes .venv, installs requirements.txt, then runs run_all.py. Nothing else is changed.
$here = $PSScriptRoot
$check = "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
$python = $null
foreach ($name in "python", "py", "python3") {
    if (Get-Command $name -ErrorAction SilentlyContinue) {
        & $name -c $check
        if ($LASTEXITCODE -eq 0) { $python = $name; break }
    }
}
if (-not $python) { Write-Host "Python 3.11 or newer is needed; none was found."; exit 1 }

$venv = Join-Path $here ".venv"
if (-not (Test-Path (Join-Path $venv "pyvenv.cfg"))) {
    Write-Host "Creating .venv"
    & $python -m venv $venv
    if ($LASTEXITCODE -ne 0) { Write-Host "Could not create the virtual environment."; exit 1 }
}
$py = Join-Path $venv "Scripts\python.exe"
if (-not (Test-Path $py)) { $py = Join-Path $venv "bin/python" }  # PowerShell on Linux or macOS
& $py -c $check
if ($LASTEXITCODE -ne 0) { Write-Host "The Python in .venv is older than 3.11; delete .venv and run again."; exit 1 }

Write-Host "Installing requirements.txt"
& $py -m pip install --quiet --disable-pip-version-check -r (Join-Path $here "requirements.txt")
if ($LASTEXITCODE -ne 0) { Write-Host "Could not install requirements.txt."; exit 1 }

& $py -B (Join-Path $here "run_all.py") @args
exit $LASTEXITCODE
