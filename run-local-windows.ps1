$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Backend = Join-Path $Root 'backend'
$Frontend = Join-Path $Root 'frontend'

if (-not (Get-Command py -ErrorAction SilentlyContinue)) { throw 'Python Launcher (py) is required. Install Python 3.12 or newer.' }
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw 'Node.js/npm is required. Install Node.js 20 or newer.' }

if (-not (Test-Path (Join-Path $Backend '.venv\Scripts\python.exe'))) {
  Push-Location $Backend
  py -3 -m venv .venv
  Pop-Location
}

$Python = Join-Path $Backend '.venv\Scripts\python.exe'
& $Python -m pip install --upgrade pip
& $Python -m pip install -r (Join-Path $Backend 'requirements.txt')

$Bytes = New-Object byte[] 48
$Rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$Rng.GetBytes($Bytes)
$Rng.Dispose()
$Secret = [Convert]::ToBase64String($Bytes)
$BackendCommand = "`$env:DATABASE_URL='sqlite:///./uaal_dev.db'; `$env:JWT_SECRET='$Secret'; `$env:ENVIRONMENT='development'; `$env:PYTHONPATH='.'; & '.venv\Scripts\python.exe' -m uvicorn app.main:app --reload"
Start-Process powershell -ArgumentList @('-NoExit','-Command',"Set-Location '$Backend'; $BackendCommand")

Push-Location $Frontend
npm install
$env:VITE_API_URL = 'http://localhost:8000/api/v1'
Start-Process powershell -ArgumentList @('-NoExit','-Command',"Set-Location '$Frontend'; `$env:VITE_API_URL='http://localhost:8000/api/v1'; npm run dev")
Pop-Location

Write-Host 'Backend:  http://localhost:8000' -ForegroundColor Green
Write-Host 'Frontend: http://localhost:5173' -ForegroundColor Green
Write-Host 'API docs: http://localhost:8000/docs' -ForegroundColor Green
