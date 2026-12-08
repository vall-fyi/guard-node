# Guard scanner node installer (Windows): downloads guard-node.exe from Guard, checks it against the signed sha256 list
# and installs it as a Windows service. From an elevated PowerShell:
#   $env:GUARD_ENROLL_TOKEN='get_…'; $env:GUARD_NODE_NAME='office-1'; irm https://guard.vall.fyi/node/install.ps1 | iex
# Optional: $env:GUARD_NODE_PERSPECTIVE, $env:GUARD_NODE_AUTOUPDATE='0', $env:HTTPS_PROXY. SYN/UDP scans need nmap with Npcap.
$ErrorActionPreference = 'Stop'
if (-not $env:GUARD_URL) { $env:GUARD_URL = 'https://guard.vall.fyi' }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run it from an elevated PowerShell (Run as administrator).' }
$tmp = Join-Path $env:TEMP ('guard-node-' + [guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
try {
  $exe = Join-Path $tmp 'guard-node.exe'
  Invoke-WebRequest -UseBasicParsing "$env:GUARD_URL/node/download/windows-amd64" -OutFile $exe
  Invoke-WebRequest -UseBasicParsing "$env:GUARD_URL/node/download/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS')
  Invoke-WebRequest -UseBasicParsing "$env:GUARD_URL/node/download/SHA256SUMS.minisig" -OutFile (Join-Path $tmp 'SHA256SUMS.minisig')
  $want = (Get-Content (Join-Path $tmp 'SHA256SUMS') | Where-Object { $_ -match ' guard-node-windows-amd64\.exe$' }) -split '\s+' | Select-Object -First 1
  $got = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
  if (-not $want -or $want -ne $got) { throw "The download doesn't match SHA256SUMS." }
  & $exe verify (Join-Path $tmp 'SHA256SUMS') (Join-Path $tmp 'SHA256SUMS.minisig') | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "SHA256SUMS isn't signed by Guard's release key." }
  $flags = @()
  if ($env:GUARD_NODE_AUTOUPDATE -eq '0') { $flags += '--no-autoupdate' }
  & $exe install @flags
  if ($LASTEXITCODE -ne 0) { throw 'guard-node install failed.' }
} finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
