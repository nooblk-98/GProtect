# Gather the files the installer places beside gprotect.exe.
param(
  [Parameter(Mandatory)][string]$OpenConnect,
  [ValidateSet('x64', 'arm64')][string]$Architecture = 'x64'
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..\..\..").Path
$target = Join-Path $root 'target\gprotect-windows'
New-Item -ItemType Directory -Force $target | Out-Null

$archive = Join-Path ([IO.Path]::GetTempPath()) 'wintun-0.14.1.zip'
Invoke-WebRequest 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $archive
if ((Get-FileHash $archive).Hash -ne '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51') {
  throw 'The Wintun download does not match its checksum.'
}
$wintun = Join-Path ([IO.Path]::GetTempPath()) 'wintun-0.14.1'
Expand-Archive $archive $wintun -Force

$driver = if ($Architecture -eq 'arm64') { 'arm64' } else { 'amd64' }
Copy-Item "$wintun\wintun\bin\$driver\wintun.dll", "$OpenConnect\bin\*.dll" $target
Copy-Item "$root\target\release\gprotect-tunnel.exe", "$root\target\release\gpauth.exe" $target
