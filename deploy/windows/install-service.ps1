# SPDX-License-Identifier: MPL-2.0
<#
.SYNOPSIS
Registers or updates Joy Connect Windows Services with least-privilege settings.
#>
param(
  [string]$BinDir = "C:\Program Files\JoyConnect\bin",
  [string]$ConfigDir = "C:\ProgramData\JoyConnect\config",
  [string]$DataDir = "C:\ProgramData\JoyConnect\data",
  [string]$MasterKeyPath = "C:\ProgramData\JoyConnect\keys\master.key",
  [string]$ServiceAccount = "NT AUTHORITY\SYSTEM",
  [switch]$IncludeMLLPProxy
)

$ErrorActionPreference = "Stop"

# Harden NTFS ACLs per SPEC.md §11.4 (only ServiceAccount, Administrators, and SYSTEM).
function Set-StrictACL {
  param([string]$TargetPath, [bool]$IsDir)
  if ($IsDir -and -not (Test-Path $TargetPath)) {
    New-Item -ItemType Directory -Force -Path $TargetPath | Out-Null
  }
  if (Test-Path $TargetPath) {
    $inherit = if ($IsDir) { "(OI)(CI)F" } else { "F" }
    icacls $TargetPath /inheritance:r /grant:r "*S-1-5-18:$inherit" "*S-1-5-32-544:$inherit" | Out-Null
    if ($ServiceAccount -and $ServiceAccount -ne "NT AUTHORITY\SYSTEM") {
      icacls $TargetPath /grant "${ServiceAccount}:$inherit" | Out-Null
    }
    Write-Host "Applied strict NTFS ACL on $TargetPath"
  }
}

Set-StrictACL -TargetPath $DataDir -IsDir $true
Set-StrictACL -TargetPath (Join-Path $DataDir "tmp") -IsDir $true
Set-StrictACL -TargetPath (Split-Path -Parent $MasterKeyPath) -IsDir $true
if (Test-Path $MasterKeyPath) {
  Set-StrictACL -TargetPath $MasterKeyPath -IsDir $false
}

$services = @(
  @{ Name = "JoyConnectEngine";   Display = "Joy Connect Integration Engine"; Bin = "joy-connect-engine.exe";   Cfg = "joy-connect.toml" },
  @{ Name = "JoyConnectDesigner"; Display = "Joy Connect Designer BFF";       Bin = "joy-connect-designer.exe"; Cfg = "designer.toml" },
  @{ Name = "JoyConnectViewer";   Display = "Joy Connect Viewer BFF";         Bin = "joy-connect-viewer.exe";   Cfg = "viewer.toml" }
)
if ($IncludeMLLPProxy) {
  $services += @{ Name = "JoyConnectMLLPProxy"; Display = "Joy Connect MLLP/TLS Proxy"; Bin = "joy-connect-mllp-proxy.exe"; Cfg = "mllp-proxy.toml" }
}

foreach ($svc in $services) {
  $exe = Join-Path $BinDir $svc.Bin
  $cfg = Join-Path $ConfigDir $svc.Cfg
  if (-not (Test-Path $exe)) {
    throw "Executable not found: $exe"
  }
  $binPath = "`"$exe`" serve --config `"$cfg`""
  $existing = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
  if ($existing) {
    sc.exe config $svc.Name binPath= $binPath start= auto | Out-Null
  } else {
    New-Service -Name $svc.Name -DisplayName $svc.Display -BinaryPathName $binPath -StartupType Automatic | Out-Null
  }
  sc.exe failure $svc.Name reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
  Write-Host "Configured service $($svc.Name) -> $binPath"
}
