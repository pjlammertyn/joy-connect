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
  [string]$ServiceAccount = "",
  [switch]$IncludeMLLPProxy
)

$ErrorActionPreference = "Stop"

# Harden NTFS ACLs per SPEC.md §11.4 (only ServiceAccount, Administrators, and SYSTEM).
function Set-StrictACL {
  param(
    [string]$TargetPath,
    [bool]$IsDir,
    [string]$Account = $ServiceAccount,
    [string]$FileRight = "F"
  )
  if ($IsDir -and -not (Test-Path $TargetPath)) {
    New-Item -ItemType Directory -Force -Path $TargetPath | Out-Null
  }
  if (Test-Path $TargetPath) {
    $inherit = if ($IsDir) { "(OI)(CI)$FileRight" } else { $FileRight }
    $adminInherit = if ($IsDir) { "(OI)(CI)F" } else { "F" }
    icacls $TargetPath /inheritance:r /grant:r "*S-1-5-18:$adminInherit" "*S-1-5-32-544:$adminInherit" | Out-Null
    if ($Account -and $Account -ne "NT AUTHORITY\SYSTEM") {
      icacls $TargetPath /grant "${Account}:$inherit" | Out-Null
    }
    Write-Host "Applied strict NTFS ACL on $TargetPath"
  }
}

$services = @(
  @{ Name = "JoyConnectEngine";   Display = "Joy Connect Integration Engine"; Bin = "joy-connect-engine.exe";   Cfg = "joy-connect.toml";   Subcmd = "serve" },
  @{ Name = "JoyConnectDesigner"; Display = "Joy Connect Designer BFF";       Bin = "joy-connect-designer.exe"; Cfg = "designer.toml";      Subcmd = "serve" },
  @{ Name = "JoyConnectViewer";   Display = "Joy Connect Viewer BFF";         Bin = "joy-connect-viewer.exe";   Cfg = "viewer.toml";        Subcmd = "serve" }
)
if ($IncludeMLLPProxy) {
  $services += @{ Name = "JoyConnectMLLPProxy"; Display = "Joy Connect MLLP/TLS Proxy"; Bin = "joy-connect-mllp-proxy.exe"; Cfg = "mllp-proxy.toml"; Subcmd = "run" }
}

$engineAccount = if ($ServiceAccount) { $ServiceAccount } else { "NT SERVICE\JoyConnectEngine" }
Set-StrictACL -TargetPath $ConfigDir -IsDir $true -Account $engineAccount -FileRight "RX"
Set-StrictACL -TargetPath $DataDir -IsDir $true -Account $engineAccount -FileRight "F"
Set-StrictACL -TargetPath (Join-Path $DataDir "tmp") -IsDir $true -Account $engineAccount -FileRight "F"
Set-StrictACL -TargetPath (Split-Path -Parent $MasterKeyPath) -IsDir $true -Account $engineAccount -FileRight "RX"
if (Test-Path $MasterKeyPath) {
  Set-StrictACL -TargetPath $MasterKeyPath -IsDir $false -Account $engineAccount -FileRight "R"
}

foreach ($svc in $services) {
  $exe = Join-Path $BinDir $svc.Bin
  $cfg = Join-Path $ConfigDir $svc.Cfg
  if (-not (Test-Path $exe)) {
    throw "Executable not found: $exe"
  }
  $svcAcct = if ($ServiceAccount) { $ServiceAccount } else { "NT SERVICE\$($svc.Name)" }
  $binPath = "`"$exe`" $($svc.Subcmd) --config `"$cfg`""
  $existing = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
  if ($existing) {
    sc.exe config $svc.Name binPath= $binPath start= auto obj= $svcAcct | Out-Null
  } else {
    New-Service -Name $svc.Name -DisplayName $svc.Display -BinaryPathName $binPath -StartupType Automatic | Out-Null
    sc.exe config $svc.Name obj= $svcAcct | Out-Null
  }
  sc.exe sidtype $svc.Name unrestricted | Out-Null
  if (Test-Path $cfg) {
    icacls $cfg /grant "${svcAcct}:R" | Out-Null
  }
  sc.exe failure $svc.Name reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
  Write-Host "Configured service $($svc.Name) (account=$svcAcct) -> $binPath"
}
