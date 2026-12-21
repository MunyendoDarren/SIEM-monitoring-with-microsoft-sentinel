<#
.SYNOPSIS
  Generates Windows security events on YOUR OWN LAB VM for Microsoft Sentinel detection practice.
  Run through Azure Run Command (no RDP/public IP needed):
    az vm run-command invoke -g rg-sentinel-lab -n vm-win-lab --command-id RunPowerShellScript `
      --scripts @simulate_attacks.ps1 --parameters "Mode=Simulate"
  Parameters:
    Mode     Simulate (default) | Cleanup
    ClearLog yes | no (default no)  - clears the local Security log to generate Event ID 1102
#>
param(
    [string]$Mode = "Simulate",
    [string]$ClearLog = "no"
)

$LabUser = "svc_backup_lab"
$LabPass = "Lab!Passw0rd#2026"

if ($Mode -eq "Cleanup") {
    Remove-LocalUser -Name $LabUser -ErrorAction SilentlyContinue
    Write-Output "Cleanup complete: removed $LabUser"
    return
}

Add-Type -AssemblyName System.DirectoryServices.AccountManagement
$ctxType = [System.DirectoryServices.AccountManagement.ContextType]::Machine
$ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext($ctxType)

function Test-Login($user, $pass) {
    try { return $ctx.ValidateCredentials($user, $pass) } catch { return $false }
}

# Create the test account first so brute force and success target the same name
if (-not (Get-LocalUser -Name $LabUser -ErrorAction SilentlyContinue)) {
    $sec = ConvertTo-SecureString $LabPass -AsPlainText -Force
    New-LocalUser -Name $LabUser -Password $sec -Description "Sentinel lab test account" | Out-Null
    Write-Output "[4720] Created local user $LabUser"
}

# 1. Password spray: one weak password against many account names (T1110.003)
$names = "administrator","admin","backup","sqlsvc","helpdesk","jsmith","guest","support"
foreach ($n in $names) { $null = Test-Login $n "Winter2026!" }
Write-Output "[4625] Password spray simulated against $($names.Count) accounts"

# 2. Brute force: many wrong passwords against one account (T1110.001)
1..15 | ForEach-Object { $null = Test-Login $LabUser ("WrongPass!" + $_) }
Write-Output "[4625] Brute force simulated against $LabUser"

# 3. Successful logon after the failures (T1078)
$ok = Test-Login $LabUser $LabPass
Write-Output "[4624] Successful validation after failures: $ok"

# 4. Privilege escalation: add the account to local Administrators (T1098)
Add-LocalGroupMember -Group "Administrators" -Member $LabUser -ErrorAction SilentlyContinue
Write-Output "[4732] Added $LabUser to Administrators"

# 5. Defense evasion: clear Security log (T1070.001), only if requested
if ($ClearLog -eq "yes") {
    Start-Sleep -Seconds 120   # give the agent time to forward earlier events first
    wevtutil cl Security
    Write-Output "[1102] Security log cleared"
}

Write-Output "Simulation finished. Wait 5-10 minutes for events to appear in Sentinel."
