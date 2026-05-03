[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$LogFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-ProjectRoot {
    if ($PSScriptRoot) {
        return (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\..')).Path
    }

    return (Get-Location).Path
}

$ProjectRoot = Get-ProjectRoot
$TestResultDir = Join-Path -Path $ProjectRoot -ChildPath 'testresult'
New-Item -ItemType Directory -Force -Path $TestResultDir | Out-Null

if ([string]::IsNullOrWhiteSpace($LogFile)) {
    $LogFile = Join-Path -Path $TestResultDir -ChildPath 'powershell_resultat.log'
}

$script:LogFile = $LogFile
$script:WarningCount = 0
$script:HighFindingCount = 0
Set-Content -Path $script:LogFile -Value '' -Encoding UTF8

function Write-AuditLog {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('INFO', 'OK', 'WARN', 'HIGH', 'ERROR')]
        [string]$Level,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ssK'), $Level, $Message
    Write-Host $line
    Add-Content -Path $script:LogFile -Value $line -Encoding UTF8
}

function Add-WarningFinding {
    param([Parameter(Mandatory = $true)][string]$Message)
    $script:WarningCount++
    Write-AuditLog -Level 'WARN' -Message $Message
}

function Add-HighFinding {
    param([Parameter(Mandatory = $true)][string]$Message)
    $script:HighFindingCount++
    Write-AuditLog -Level 'HIGH' -Message $Message
}

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        Add-WarningFinding -Message "Kunde inte avgöra administratörsstatus: $($_.Exception.Message)"
        return $false
    }
}

function Invoke-AuditCheck {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$ScriptBlock
    )

    Write-AuditLog -Level 'INFO' -Message "Startar kontroll: $Name"

    try {
        & $ScriptBlock
    }
    catch {
        Add-WarningFinding -Message "Kontrollen '$Name' kunde inte slutföras: $($_.Exception.Message)"
    }
}

function Get-LocalAdministratorsGroup {
    $wellKnownSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $group = Get-LocalGroup | Where-Object { $_.SID -eq $wellKnownSid } | Select-Object -First 1

    if (-not $group) {
        $group = Get-LocalGroup -Name 'Administrators' -ErrorAction SilentlyContinue
    }

    if (-not $group) {
        $group = Get-LocalGroup -Name 'Administratörer' -ErrorAction SilentlyContinue
    }

    return $group
}

function Check-AdministratorContext {
    if (Test-IsAdministrator) {
        Write-AuditLog -Level 'OK' -Message 'Skriptet körs med administratörsrättigheter.'
    }
    else {
        Add-WarningFinding -Message 'Skriptet körs utan administratörsrättigheter. Vissa kontroller kan sakna åtkomst men audit fortsätter.'
    }
}

function Check-ExecutionPolicy {
    $policies = Get-ExecutionPolicy -List

    foreach ($policy in $policies) {
        Write-AuditLog -Level 'INFO' -Message ('ExecutionPolicy {0}: {1}' -f $policy.Scope, $policy.ExecutionPolicy)
    }

    $effectivePolicy = Get-ExecutionPolicy
    if ($effectivePolicy -in @('Unrestricted', 'Bypass')) {
        Add-WarningFinding -Message "Effektiv execution policy är $effectivePolicy. Detta kan vara acceptabelt i labb men bör styras i produktion."
    }
    else {
        Write-AuditLog -Level 'OK' -Message "Effektiv execution policy är $effectivePolicy."
    }
}

function Check-LocalAdministrators {
    $group = Get-LocalAdministratorsGroup

    if (-not $group) {
        Add-WarningFinding -Message 'Kunde inte hitta lokal administratörsgrupp.'
        return
    }

    $members = @(Get-LocalGroupMember -Group $group.Name)
    Write-AuditLog -Level 'INFO' -Message ("Lokal administratörsgrupp: {0}. Antal medlemmar: {1}" -f $group.Name, $members.Count)

    foreach ($member in $members) {
        Write-AuditLog -Level 'INFO' -Message ("Administratörsmedlem: {0} ({1})" -f $member.Name, $member.ObjectClass)
    }

    if ($members.Count -gt 5) {
        Add-WarningFinding -Message 'Många lokala administratörsmedlemmar hittades. Granska enligt least privilege.'
    }
    else {
        Write-AuditLog -Level 'OK' -Message 'Antalet lokala administratörsmedlemmar är begränsat enligt enkel auditregel.'
    }
}

function Check-FirewallProfiles {
    $profiles = @(Get-NetFirewallProfile)

    foreach ($profile in $profiles) {
        Write-AuditLog -Level 'INFO' -Message (
            'Firewall {0}: Enabled={1}, DefaultInbound={2}, DefaultOutbound={3}' -f
            $profile.Name,
            $profile.Enabled,
            $profile.DefaultInboundAction,
            $profile.DefaultOutboundAction
        )

        if (-not $profile.Enabled) {
            Add-HighFinding -Message "Windows Firewall-profilen $($profile.Name) är avstängd."
        }
    }
}

function Check-RecentSecurityEvents {
    $eventIds = @(4625, 4672, 4688, 4719, 4732)
    $startTime = (Get-Date).AddDays(-7)
    $events = @(
        Get-WinEvent -FilterHashtable @{
            LogName = 'Security'
            Id = $eventIds
            StartTime = $startTime
        } -MaxEvents 40
    )

    if ($events.Count -eq 0) {
        Write-AuditLog -Level 'OK' -Message 'Inga matchande säkerhetshändelser hittades de senaste sju dagarna.'
        return
    }

    $events | Group-Object -Property Id | ForEach-Object {
        Write-AuditLog -Level 'INFO' -Message ("Event ID {0}: {1} förekomster" -f $_.Name, $_.Count)
    }

    foreach ($event in ($events | Select-Object -First 10)) {
        $firstMessageLine = (($event.Message -split "`r?`n") | Select-Object -First 1)
        Write-AuditLog -Level 'INFO' -Message ("Security event {0} {1}: {2}" -f $event.Id, $event.TimeCreated, $firstMessageLine)
    }
}

function Check-AuditPolicy {
    $auditPol = Get-Command -Name 'auditpol.exe' -ErrorAction SilentlyContinue

    if (-not $auditPol) {
        Add-WarningFinding -Message 'auditpol.exe hittades inte. Audit policy kunde inte kontrolleras.'
        return
    }

    $output = & auditpol.exe /get /category:* 2>&1

    if ($LASTEXITCODE -ne 0) {
        Add-WarningFinding -Message ("auditpol.exe returnerade exitkod {0}: {1}" -f $LASTEXITCODE, ($output -join ' '))
        return
    }

    $interestingLines = $output | Where-Object { $_ -match 'Logon|Account Logon|Account Management|Policy Change|Privilege Use|System' }

    foreach ($line in ($interestingLines | Select-Object -First 30)) {
        Write-AuditLog -Level 'INFO' -Message "AuditPolicy: $line"
    }

    if (-not $interestingLines) {
        Add-WarningFinding -Message 'Audit policy gav ingen förväntad output. Kontrollera manuellt.'
    }
}

function Check-HotFixStatus {
    $hotFixes = @(Get-HotFix | Sort-Object -Property InstalledOn -Descending | Select-Object -First 5)

    if ($hotFixes.Count -eq 0) {
        Add-WarningFinding -Message 'Inga hotfixar kunde listas. Detta är inte samma sak som en fullständig patchkontroll.'
        return
    }

    foreach ($hotFix in $hotFixes) {
        Write-AuditLog -Level 'INFO' -Message ('HotFix: {0}, InstalledOn={1}, Description={2}' -f $hotFix.HotFixID, $hotFix.InstalledOn, $hotFix.Description)
    }

    Write-AuditLog -Level 'OK' -Message 'Senaste hotfixar kunde listas. Komplettera med central patchplattform i produktion.'
}

function Check-DefenderStatus {
    $cmd = Get-Command -Name 'Get-MpComputerStatus' -ErrorAction SilentlyContinue

    if (-not $cmd) {
        Add-WarningFinding -Message 'Get-MpComputerStatus saknas. Microsoft Defender-status kunde inte kontrolleras.'
        return
    }

    $status = Get-MpComputerStatus
    Write-AuditLog -Level 'INFO' -Message ("Defender RealTimeProtectionEnabled={0}, AntivirusEnabled={1}, AntispywareEnabled={2}" -f $status.RealTimeProtectionEnabled, $status.AntivirusEnabled, $status.AntispywareEnabled)

    if (-not $status.RealTimeProtectionEnabled) {
        Add-HighFinding -Message 'Microsoft Defender realtidsskydd verkar vara avstängt.'
    }
}

Write-AuditLog -Level 'INFO' -Message 'Startar Windows Security Audit i audit/check mode.'
Write-AuditLog -Level 'INFO' -Message "Projektrot: $ProjectRoot"
Write-AuditLog -Level 'INFO' -Message "Loggfil: $script:LogFile"

Invoke-AuditCheck -Name 'Administratörskontext' -ScriptBlock { Check-AdministratorContext }
Invoke-AuditCheck -Name 'PowerShell execution policy' -ScriptBlock { Check-ExecutionPolicy }
Invoke-AuditCheck -Name 'Lokala administratörer' -ScriptBlock { Check-LocalAdministrators }
Invoke-AuditCheck -Name 'Windows Firewall-profiler' -ScriptBlock { Check-FirewallProfiles }
Invoke-AuditCheck -Name 'Security Event Viewer' -ScriptBlock { Check-RecentSecurityEvents }
Invoke-AuditCheck -Name 'Audit policy' -ScriptBlock { Check-AuditPolicy }
Invoke-AuditCheck -Name 'Patch-/hotfixstatus' -ScriptBlock { Check-HotFixStatus }
Invoke-AuditCheck -Name 'Microsoft Defender-status' -ScriptBlock { Check-DefenderStatus }

Write-AuditLog -Level 'INFO' -Message "Sammanfattning: high_findings=$script:HighFindingCount, warnings=$script:WarningCount"

if ($script:HighFindingCount -gt 0) {
    Write-AuditLog -Level 'WARN' -Message 'Audit klar med högriskfynd. Exitkod 2 används när skriptet körs via powershell.exe -File.'
    exit 2
}

Write-AuditLog -Level 'OK' -Message 'Audit klar utan högriskfynd. Exitkod 0.'
exit 0
