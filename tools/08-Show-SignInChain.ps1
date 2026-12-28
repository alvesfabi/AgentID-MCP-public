<#
.SYNOPSIS
Prints the delegation chain as Entra recorded it in the sign-in logs.

.DESCRIPTION
Entra stamps every sign-in with an "agent" block that names the blueprint and
the agent identity behind the call. This reads it back and renders the hops in
order, which is the same evidence the portal sign-in logs blade is built on.

Two uses:

  - preparation, to confirm the entries have landed before presenting
  - fallback, if the portal blade does not surface the agent fields

The agent block is on the Graph beta endpoint. Non-interactive user sign-ins
and service principal sign-ins require Entra ID P1 or above.

.PARAMETER Minutes
How far back to look. Sign-in logs lag real time by roughly 5 to 10 minutes.

.PARAMETER Wait
Poll until at least one agent-user hop appears, instead of returning at once.

.PARAMETER All
Show every matching row. The default keeps the table short enough to read on a
shared screen, since rehearsal runs accumulate quickly.
#>
[CmdletBinding()]
param(
    [int] $Minutes = 20,
    [switch] $Wait,
    [switch] $All
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'PocCommon.psm1') -Force

$state = Get-PocState
$token = Connect-PocGraph -TenantId $state.TenantId

function Get-Prop {
    param($Object, [string] $Name)
    if ($null -eq $Object) { return $null }
    if ($Object.PSObject.Properties.Name -contains $Name) { return $Object.$Name }
    return $null
}

# Maps the raw enum values onto the objects this PoC created, so the output
# reads as the chain rather than as a pair of enums.
function Resolve-Label {
    param([string] $Id)
    if (-not $Id) { return '' }
    switch ($Id) {
        $state.BlueprintAppId    { return "$Id  (blueprint)" }
        $state.AgentIdentityId   { return "$Id  (agent identity)" }
        $state.AgentUserId       { return "$Id  (agent user)" }
        default                  { return $Id }
    }
}

function Get-SignIns {
    param([string] $EventType, [string] $Since)
    $uri = "/auditLogs/signIns?`$filter=createdDateTime ge $Since and " +
           "signInEventTypes/any(t: t eq '$EventType')&`$top=100"
    $response = Invoke-PocGraph -Token $token -Beta -Method GET -Uri $uri
    return $response.value
}

function Get-PocRows {
    param([string] $Since)

    $rows = @()
    foreach ($eventType in @('servicePrincipal', 'nonInteractiveUser')) {
        foreach ($signIn in (Get-SignIns -EventType $eventType -Since $Since)) {
            $app = Get-Prop $signIn 'appDisplayName'
            if (-not $app) { continue }

            # Only this PoC's own objects; the tenant has unrelated traffic.
            $isPoc = ($app -like 'PoC *') -or ($app -eq $state.BlueprintName)
            if (-not $isPoc) { continue }

            $agent = Get-Prop $signIn 'agent'
            $rows += [pscustomobject]@{
                When       = [datetime](Get-Prop $signIn 'createdDateTime')
                EventType  = $eventType
                Subject    = (Get-Prop $signIn 'userDisplayName')
                App        = $app
                Resource   = (Get-Prop $signIn 'resourceDisplayName')
                AgentType  = (Get-Prop $agent 'agentType')
                SubjectType= (Get-Prop $agent 'agentSubjectType')
                ParentApp  = (Get-Prop $agent 'parentAppId')
                SubjParent = (Get-Prop $agent 'agentSubjectParentId')
                ErrorCode  = (Get-Prop (Get-Prop $signIn 'status') 'errorCode')
                Correlation= (Get-Prop $signIn 'correlationId')
            }
        }
    }
    return $rows | Sort-Object When
}

$since = (Get-Date).ToUniversalTime().AddMinutes(-$Minutes).ToString('yyyy-MM-ddTHH:mm:ssZ')
$rows = Get-PocRows -Since $since

if ($Wait) {
    $deadline = (Get-Date).AddMinutes(15)
    while ((Get-Date) -lt $deadline) {
        $hops = @($rows | Where-Object { $_.SubjectType -eq 'agentIDuser' })
        if ($hops.Count -ge 2) { break }
        Write-Host '  waiting for sign-in logs to catch up (they lag a few minutes)...' -ForegroundColor DarkGray
        Start-Sleep -Seconds 30
        $rows = Get-PocRows -Since $since
    }
}

if (-not $rows -or @($rows).Count -eq 0) {
    Write-Host ''
    Write-Host "No PoC sign-ins in the last $Minutes minutes." -ForegroundColor Yellow
    Write-Host 'Run the flow, then allow five to ten minutes for the logs to land.' -ForegroundColor DarkGray
    Write-Host ''
    return
}

$shown = @($rows)
if (-not $All -and $shown.Count -gt 14) {
    $shown = $shown | Select-Object -Last 14
}

Write-Host ''
Write-Host 'Delegation chain, as recorded by Entra' -ForegroundColor Cyan
Write-Host '======================================' -ForegroundColor Cyan
if ($shown.Count -lt @($rows).Count) {
    Write-Host "Showing the last $($shown.Count) of $(@($rows).Count) rows. Use -All for every row." -ForegroundColor DarkGray
}
Write-Host ''

$shown | Select-Object `
    @{ n = 'Time';     e = { $_.When.ToString('HH:mm:ss') } },
    @{ n = 'Subject';  e = { if ($_.Subject) { $_.Subject } else { '(application)' } } },
    @{ n = 'App';      e = { $_.App } },
    @{ n = 'Resource'; e = { $_.Resource } },
    @{ n = 'agentType';e = { $_.AgentType } },
    @{ n = 'subjectType'; e = { $_.SubjectType } },
    @{ n = 'err';      e = { $_.ErrorCode } } |
    Format-Table -AutoSize | Out-String -Width 200 | Write-Host

# The most recent complete run, expanded. This is the part worth reading aloud:
# it shows what each hop carries, and what it drops.
$lastUserHops = @($rows | Where-Object { $_.SubjectType -eq 'agentIDuser' } |
    Sort-Object When -Descending | Select-Object -First 2 | Sort-Object When)

if ($lastUserHops.Count -gt 0) {
    Write-Host 'Most recent agent-user run, hop by hop' -ForegroundColor Cyan
    Write-Host '--------------------------------------' -ForegroundColor Cyan

    foreach ($hop in $lastUserHops) {
        Write-Host ''
        Write-Host "  $($hop.App)  ->  $($hop.Resource)" -ForegroundColor White
        Write-Host "    subject              : $($hop.Subject)"
        Write-Host "    agentSubjectType     : $($hop.SubjectType)"
        Write-Host "    agentSubjectParentId : $(Resolve-Label $hop.SubjParent)" -ForegroundColor Green

        if ($hop.ParentApp) {
            Write-Host "    parentAppId          : $(Resolve-Label $hop.ParentApp)" -ForegroundColor Green
        } else {
            Write-Host '    parentAppId          : (empty)' -ForegroundColor Yellow
            Write-Host '                           the actor is the middle tier, which has no blueprint' -ForegroundColor DarkGray
        }
    }

    Write-Host ''
    Write-Host 'Read this as:' -ForegroundColor Cyan
    Write-Host '  The agent identity is still named on the second hop, after the exchange,'
    Write-Host '  even though the access token no longer carries it. Attribution to the agent'
    Write-Host '  survives in the log whether or not the resource asked for the claims.'
    Write-Host ''
}
