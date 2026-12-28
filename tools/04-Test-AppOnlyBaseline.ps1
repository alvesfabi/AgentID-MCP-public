<#
.SYNOPSIS
    Reproduces the common current state: an application permission, a call
    that succeeds, and a record that names the application instead of the caller.

.DESCRIPTION
    This is the "before" half of the demo. It is deliberately not a failure
    case - the write works. The problem is what the record says afterwards.

    Run 03-Test-ObOGate.ps1 for the "after" half.
#>
[CmdletBinding()]
param(
    [string]$ApiBaseUrl = 'http://localhost:7071',
    [switch]$SaveEvidence
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PocCommon.psm1') -Force

$state = Get-PocState
Connect-PocGraph -TenantId $state.TenantId | Out-Null

Write-Host ''
Write-Host '=== Baseline: grant the application permission ===' -ForegroundColor Cyan

$apiSp = Invoke-PocGraph -Uri "/servicePrincipals/$($state.ApiSpObjectId)"
$role = $apiSp.appRoles | Where-Object { $_.value -eq 'Records.ReadWrite.All' }
if (-not $role) { throw 'The API app role Records.ReadWrite.All was not found. Run 01-Setup-AppRegistrations.ps1 first.' }

$agentSpId = $state.AgentIdentitySpObjectId
$assignments = Invoke-PocGraph -Uri "/servicePrincipals/$agentSpId/appRoleAssignments"
$existing = $assignments.value | Where-Object { $_.appRoleId -eq $role.id -and $_.resourceId -eq $state.ApiSpObjectId }

if ($existing) {
    Write-Host '  Application permission already granted - skipping.' -ForegroundColor DarkGray
} else {
    Invoke-PocGraph -Method POST -Uri "/servicePrincipals/$agentSpId/appRoleAssignments" -Body @{
        principalId = $agentSpId
        resourceId  = $state.ApiSpObjectId
        appRoleId   = $role.id
    } | Out-Null
    Write-Host '  Granted Records.ReadWrite.All to the agent identity.' -ForegroundColor Green
    Write-Host '  Waiting for the assignment to propagate...' -ForegroundColor DarkGray
    Start-Sleep -Seconds 20
}

Write-Host ''
Write-Host '=== Application-only token, addressed to the API ===' -ForegroundColor Cyan

$appOnly = Get-PocAgentIdentityToken -Scope "$($state.ApiIdentifier)/.default"
$claims = Show-PocTokenClaims -Token $appOnly -Label 'Application-only token (the current pattern)'

Write-Host ''
if ($claims.PSObject.Properties.Name -contains 'roles' -and $claims.roles) {
    Write-Host "  roles: $($claims.roles -join ', ')" -ForegroundColor Yellow
}
Write-Host '  There is no subject here other than the application itself.' -ForegroundColor Yellow
Write-Host "  oid = sub = azp = $($claims.oid)" -ForegroundColor Yellow

Write-Host ''
Write-Host '=== The write succeeds - and that is the problem ===' -ForegroundColor Cyan

$response = Invoke-RestMethod -Method POST -Uri "$ApiBaseUrl/records" `
    -Headers @{ Authorization = "Bearer $appOnly" } `
    -ContentType 'application/json' `
    -Body (@{ summary = 'Ticket opened by an automated trigger' } | ConvertTo-Json)

Write-Host ''
Write-Host '  Record written:' -ForegroundColor White
$response.record | Format-List | Out-String | Write-Host

Write-Host '  The record names an application. Two consequences follow:' -ForegroundColor Yellow
Write-Host '    1. Attribution - the audit trail cannot say who acted.' -ForegroundColor Yellow
Write-Host '    2. Authorization - per-user permission cannot be evaluated,' -ForegroundColor Yellow
Write-Host '       because there is no user in the token to evaluate it against.' -ForegroundColor Yellow
Write-Host ''
Write-Host '  Run 03-Test-ObOGate.ps1 for the contrast.' -ForegroundColor Cyan

if ($SaveEvidence) {
    Save-PocEvidence -Name 'baseline-app-only' -Data @{
        capturedAt        = (Get-Date).ToString('o')
        applicationClaims = $claims
        record            = $response.record
        note              = $response.note
    } | Out-Null
}
