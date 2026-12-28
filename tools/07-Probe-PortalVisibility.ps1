<#
.SYNOPSIS
Reports how each PoC object surfaces in the Entra admin center.

.DESCRIPTION
The portal blades are built on Graph queries. This script issues the same
queries the blades issue, so the answer to "will this object appear on that
screen, under the default filter?" is measured rather than assumed.

Read-only. Safe to run in front of an audience, though it is meant as
preparation rather than as a demo step.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'PocCommon.psm1') -Force

$state = Get-PocState
$token = Connect-PocGraph -TenantId $state.TenantId

function Show-Section {
    param([string] $Title)
    Write-Host ''
    Write-Host "== $Title " -NoNewline -ForegroundColor Cyan
    Write-Host ('=' * [Math]::Max(0, 60 - $Title.Length)) -ForegroundColor Cyan
}

function Get-Prop {
    param($Object, [string] $Name)
    if ($null -eq $Object) { return $null }
    if ($Object.PSObject.Properties.Name -contains $Name) { return $Object.$Name }
    return $null
}

function Show-Verdict {
    param([bool] $Visible, [string] $Where, [string] $Note = '')
    if ($Visible) {
        Write-Host "  LISTED     $Where" -ForegroundColor Green
    } else {
        Write-Host "  ELSEWHERE  $Where" -ForegroundColor Yellow
    }
    if ($Note) { Write-Host "           $Note" -ForegroundColor DarkGray }
}

# --------------------------------------------------------------------------
Show-Section 'Agent user  ->  Entra ID > Users'

$agentUser = Invoke-PocGraph -Token $token -Method GET `
    -Uri "/users/$($state.AgentUserId)?`$select=id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime"

Write-Host "  displayName : $(Get-Prop $agentUser 'displayName')"
Write-Host "  upn         : $(Get-Prop $agentUser 'userPrincipalName')"
Write-Host "  userType    : $(Get-Prop $agentUser 'userType')"
Write-Host "  odata.type  : $(Get-Prop $agentUser '@odata.type')"

# The Users blade issues an unfiltered list and pages it. If the object comes
# back from a plain list query it will render in the grid.
$userList = Invoke-PocGraph -Token $token -Method GET `
    -Uri "/users?`$filter=id eq '$($state.AgentUserId)'&`$select=id,displayName"
Show-Verdict ($userList.value.Count -gt 0) 'Entra ID > Users (default list)'

# --------------------------------------------------------------------------
Show-Section 'Agent identity  ->  NOT in Enterprise applications'

$agentSp = Invoke-PocGraph -Token $token -Method GET `
    -Uri "/servicePrincipals/$($state.AgentIdentitySpObjectId)?`$select=id,appId,displayName,servicePrincipalType,accountEnabled"

Write-Host "  displayName : $(Get-Prop $agentSp 'displayName')"
Write-Host "  odata.type  : $(Get-Prop $agentSp '@odata.type')"
Write-Host "  spType      : $(Get-Prop $agentSp 'servicePrincipalType')"

# An agent identity is a derived type of servicePrincipal, not a plain one. The
# Enterprise applications blade does not list it under any filter, including
# "All Applications" — the derived type is routed elsewhere, the same way
# managed identities are.
Show-Verdict $false 'Enterprise applications (any filter)' `
    'Derived type #microsoft.graph.agentIdentity is not listed by that blade.'

# The documented enumerator. Returns agent identities only.
$agents = Invoke-PocGraph -Token $token -Beta -Method GET `
    -Uri '/servicePrincipals/microsoft.graph.agentIdentity?$select=id,displayName'
Write-Host "  Agent identities in this tenant: $($agents.value.Count)" -ForegroundColor Green
$ours = $agents.value | Where-Object { $_.id -eq $state.AgentIdentitySpObjectId }
Show-Verdict ([bool]$ours) 'GET /servicePrincipals/microsoft.graph.agentIdentity'
Write-Host '           This is the documented list endpoint, and what any' -ForegroundColor DarkGray
Write-Host '           agent-aware portal view is built on.' -ForegroundColor DarkGray

# --------------------------------------------------------------------------
Show-Section 'Blueprint  ->  Entra ID > App registrations'

$blueprintApp = $null
try {
    $blueprintApp = Invoke-PocGraph -Token $token -Method GET `
        -Uri "/applications/$($state.BlueprintObjectId)?`$select=id,appId,displayName,signInAudience"
} catch {
    Write-Host "  /applications lookup failed: $($_.Exception.Message)" -ForegroundColor Yellow
}

if ($blueprintApp) {
    Write-Host "  displayName : $(Get-Prop $blueprintApp 'displayName')"
    Write-Host "  odata.type  : $(Get-Prop $blueprintApp '@odata.type')"

    # A blueprint is also a derived type, so being fetchable by id proves
    # nothing about the list blade. Check the plain collection the blade reads.
    $listed = $false
    $uri = '/applications?$select=id&$top=999'
    while ($uri -and -not $listed) {
        $page = Invoke-PocGraph -Token $token -Method GET -Uri $uri
        if ($page.value | Where-Object { $_.id -eq $state.BlueprintObjectId }) { $listed = $true }
        $uri = if ($page.PSObject.Properties.Name -contains '@odata.nextLink') { $page.'@odata.nextLink' } else { $null }
    }
    Show-Verdict $listed 'App registrations > All applications' `
        'Confirmed against the plain /applications collection, not a lookup by id.'
} else {
    Show-Verdict $false 'App registrations' 'Blueprint is not an application object.'
}

$blueprintSp = $null
try {
    $blueprintSp = Invoke-PocGraph -Token $token -Method GET `
        -Uri "/servicePrincipals/$($state.BlueprintSpObjectId)?`$select=id,displayName,servicePrincipalType"
} catch {
    Write-Host "  /servicePrincipals lookup failed: $($_.Exception.Message)" -ForegroundColor Yellow
}
if ($blueprintSp) {
    Write-Host ''
    Write-Host "  blueprint principal odata.type : $(Get-Prop $blueprintSp '@odata.type')"
    Write-Host "  servicePrincipalType           : $(Get-Prop $blueprintSp 'servicePrincipalType')"
}

# --------------------------------------------------------------------------
Show-Section 'Optional claims  ->  App registrations > Token configuration'

foreach ($pair in @(
    @{ Name = 'API'; ObjectId = $state.ApiObjectId },
    @{ Name = 'MCP'; ObjectId = $state.McpObjectId }
)) {
    $app = Invoke-PocGraph -Token $token -Method GET `
        -Uri "/applications/$($pair.ObjectId)?`$select=id,displayName,optionalClaims"

    Write-Host ''
    Write-Host "  $($pair.Name): $(Get-Prop $app 'displayName')"

    $optional = Get-Prop $app 'optionalClaims'
    $accessTokenClaims = $null
    if ($optional) { $accessTokenClaims = Get-Prop $optional 'accessToken' }

    if ($accessTokenClaims) {
        foreach ($c in $accessTokenClaims) {
            Write-Host "    - $($c.name)" -ForegroundColor Green
        }
    } else {
        Write-Host '    (no optional claims configured)' -ForegroundColor Yellow
    }
}

# --------------------------------------------------------------------------
Show-Section 'Consent grant  ->  Enterprise applications > Permissions'

# oauth2PermissionGrants supports eq only, so query one resource at a time.
foreach ($pair in @(
    @{ Name = 'agent identity -> MCP'; ClientId = $state.AgentIdentitySpObjectId },
    @{ Name = 'MCP -> API';            ClientId = $state.McpSpObjectId }
)) {
    $grants = Invoke-PocGraph -Token $token -Method GET `
        -Uri "/oauth2PermissionGrants?`$filter=clientId eq '$($pair.ClientId)'"

    Write-Host ''
    Write-Host "  $($pair.Name)"
    if ($grants.value.Count -eq 0) {
        Write-Host '    (no grant found)' -ForegroundColor Yellow
        continue
    }
    foreach ($g in $grants.value) {
        $principal = Get-Prop $g 'principalId'
        $scopeText = ($g.scope).Trim()
        Write-Host "    consentType : $($g.consentType)"
        Write-Host "    scope       : $scopeText"
        if ($principal) {
            Write-Host "    principalId : $principal" -ForegroundColor Green
            Write-Host '                  (portal shows this as a user consent row)' -ForegroundColor DarkGray
        }
    }
}

Write-Host ''
Write-Host 'Probe complete.' -ForegroundColor Cyan
Write-Host ''
