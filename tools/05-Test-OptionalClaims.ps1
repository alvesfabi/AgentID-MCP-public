<#
.SYNOPSIS
    Tests whether the agent marker claims can be turned on for a custom resource.

.DESCRIPTION
    The claims that identify a token as belonging to an agent are optional and
    require opt-in on the RESOURCE application registration. A resource server
    that never asks for them will never see them, and will be unable to tell an
    agent user from a human user.

    This script adds the opt-in to the API and MCP registrations, re-acquires
    every token shape, and reports which claims appeared.

    Run it after 02-Setup-AgentIdentity.ps1.
#>
[CmdletBinding()]
param(
    [switch]$SaveEvidence
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PocCommon.psm1') -Force

$state = Assert-PocState -Name 'TenantId', 'ApiObjectId', 'McpObjectId', 'AgentIdentityId', 'AgentUserId'
Connect-PocGraph -TenantId $state.TenantId | Out-Null

# xms_idrel and idtyp are included deliberately. Neither is listed as requiring
# opt-in, yet neither appeared on a custom resource - so they are under test too.
#
# idtyp additionally needs include_user_token: without it the claim is emitted
# only on app-only tokens, and user tokens omit it entirely.
$markerClaims = @('idtyp', 'xms_idrel', 'xms_tnt_fct', 'xms_sub_fct', 'xms_act_fct', 'xms_par_app_azp')

Write-Host ''
Write-Host '=== Opting the resource applications in to the agent marker claims ===' -ForegroundColor Cyan

$optionalClaims = @{
    accessToken = @($markerClaims | ForEach-Object {
        # Inline rather than assigned to a variable: PowerShell unwraps a
        # single-element array on assignment, and Graph rejects the scalar.
        @{
            name                 = $_
            source               = $null
            essential            = $false
            additionalProperties = @(if ($_ -eq 'idtyp') { 'include_user_token' })
        }
    })
    idToken     = @()
    saml2Token  = @()
}

foreach ($app in @(
    @{ Label = 'API'; Id = $state.ApiObjectId },
    @{ Label = 'MCP'; Id = $state.McpObjectId }
)) {
    Invoke-PocGraph -Method PATCH -Uri "/applications/$($app.Id)" -Body @{ optionalClaims = $optionalClaims } | Out-Null
    Write-Host "  $($app.Label): requested $($markerClaims.Count) optional claims." -ForegroundColor Green
}

Write-Host '  Waiting for the change to take effect...' -ForegroundColor DarkGray
Start-Sleep -Seconds 30

Write-Host ''
Write-Host '=== Re-acquiring every token shape ===' -ForegroundColor Cyan

$tokenUrl = "https://login.microsoftonline.com/$($state.TenantId)/oauth2/v2.0/token"
$assertionType = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'

$agentAppToken = Get-PocAgentIdentityToken -Scope "$($state.ApiIdentifier)/.default"
$agentUserToken = Get-PocAgentUserToken -Scope $state.McpScope
$exchanged = (Invoke-RestMethod -Method Post -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body @{
    client_id             = $state.McpAppId
    client_secret         = $state.McpSecret
    grant_type            = 'urn:ietf:params:oauth:grant-type:jwt-bearer'
    assertion             = $agentUserToken
    scope                 = $state.ApiScope
    requested_token_use   = 'on_behalf_of'
}).access_token

$shapes = [ordered]@{
    'Agent identity, autonomous (aud=API)' = $agentAppToken
    'Agent user (aud=MCP)'                 = $agentUserToken
    'After On-Behalf-Of exchange (aud=API)' = $exchanged
}

$results = [ordered]@{}
foreach ($name in $shapes.Keys) {
    $claims = ConvertFrom-PocJwt -Token $shapes[$name]
    Write-Host ''
    Write-Host "-- $name" -ForegroundColor White
    $present = [ordered]@{}
    $names = $claims.PSObject.Properties.Name
    foreach ($c in $markerClaims) {
        if ($names -contains $c) {
            $v = $claims.$c
            if ($v -is [array]) { $v = $v -join ' ' }
            Write-Host ('  {0,-18} {1}' -f $c, $v) -ForegroundColor Green
            $present[$c] = $v
        } else {
            Write-Host ('  {0,-18} (absent)' -f $c) -ForegroundColor DarkGray
        }
    }
    $results[$name] = $present
}

Write-Host ''
Write-Host '=== Reading the facet values ===' -ForegroundColor Cyan
Write-Host '  xms_sub_fct 11 = the subject is an agent identity' -ForegroundColor DarkGray
Write-Host '  xms_sub_fct 13 = the subject is an agent user' -ForegroundColor DarkGray
Write-Host '  xms_act_fct 11 = the actor is an agent identity' -ForegroundColor DarkGray
Write-Host ''
Write-Host '  A resource server distinguishes an agent user from a human by' -ForegroundColor Yellow
Write-Host '  xms_sub_fct containing 13 - but only if it opted in first.' -ForegroundColor Yellow

if ($SaveEvidence) {
    Save-PocEvidence -Name 'optional-claims' -Data @{
        capturedAt      = (Get-Date).ToString('o')
        requestedClaims = $markerClaims
        observed        = $results
    } | Out-Null
}
