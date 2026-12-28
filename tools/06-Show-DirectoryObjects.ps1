<#
.SYNOPSIS
    Displays the directory objects this PoC created, for the opening of a demo.

.DESCRIPTION
    Read-only. Shows the blueprint, the agent identity, the agent user, and the
    two application registrations with the configuration that matters: the
    optional claims, the exposed scopes, and the consent grants.

    Nothing here is required for the flow to work - it exists so an audience can
    see the objects before watching them issue tokens.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PocCommon.psm1') -Force

$state = Assert-PocState -Name 'TenantId', 'BlueprintAppId', 'AgentIdentityId', 'AgentUserId'
Connect-PocGraph -TenantId $state.TenantId | Out-Null

function Write-Section($title) {
    Write-Host ''
    Write-Host "=== $title ===" -ForegroundColor Cyan
}

Write-Section '1. The blueprint'
$bp = Invoke-PocGraph -Uri "/applications/$($state.BlueprintObjectId)" -Beta
Write-Host "  displayName   $($bp.displayName)"
Write-Host "  appId         $($bp.appId)"
Write-Host "  type          $($bp.'@odata.type')"
Write-Host '  The template. Agent identities are created from it, and it holds the' -ForegroundColor DarkGray
Write-Host '  credential that lets an agent request tokens.' -ForegroundColor DarkGray

Write-Section '2. The agent identity'
$agent = Invoke-PocGraph -Uri "/servicePrincipals/$($state.AgentIdentitySpObjectId)" -Beta
Write-Host "  displayName   $($agent.displayName)"
Write-Host "  appId         $($agent.appId)"
Write-Host "  objectId      $($agent.id)"
Write-Host '  One running agent. This is what acts autonomously today - and what' -ForegroundColor DarkGray
Write-Host '  produces a token with no user in it.' -ForegroundColor DarkGray

Write-Section '3. The agent user'
$user = Invoke-PocGraph -Uri "/users/$($state.AgentUserId)" -Beta
Write-Host "  displayName   $($user.displayName)"
Write-Host "  userPrincipal $($user.userPrincipalName)"
Write-Host "  objectId      $($user.id)"
Write-Host "  type          $($user.'@odata.type')"
Write-Host '  A real user object in the directory, bound one-to-one to the agent' -ForegroundColor DarkGray
Write-Host '  identity. It has no password and cannot sign in interactively.' -ForegroundColor DarkGray
Write-Host '  This is the piece that makes On-Behalf-Of possible.' -ForegroundColor Yellow

Write-Section '4. The two application registrations'
foreach ($app in @(
    @{ Label = 'Downstream API'; Id = $state.ApiObjectId; SpId = $state.ApiSpObjectId },
    @{ Label = 'MCP server';     Id = $state.McpObjectId; SpId = $state.McpSpObjectId }
)) {
    $a = Invoke-PocGraph -Uri "/applications/$($app.Id)"
    Write-Host ''
    Write-Host "  -- $($app.Label): $($a.displayName)" -ForegroundColor White
    Write-Host "     appId            $($a.appId)"

    $scopes = @($a.api.oauth2PermissionScopes | ForEach-Object { $_.value })
    Write-Host "     delegated scopes $($scopes -join ', ')"

    $roles = @($a.appRoles | ForEach-Object { $_.value })
    if ($roles) { Write-Host "     app roles        $($roles -join ', ')" }

    $claims = @($a.optionalClaims.accessToken | ForEach-Object { $_.name })
    if ($claims) {
        Write-Host "     optional claims  $($claims -join ', ')" -ForegroundColor Green
    } else {
        Write-Host '     optional claims  NONE - this resource cannot recognise an agent' -ForegroundColor Red
    }
}

Write-Host ''
Write-Host '  The optional claims are the step teams miss. Without them a resource' -ForegroundColor Yellow
Write-Host '  receives a token indistinguishable from an ordinary user request.' -ForegroundColor Yellow

Write-Section '5. Who is allowed to call whom'
# Only equality is supported on this entity set, so query one resource at a time.
foreach ($resourceId in @($state.McpSpObjectId, $state.ApiSpObjectId)) {
    $grants = Invoke-PocGraph -Uri "/oauth2PermissionGrants?`$filter=resourceId eq '$resourceId'"
    foreach ($g in $grants.value) {
        $clientName = (Invoke-PocGraph -Uri "/servicePrincipals/$($g.clientId)").displayName
        $resourceName = (Invoke-PocGraph -Uri "/servicePrincipals/$($g.resourceId)").displayName
        $who = if ($g.consentType -eq 'Principal') { 'for one principal only' } else { 'for all principals' }
        Write-Host "  $clientName -> $resourceName" -ForegroundColor White
        Write-Host "     scope: $($g.scope.Trim())  ($who)"
    }
}

Write-Host ''
Write-Host 'Next: tools\04-Test-AppOnlyBaseline.ps1 to show the problem.' -ForegroundColor Cyan
