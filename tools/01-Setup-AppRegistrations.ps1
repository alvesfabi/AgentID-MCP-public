<#
.SYNOPSIS
Creates the two app registrations the PoC needs: a downstream API and an MCP server.

.DESCRIPTION
Stands up the scenario's topology in miniature.

  Downstream API — the system of record. Exposes a delegated scope (the path
                   that carries a subject) and an app role (the path that does
                   not). Having both lets the PoC produce the contrast.

  MCP server     — a confidential client and a protected resource at once. It
                   exposes a scope agents call, and holds a delegated
                   permission to the API so it can perform the exchange.

Idempotent: re-running reuses anything already recorded in poc.state.json.

.EXAMPLE
pwsh tools\01-Setup-AppRegistrations.ps1 -TenantId 00000000-0000-0000-0000-000000000000
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $TenantId,
    [string] $ApiDisplayName = 'PoC Downstream Platform API',
    [string] $McpDisplayName = 'PoC MCP Server'
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PocCommon.psm1') -Force

Write-Host "Tenant: $TenantId" -ForegroundColor Cyan
Connect-PocGraph -TenantId $TenantId | Out-Null

$state = Get-PocState

# Every resource that needs to recognise an agent must ask for these claims.
# They are optional and off by default: a resource server that omits this block
# receives a token indistinguishable from an ordinary user's. This is the single
# configuration step most likely to be missed.
#
#   idtyp            'app' on app-only tokens; 'user' on user tokens, but only
#                    with include_user_token — omitted entirely without it
#   xms_idrel        relationship between subject and resource tenant
#   xms_tnt_fct      tenant facets
#   xms_sub_fct      subject facets - 11 agent identity, 13 agent user
#   xms_act_fct      actor facets   - 11 agent identity
#   xms_par_app_azp  blueprint behind the calling agent, for logging only
#
# Note that idtyp cannot carry the agent-versus-human decision even when
# present: an agent user and a person both produce 'user'. Only xms_sub_fct
# separates them. See docs/agent-claims-explained.md.
$AgentOptionalClaims = @{
    accessToken = @(
        @{ name = 'idtyp'; source = $null; essential = $false; additionalProperties = @('include_user_token') }
        @{ name = 'xms_idrel'; source = $null; essential = $false; additionalProperties = @() }
        @{ name = 'xms_tnt_fct'; source = $null; essential = $false; additionalProperties = @() }
        @{ name = 'xms_sub_fct'; source = $null; essential = $false; additionalProperties = @() }
        @{ name = 'xms_act_fct'; source = $null; essential = $false; additionalProperties = @() }
        @{ name = 'xms_par_app_azp'; source = $null; essential = $false; additionalProperties = @() }
    )
    idToken     = @()
    saml2Token  = @()
}

# --- Downstream API -------------------------------------------------------

if ($state.ApiAppId) {
    Write-Host "API app already created ($($state.ApiAppId)) - skipping." -ForegroundColor DarkGray
} else {
    Write-Host 'Creating the downstream API application...' -ForegroundColor Cyan

    $scopeId = [guid]::NewGuid().ToString()
    $roleId = [guid]::NewGuid().ToString()

    $apiApp = Invoke-PocGraph -Method POST -Uri '/applications' -Body @{
        displayName    = $ApiDisplayName
        signInAudience = 'AzureADMyOrg'
        optionalClaims = $AgentOptionalClaims
        api            = @{
            requestedAccessTokenVersion = 2
            oauth2PermissionScopes      = @(
                @{
                    id                      = $scopeId
                    value                   = 'Records.ReadWrite'
                    type                    = 'User'
                    isEnabled               = $true
                    adminConsentDisplayName = 'Read and write records'
                    adminConsentDescription = 'Allows the caller to read and write records on behalf of the signed-in principal.'
                    userConsentDisplayName  = 'Read and write your records'
                    userConsentDescription  = 'Allows the app to read and write records on your behalf.'
                }
            )
        }
        appRoles       = @(
            @{
                id                 = $roleId
                value              = 'Records.ReadWrite.All'
                displayName        = 'Read and write all records'
                description        = 'Application-only access to all records. Carries no user subject - the contrast case.'
                allowedMemberTypes = @('Application')
                isEnabled          = $true
            }
        )
    }

    # The identifier URI has to be set after creation, because it must contain
    # the appId that creation itself assigns.
    Invoke-PocGraph -Method PATCH -Uri "/applications/$($apiApp.id)" -Body @{
        identifierUris = @("api://$($apiApp.appId)")
    } | Out-Null

    $apiSp = Invoke-PocGraph -Method POST -Uri '/servicePrincipals' -Body @{ appId = $apiApp.appId }

    Set-PocState @{
        ApiAppId       = $apiApp.appId
        ApiObjectId    = $apiApp.id
        ApiSpObjectId  = $apiSp.id
        ApiScopeId     = $scopeId
        ApiAppRoleId   = $roleId
        ApiScope       = "api://$($apiApp.appId)/Records.ReadWrite"
        ApiIdentifier  = "api://$($apiApp.appId)"
    }
    Write-Host "  API app id: $($apiApp.appId)" -ForegroundColor Green
    $state = Get-PocState
}

# --- MCP server -----------------------------------------------------------

if ($state.McpAppId) {
    Write-Host "MCP app already created ($($state.McpAppId)) - skipping." -ForegroundColor DarkGray
} else {
    Write-Host 'Creating the MCP server application...' -ForegroundColor Cyan

    $mcpScopeId = [guid]::NewGuid().ToString()

    $mcpApp = Invoke-PocGraph -Method POST -Uri '/applications' -Body @{
        displayName            = $McpDisplayName
        signInAudience         = 'AzureADMyOrg'
        optionalClaims         = $AgentOptionalClaims
        api                    = @{
            requestedAccessTokenVersion = 2
            oauth2PermissionScopes      = @(
                @{
                    id                      = $mcpScopeId
                    value                   = 'Tools.Invoke'
                    type                    = 'User'
                    isEnabled               = $true
                    adminConsentDisplayName = 'Invoke MCP tools'
                    adminConsentDescription = 'Allows the caller to invoke tools exposed by the MCP server.'
                    userConsentDisplayName  = 'Invoke MCP tools on your behalf'
                    userConsentDescription  = 'Allows the app to invoke MCP tools on your behalf.'
                }
            )
        }
        # The delegated permission that makes the On-Behalf-Of exchange possible.
        requiredResourceAccess = @(
            @{
                resourceAppId  = $state.ApiAppId
                resourceAccess = @(
                    @{ id = $state.ApiScopeId; type = 'Scope' }
                )
            }
        )
    }

    Invoke-PocGraph -Method PATCH -Uri "/applications/$($mcpApp.id)" -Body @{
        identifierUris = @("api://$($mcpApp.appId)")
    } | Out-Null

    $mcpSp = Invoke-PocGraph -Method POST -Uri '/servicePrincipals' -Body @{ appId = $mcpApp.appId }

    $secret = Invoke-PocGraph -Method POST -Uri "/applications/$($mcpApp.id)/addPassword" -Body @{
        passwordCredential = @{ displayName = 'poc-local' }
    }

    Set-PocState @{
        McpAppId      = $mcpApp.appId
        McpObjectId   = $mcpApp.id
        McpSpObjectId = $mcpSp.id
        McpScopeId    = $mcpScopeId
        McpScope      = "api://$($mcpApp.appId)/Tools.Invoke"
        McpIdentifier = "api://$($mcpApp.appId)"
        McpSecret     = $secret.secretText
    }
    Write-Host "  MCP app id: $($mcpApp.appId)" -ForegroundColor Green
    $state = Get-PocState
}

# --- Reconcile the optional claims ----------------------------------------
#
# Runs on every invocation, including when both applications already existed.
# An application registered before this block was added would otherwise keep
# issuing tokens with no agent markers, which only becomes apparent when a
# resource server tries to tell an agent from a person.

Write-Host 'Ensuring both resources request the agent marker claims...' -ForegroundColor Cyan

foreach ($app in @(
    @{ Label = 'API'; Id = $state.ApiObjectId },
    @{ Label = 'MCP'; Id = $state.McpObjectId }
)) {
    $current = Invoke-PocGraph -Uri "/applications/$($app.Id)"
    $have = @($current.optionalClaims.accessToken | ForEach-Object { $_.name })
    $want = @($AgentOptionalClaims.accessToken | ForEach-Object { $_.name })
    $missing = $want | Where-Object { $_ -notin $have }

    if ($missing) {
        Invoke-PocGraph -Method PATCH -Uri "/applications/$($app.Id)" -Body @{
            optionalClaims = $AgentOptionalClaims
        } | Out-Null
        Write-Host "  $($app.Label): added $($missing -join ', ')" -ForegroundColor Green
    } else {
        Write-Host "  $($app.Label): already requesting all agent claims." -ForegroundColor DarkGray
    }
}

# --- Consent: MCP -> API --------------------------------------------------
#
# Without this grant the exchange fails with AADSTS65001. Granted for all
# principals so the exchange behaves the same whichever subject the assertion
# carries - the PoC is testing the token shape, not the consent model.

Write-Host 'Granting the MCP server delegated access to the API...' -ForegroundColor Cyan

$existing = Invoke-PocGraph -Uri "/oauth2PermissionGrants?`$filter=clientId eq '$($state.McpSpObjectId)' and resourceId eq '$($state.ApiSpObjectId)'"

if ($existing.value.Count -gt 0) {
    Write-Host '  Grant already exists - skipping.' -ForegroundColor DarkGray
} else {
    Invoke-PocGraph -Method POST -Uri '/oauth2PermissionGrants' -Body @{
        clientId    = $state.McpSpObjectId
        consentType = 'AllPrincipals'
        resourceId  = $state.ApiSpObjectId
        scope       = 'Records.ReadWrite'
    } | Out-Null
    Write-Host '  Granted Records.ReadWrite.' -ForegroundColor Green
}

Write-PocDotEnv

Write-Host ''
Write-Host 'App registrations ready.' -ForegroundColor Green
Write-Host "  API scope : $($state.ApiScope)"
Write-Host "  MCP scope : $($state.McpScope)"
Write-Host ''
Write-Host 'Next: pwsh tools\02-Setup-AgentIdentity.ps1' -ForegroundColor Cyan
