<#
.SYNOPSIS
Creates an agent blueprint - the parent application every agent identity in
this PoC descends from.

.DESCRIPTION
A blueprint is not an ordinary app registration. It is created through the beta
Graph endpoint with a distinct OData type.

The documented path grants the calling client a set of delegated blueprint
permissions first. That turns out to be unnecessary when the caller signs in
with a client holding Directory.AccessAsUser.All and holds a directory role
that permits the operation - Graph authorizes against the role. Verified in a
test tenant: the token carried none of the blueprint scopes and creation
succeeded anyway.

So this script attempts the creation first and only falls back to granting the
scopes if Entra actually refuses. Granting permissions nobody needed is a
tenant change somebody has to explain later.

The signed-in account must hold Global Administrator or Agent ID Administrator.

.EXAMPLE
pwsh tools\00-Setup-Blueprint.ps1 -TenantId 00000000-0000-0000-0000-000000000000
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $TenantId,
    [string] $DisplayName = 'AutonomousAgentForServiceNowPoC',

    # Defaults to the signed-in account. Attribution requires a sponsor - a
    # principal that answers for what agents under this blueprint do.
    [string] $SponsorUserId
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PocCommon.psm1') -Force

# Delegated permissions the documentation calls for. Granted only on demand.
$BlueprintScopes = @(
    'AgentIdentityBlueprint.Create'
    'AgentIdentityBlueprintPrincipal.Create'
    'AgentIdentityBlueprint.AddRemoveCreds.All'
    'AgentIdentityBlueprint.ReadWrite.All'
    'AgentIdentity.Read.All'
)

# The Azure CLI public client, used for device code sign-in.
$DeviceCodeClientId = '04b07795-8ddb-461a-bbee-02f9e1bf7b46'

function Grant-BlueprintScope {
    <#
    .SYNOPSIS
    Fallback: grants the sign-in client the blueprint scopes, then
    re-authenticates so the new token carries them.
    #>
    Write-Host ''
    Write-Host '  Granting blueprint scopes to the sign-in client...' -ForegroundColor Yellow

    $graphSp = (Invoke-PocGraph -Uri "/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'").value | Select-Object -First 1

    $clientSp = (Invoke-PocGraph -Uri "/servicePrincipals?`$filter=appId eq '$DeviceCodeClientId'").value | Select-Object -First 1
    if (-not $clientSp) {
        $clientSp = Invoke-PocGraph -Method POST -Uri '/servicePrincipals' -Body @{ appId = $DeviceCodeClientId }
    }

    $grants = Invoke-PocGraph -Uri "/oauth2PermissionGrants?`$filter=clientId eq '$($clientSp.id)' and resourceId eq '$($graphSp.id)'"
    $existing = $grants.value | Where-Object { $_.consentType -eq 'AllPrincipals' } | Select-Object -First 1

    if ($existing) {
        $current = ($existing.scope -split ' ') | Where-Object { $_ }
        $missing = $BlueprintScopes | Where-Object { $_ -notin $current }
        if ($missing.Count -gt 0) {
            Invoke-PocGraph -Method PATCH -Uri "/oauth2PermissionGrants/$($existing.id)" -Body @{
                scope = (($current + $missing) -join ' ')
            } | Out-Null
        }
        # Original scope recorded so teardown restores it rather than deleting
        # a grant that existed before this PoC touched the tenant.
        Set-PocState @{ ClientGrantId = $existing.id; ClientGrantOriginalScope = $existing.scope }
    } else {
        $newGrant = Invoke-PocGraph -Method POST -Uri '/oauth2PermissionGrants' -Body @{
            clientId    = $clientSp.id
            consentType = 'AllPrincipals'
            resourceId  = $graphSp.id
            scope       = ($BlueprintScopes -join ' ')
        }
        Set-PocState @{ ClientGrantId = $newGrant.id; ClientGrantCreatedByPoc = $true }
    }

    Write-Host '  Granted. Re-authenticating so the token carries the new scopes...' -ForegroundColor Yellow
    Start-Sleep -Seconds 20
    Connect-PocGraph -TenantId $TenantId -Force | Out-Null
}

Write-Host ''
Write-Host "Tenant:    $TenantId" -ForegroundColor Cyan
Write-Host "Blueprint: $DisplayName" -ForegroundColor Cyan

Connect-PocGraph -TenantId $TenantId | Out-Null
$state = Get-PocState

if ($state.BlueprintAppId) {
    Write-Host ''
    Write-Host "A blueprint is already recorded: $($state.BlueprintAppId)" -ForegroundColor Yellow
    Write-Host 'Remove it from poc.state.json first if you want a new one.' -ForegroundColor Yellow
    return
}

if (-not $SponsorUserId) {
    $me = Invoke-PocGraph -Uri '/me'
    $SponsorUserId = $me.id
    Write-Host "Sponsor:   $($me.userPrincipalName)" -ForegroundColor Cyan
}

###############################################################################
# Create the blueprint - attempt first, grant only if refused
###############################################################################

Write-Host ''
Write-Host '=== Creating the blueprint ===' -ForegroundColor Cyan

$body = @{
    '@odata.type'         = 'Microsoft.Graph.AgentIdentityBlueprint'
    displayName           = $DisplayName
    'sponsors@odata.bind' = @("https://graph.microsoft.com/v1.0/users/$SponsorUserId")
}

try {
    $blueprint = Invoke-PocGraph -Method POST -Beta -Uri '/applications' -Body $body
    Write-Host '  Created. The directory role authorized it - no scope grant needed.' -ForegroundColor Green
} catch {
    if ($_.Exception.Message -match '403|Authorization_RequestDenied|InsufficientClaims') {
        Write-Host '  Refused. Falling back to the documented permission grant.' -ForegroundColor Yellow
        Grant-BlueprintScope
        $blueprint = Invoke-PocGraph -Method POST -Beta -Uri '/applications' -Body $body
        Write-Host '  Created after granting blueprint scopes.' -ForegroundColor Green
    } else {
        throw
    }
}

Set-PocState @{
    BlueprintAppId    = $blueprint.appId
    BlueprintObjectId = $blueprint.id
    BlueprintName     = $DisplayName
    SponsorUserId     = $SponsorUserId
}
Write-Host "  App id:    $($blueprint.appId)" -ForegroundColor Green
Write-Host "  Object id: $($blueprint.id)" -ForegroundColor Green

# --- blueprint principal --------------------------------------------------

Write-Host ''
Write-Host '  Creating the blueprint principal...'
Write-Host '  (distinct from the agent identities it will later parent)' -ForegroundColor DarkGray

$bpPrincipal = Invoke-PocGraph -Method POST -Beta `
    -Uri '/serviceprincipals/graph.agentIdentityBlueprintPrincipal' `
    -Body @{ appId = $blueprint.appId }

Set-PocState @{ BlueprintSpObjectId = $bpPrincipal.id }
Write-Host "  Principal: $($bpPrincipal.id)" -ForegroundColor Green

# --- identifier URI and scope ---------------------------------------------

Write-Host ''
Write-Host '  Setting the identifier URI and access_agent scope...'

Invoke-PocGraph -Method PATCH -Beta -Uri "/applications/$($blueprint.id)" -Body @{
    identifierUris = @("api://$($blueprint.appId)")
    api            = @{
        oauth2PermissionScopes = @(
            @{
                id                      = [guid]::NewGuid().ToString()
                value                   = 'access_agent'
                type                    = 'User'
                isEnabled               = $true
                adminConsentDisplayName = 'Access agent'
                adminConsentDescription = 'Allow the application to access the agent on behalf of the signed-in user.'
                userConsentDisplayName  = 'Access agent'
                userConsentDescription  = 'Allow the application to access the agent on your behalf.'
            }
        )
    }
} | Out-Null
Write-Host '  Configured.' -ForegroundColor Green

# --- credential -----------------------------------------------------------

Write-Host ''
Write-Host '  Adding a client secret...'
Write-Host '  (local development only - production uses a managed identity)' -ForegroundColor DarkGray

$secret = Invoke-PocGraph -Method POST -Beta -Uri "/applications/$($blueprint.id)/addPassword" -Body @{
    passwordCredential = @{
        displayName = 'poc-local'
        endDateTime = (Get-Date).AddMonths(6).ToString('o')
    }
}

Set-PocState @{ BlueprintSecret = $secret.secretText }
Write-Host '  Secret stored in poc.state.json (gitignored).' -ForegroundColor Green

# --- confirm the credential works -----------------------------------------

Write-Host ''
Write-Host '  Verifying the blueprint can acquire a token...'
$check = Invoke-RestMethod -Method Post `
    -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
    -ContentType 'application/x-www-form-urlencoded' `
    -Body @{
        client_id     = $blueprint.appId
        scope         = 'https://graph.microsoft.com/.default'
        grant_type    = 'client_credentials'
        client_secret = $secret.secretText
    }
Write-Host "  Token acquired (expires in $($check.expires_in)s)." -ForegroundColor Green

###############################################################################

Write-PocDotEnv

Write-Host ''
Write-Host 'Blueprint ready.' -ForegroundColor Green
Write-Host "  $DisplayName"
Write-Host "  app id $($blueprint.appId)"
Write-Host ''
Write-Host 'Next:' -ForegroundColor Cyan
Write-Host "  pwsh tools\01-Setup-AppRegistrations.ps1 -TenantId $TenantId"
Write-Host '  pwsh tools\02-Setup-AgentIdentity.ps1'
