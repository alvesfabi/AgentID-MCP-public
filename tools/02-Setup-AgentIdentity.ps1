<#
.SYNOPSIS
Creates the agent identity and its agent user, and grants the consent needed
for the agent to act on that user's behalf.

.DESCRIPTION
This script runs the fail-fast gates in order. Each one invalidates the design
if it fails, so they run before any application code exists.

  G1  Can the blueprint be granted the agent-user write permission, and can an
      agent user be created through Graph?
  G2  Can an agent user token be obtained, and does it carry idtyp = user with
      the agent user as subject?

Gates G3 and G4 - whether Entra accepts that token as an On-Behalf-Of
assertion, and what the exchanged token carries - live in 03-Test-ObOGate.ps1,
because they are the point of the whole exercise and deserve their own output.

Requires an existing agent blueprint. Pass its app id and secret.

.EXAMPLE
pwsh tools\02-Setup-AgentIdentity.ps1 `
    -BlueprintAppId 00000000-0000-0000-0000-000000000000 `
    -BlueprintSecret '...' `
    -SponsorUserId 00000000-0000-0000-0000-000000000000
#>
[CmdletBinding()]
param(
    # Optional when 00-Setup-Blueprint.ps1 has already recorded a blueprint.
    [string] $BlueprintAppId,
    [string] $BlueprintSecret,

    # Required once the tenant enforces attribution. A user or group that
    # answers for what the agent does.
    [string] $SponsorUserId,

    [string] $AgentDisplayName = 'PoC ITSM Agent',
    [string] $AgentUserPrefix = 'poc-itsm-agent'
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PocCommon.psm1') -Force

# The application permission a blueprint needs in order to create agent users.
$AgentIdUserWriteRoleId = '4aa6e624-eee0-40ab-bdd8-f9639038a614'

$state = Assert-PocState -Name 'TenantId', 'McpAppId', 'McpSpObjectId'
$tenantId = $state.TenantId

if (-not $BlueprintAppId) { $BlueprintAppId = $state.BlueprintAppId }
if (-not $BlueprintSecret) { $BlueprintSecret = $state.BlueprintSecret }
if (-not $SponsorUserId) { $SponsorUserId = $state.SponsorUserId }

if (-not $BlueprintAppId -or -not $BlueprintSecret) {
    throw 'No blueprint available. Run tools\00-Setup-Blueprint.ps1, or pass -BlueprintAppId and -BlueprintSecret.'
}

Connect-PocGraph -TenantId $tenantId | Out-Null
Set-PocState @{ BlueprintAppId = $BlueprintAppId; BlueprintSecret = $BlueprintSecret }

function Get-BlueprintToken {
    param([string] $Scope = 'https://graph.microsoft.com/.default', [string] $FmiPath)

    $body = @{
        client_id     = $BlueprintAppId
        scope         = $Scope
        grant_type    = 'client_credentials'
        client_secret = $BlueprintSecret
    }
    if ($FmiPath) { $body.fmi_path = $FmiPath }

    try {
        return (Invoke-RestMethod -Method Post `
            -Uri "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token" `
            -Body $body -ContentType 'application/x-www-form-urlencoded').access_token
    } catch {
        throw "Blueprint token request failed: $($_.ErrorDetails.Message)"
    }
}

###############################################################################
# G1 - authorize the blueprint, then create the agent user
###############################################################################

Write-Host ''
Write-Host '=== G1: agent user creation ===' -ForegroundColor Cyan

# Resolve the blueprint's own service principal - the app role is assigned to
# the principal, not to the application.
$bpSp = (Invoke-PocGraph -Uri "/servicePrincipals?`$filter=appId eq '$BlueprintAppId'").value | Select-Object -First 1
if (-not $bpSp) { throw "No service principal found for blueprint $BlueprintAppId." }
Write-Host "  Blueprint principal: $($bpSp.id)"

$graphSp = (Invoke-PocGraph -Uri "/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'").value | Select-Object -First 1

$assignments = Invoke-PocGraph -Uri "/servicePrincipals/$($bpSp.id)/appRoleAssignments"
$hasRole = $assignments.value | Where-Object { $_.appRoleId -eq $AgentIdUserWriteRoleId }

if ($hasRole) {
    Write-Host '  Blueprint already holds the agent-user write permission.' -ForegroundColor DarkGray
} else {
    Write-Host '  Assigning the agent-user write permission to the blueprint...'
    Invoke-PocGraph -Method POST -Uri "/servicePrincipals/$($bpSp.id)/appRoleAssignments" -Body @{
        principalId = $bpSp.id
        resourceId  = $graphSp.id
        appRoleId   = $AgentIdUserWriteRoleId
    } | Out-Null
    Write-Host '  Assigned. Waiting 30s for the assignment to reach the token issuer...' -ForegroundColor DarkGray
    Start-Sleep -Seconds 30
}

Set-PocState @{ BlueprintSpObjectId = $bpSp.id }

# --- agent identity -------------------------------------------------------

if ($state.AgentIdentityId) {
    Write-Host "  Agent identity already created ($($state.AgentIdentityId)) - skipping." -ForegroundColor DarkGray
} else {
    Write-Host '  Creating the agent identity...'
    $bpToken = Get-BlueprintToken

    $body = @{
        displayName              = $AgentDisplayName
        agentIdentityBlueprintId = $BlueprintAppId
    }
    if ($SponsorUserId) {
        $body['sponsors@odata.bind'] = @("https://graph.microsoft.com/v1.0/users/$SponsorUserId")
    }

    $agent = Invoke-PocGraph -Method POST -Beta `
        -Uri '/serviceprincipals/Microsoft.Graph.AgentIdentity' `
        -Token $bpToken -Body $body

    Set-PocState @{
        AgentIdentityId         = $agent.appId
        AgentIdentitySpObjectId = $agent.id
    }
    Write-Host "  Agent identity: $($agent.appId)" -ForegroundColor Green
    $state = Get-PocState
}

# --- agent user -----------------------------------------------------------

if ($state.AgentUserId) {
    Write-Host "  Agent user already created ($($state.AgentUserUpn)) - skipping." -ForegroundColor DarkGray
} else {
    Write-Host '  Creating the agent user...'

    $domain = ((Invoke-PocGraph -Uri '/domains').value | Where-Object { $_.isDefault }).id
    $nickname = "$AgentUserPrefix-$((Get-Random -Maximum 9999).ToString('0000'))"
    $upn = "$nickname@$domain"

    $bpToken = Get-BlueprintToken

    # An agent user has no credentials of its own. It can only be authenticated
    # through its parent agent identity, acting as a federated credential.
    $agentUser = Invoke-PocGraph -Method POST -Beta `
        -Uri '/users' -Token $bpToken -Body @{
            '@odata.type'     = 'microsoft.graph.agentUser'
            displayName       = "$AgentDisplayName (agent user)"
            userPrincipalName = $upn
            mailNickname      = $nickname
            identityParentId  = $state.AgentIdentitySpObjectId
            accountEnabled    = $true
        }

    Set-PocState @{
        AgentUserId  = $agentUser.id
        AgentUserUpn = $agentUser.userPrincipalName
    }
    Write-Host "  Agent user: $($agentUser.userPrincipalName) ($($agentUser.id))" -ForegroundColor Green
    $state = Get-PocState
}

###############################################################################
# Consent: the agent identity acts on behalf of its agent user
#
# An agent user behaves like any other user. Before the agent can obtain a
# token as that user, the agent identity must be authorized against the
# resource - here, the MCP server's scope.
###############################################################################

Write-Host ''
Write-Host '=== Consent: agent identity -> MCP scope ===' -ForegroundColor Cyan

# An agent identity is not returned by the ordinary service principal filter,
# so use the object id recorded at creation rather than looking it up.
$agentSpId = $state.AgentIdentitySpObjectId
$existing = Invoke-PocGraph -Uri "/oauth2PermissionGrants?`$filter=clientId eq '$agentSpId' and resourceId eq '$($state.McpSpObjectId)'"

if ($existing.value.Count -gt 0) {
    Write-Host '  Grant already exists - skipping.' -ForegroundColor DarkGray
} else {
    # consentType Principal, scoped to the agent user specifically. This is the
    # narrow form: the agent may act for this one user and no other.
    Invoke-PocGraph -Method POST -Uri '/oauth2PermissionGrants' -Body @{
        clientId    = $agentSpId
        consentType = 'Principal'
        principalId = $state.AgentUserId
        resourceId  = $state.McpSpObjectId
        scope       = 'Tools.Invoke'
    } | Out-Null
    Write-Host '  Granted Tools.Invoke for the agent user.' -ForegroundColor Green
}

###############################################################################
# G2 - obtain an agent user token
###############################################################################

Write-Host ''
Write-Host '=== G2: agent user token ===' -ForegroundColor Cyan

# Step 1: blueprint token scoped to the agent identity, via fmi_path.
$bpForAgent = Get-BlueprintToken -Scope 'api://AzureADTokenExchange/.default' -FmiPath $state.AgentIdentityId

# Step 2: exchange it for an agent identity credential.
$agentAssertion = (Invoke-RestMethod -Method Post `
    -Uri "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token" `
    -Body @{
        client_id             = $state.AgentIdentityId
        scope                 = 'api://AzureADTokenExchange/.default'
        grant_type            = 'client_credentials'
        client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
        client_assertion      = $bpForAgent
    } -ContentType 'application/x-www-form-urlencoded').access_token

# Step 3: use both to request a token whose subject is the agent user.
try {
    $agentUserToken = (Invoke-RestMethod -Method Post `
        -Uri "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token" `
        -Body @{
            client_id                          = $state.AgentIdentityId
            scope                              = $state.McpScope
            grant_type                         = 'user_fic'
            client_assertion_type              = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
            client_assertion                   = $bpForAgent
            user_id                            = $state.AgentUserId
            user_federated_identity_credential = $agentAssertion
        } -ContentType 'application/x-www-form-urlencoded').access_token
} catch {
    Write-Host ''
    Write-Host 'G2 FAILED - could not obtain an agent user token.' -ForegroundColor Red
    Write-Host $_.ErrorDetails.Message -ForegroundColor Red
    Write-Host ''
    Write-Host 'The agent user path is closed in this tenant. Fall back to the' -ForegroundColor Yellow
    Write-Host 'agent identity plus token forwarding design.' -ForegroundColor Yellow
    exit 1
}

$claims = Show-PocTokenClaims -Token $agentUserToken -Label 'Agent user token (audience: MCP server)'

Write-Host ''
# A user token is identified by a delegated scope claim together with idtyp not
# being 'app'. This holds whether or not include_user_token is configured.
$isUserToken = ($claims.idtyp -ne 'app') -and $claims.scp

if ($isUserToken) {
    Write-Host 'G2 PASSED - this is a delegated user token.' -ForegroundColor Green
    Write-Host "  subject (oid) = $($claims.oid)  the agent user" -ForegroundColor Green
    Write-Host "  actor   (azp) = $($claims.azp)  the agent identity" -ForegroundColor Green
    Write-Host '  On-Behalf-Of is therefore on the table.' -ForegroundColor Green
} else {
    Write-Host "G2 FAILED - idtyp '$($claims.idtyp)', scp '$($claims.scp)'." -ForegroundColor Red
    Write-Host 'This is not a user token and cannot be used as an assertion.' -ForegroundColor Red
}

Write-PocDotEnv

Write-Host ''
Write-Host 'Next: pwsh tools\03-Test-ObOGate.ps1' -ForegroundColor Cyan
