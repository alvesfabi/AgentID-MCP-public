<#
.SYNOPSIS
G3 and G4 - the hypothesis the whole PoC rests on.

.DESCRIPTION
G3  Does Entra accept an agent user token as an On-Behalf-Of assertion?
G4  Does the exchanged token still carry the agent user as subject, and what
    occupies the actor claim?

If G3 fails, the design reverts to token forwarding with a single audience,
and no application code has been written yet. That is the point of running it
here rather than after building three services.

Run before starting the API and MCP server - this talks only to Entra.

.EXAMPLE
pwsh tools\03-Test-ObOGate.ps1
#>
[CmdletBinding()]
param(
    [switch] $SaveEvidence
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PocCommon.psm1') -Force

$state = Assert-PocState -Name 'TenantId', 'McpAppId', 'McpSecret', 'McpScope', 'ApiScope', 'AgentUserId'
$tokenUrl = "https://login.microsoftonline.com/$($state.TenantId)/oauth2/v2.0/token"

Write-Host ''
Write-Host '=== Inbound: agent user token, audience = MCP server ===' -ForegroundColor Cyan
$inbound = Get-PocAgentUserToken -Scope $state.McpScope
$inClaims = Show-PocTokenClaims -Token $inbound -Label 'Inbound token (what the MCP server receives)'

###############################################################################
# G3 - the exchange
###############################################################################

Write-Host ''
Write-Host '=== G3: On-Behalf-Of exchange at the MCP server ===' -ForegroundColor Cyan
Write-Host '  Assertion subject: the agent user.'
Write-Host '  Requesting:        the downstream API scope.'

try {
    $obo = Invoke-RestMethod -Method Post -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body @{
        grant_type            = 'urn:ietf:params:oauth:grant-type:jwt-bearer'
        client_id             = $state.McpAppId
        client_secret         = $state.McpSecret
        assertion             = $inbound
        scope                 = $state.ApiScope
        requested_token_use   = 'on_behalf_of'
    }
} catch {
    $detail = $_.ErrorDetails.Message
    Write-Host ''
    Write-Host 'G3 FAILED - Entra rejected the agent user token as an assertion.' -ForegroundColor Red
    Write-Host $detail -ForegroundColor Red
    Write-Host ''
    Write-Host 'Read the error code before concluding the hypothesis is wrong:' -ForegroundColor Yellow
    Write-Host '  AADSTS65001  - consent missing. Fixable. Re-run 01, then retry.' -ForegroundColor Yellow
    Write-Host '  AADSTS50013  - assertion rejected. This is the real failure.' -ForegroundColor Yellow
    Write-Host '  AADSTS500131 - audience mismatch on the assertion.' -ForegroundColor Yellow
    Write-Host ''
    Write-Host 'If the assertion itself is rejected, fall back to forwarding the' -ForegroundColor Yellow
    Write-Host 'agent identity token under a single shared audience.' -ForegroundColor Yellow

    if ($SaveEvidence) {
        Save-PocEvidence -Name 'g3-result' -Data @{
            gate      = 'G3'
            result    = 'failed'
            error     = $detail
            timestamp = (Get-Date).ToString('o')
        } | Out-Null
    }
    exit 1
}

Write-Host ''
Write-Host 'G3 PASSED - the exchange succeeded.' -ForegroundColor Green

###############################################################################
# G4 - what survived the exchange
###############################################################################

Write-Host ''
Write-Host '=== G4: what the downstream API will see ===' -ForegroundColor Cyan
$outClaims = Show-PocTokenClaims -Token $obo.access_token -Label 'Exchanged token (what the API receives)'

Write-Host ''
Write-Host '--- Attribution check ---' -ForegroundColor Cyan

$subjectPreserved = ($outClaims.oid -eq $state.AgentUserId)

if ($subjectPreserved) {
    Write-Host '  Subject preserved: the API sees the agent user, not the MCP server.' -ForegroundColor Green
    Write-Host "    oid = $($outClaims.oid)"
    Write-Host '  This is the claim to map onto the downstream user record.' -ForegroundColor Green
    Write-Host '  Map on oid. Never on sub - sub is audience-specific and differs' -ForegroundColor Yellow
    Write-Host '  per resource, so a mapping built on it breaks silently.' -ForegroundColor Yellow
} else {
    Write-Host '  Subject NOT preserved. The exchange replaced the subject.' -ForegroundColor Red
    Write-Host "    expected oid = $($state.AgentUserId)"
    Write-Host "    actual   oid = $($outClaims.oid)"
}

Write-Host ''
Write-Host "  Actor (azp): $($outClaims.azp)"
if ($outClaims.azp -eq $state.McpAppId) {
    Write-Host '    The MCP server, as expected for an exchange. Attribution to the' -ForegroundColor DarkGray
    Write-Host '    agent therefore has to come from the subject, not the actor.' -ForegroundColor DarkGray
}
if ($outClaims.xms_par_app_azp) {
    Write-Host "  Parent blueprint (xms_par_app_azp): $($outClaims.xms_par_app_azp)"
    Write-Host '    Useful for logging and attribution. Not for authorization.' -ForegroundColor DarkGray
}

if ($SaveEvidence) {
    Save-PocEvidence -Name 'gates-g3-g4' -Data ([pscustomobject]@{
        timestamp          = (Get-Date).ToString('o')
        g3                 = 'passed'
        g4SubjectPreserved = $subjectPreserved
        inboundClaims      = $inClaims
        exchangedClaims    = $outClaims
    }) | Out-Null
}

Write-Host ''
Write-Host 'Next: start the API and MCP server, then run the live demo:' -ForegroundColor Cyan
Write-Host '  npm install && npm run start:api      (terminal 1)'
Write-Host '  npm run start:mcp                     (terminal 2)'
Write-Host '  open http\demo-agent-user-obo.http    (VS Code REST Client)'
