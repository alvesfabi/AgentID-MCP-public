<#
.SYNOPSIS
Deletes everything the PoC created.

.DESCRIPTION
Worth running. An agent user is a real user object in the directory; leaving
test ones behind distorts inventory and confuses anyone who looks later.

Deletes in dependency order, and tolerates objects that are already gone.

.EXAMPLE
pwsh tools\99-Teardown.ps1 -WhatIf
pwsh tools\99-Teardown.ps1 -Confirm:$false
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    # Leaves the blueprint alone by default - it is usually shared and was
    # probably not created by this PoC.
    [switch] $IncludeBlueprintRoleAssignment
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PocCommon.psm1') -Force

$state = Assert-PocState -Name 'TenantId'
Connect-PocGraph -TenantId $state.TenantId | Out-Null

function Remove-PocObject {
    param([string] $Label, [string] $Uri, [switch] $Beta)

    if (-not $Uri) { return }
    if (-not $PSCmdlet.ShouldProcess($Label, 'Delete')) { return }

    try {
        Invoke-PocGraph -Method DELETE -Uri $Uri -Beta:$Beta | Out-Null
        Write-Host "  Deleted $Label" -ForegroundColor Green
    } catch {
        if ($_.Exception.Message -match '404|ResourceNotFound|Request_ResourceNotFound') {
            Write-Host "  $Label already gone" -ForegroundColor DarkGray
        } else {
            Write-Host "  Could not delete $Label - $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

Write-Host ''
Write-Host 'Tearing down PoC objects...' -ForegroundColor Cyan

# Permission grants first, so nothing references objects mid-delete.
foreach ($clientId in @($state.McpSpObjectId, $state.AgentIdentitySpObjectId)) {
    if (-not $clientId) { continue }
    $grants = Invoke-PocGraph -Uri "/oauth2PermissionGrants?`$filter=clientId eq '$clientId'"
    foreach ($g in $grants.value) {
        Remove-PocObject -Label "permission grant $($g.id)" -Uri "/oauth2PermissionGrants/$($g.id)"
    }
}

if ($state.AgentUserId) {
    Remove-PocObject -Label "agent user $($state.AgentUserUpn)" -Uri "/users/$($state.AgentUserId)" -Beta
}

if ($state.AgentIdentitySpObjectId) {
    Remove-PocObject -Label 'agent identity' -Uri "/serviceprincipals/$($state.AgentIdentitySpObjectId)" -Beta
}

# Deleting the application removes its service principal with it.
if ($state.McpObjectId) {
    Remove-PocObject -Label 'MCP application' -Uri "/applications/$($state.McpObjectId)"
}
if ($state.ApiObjectId) {
    Remove-PocObject -Label 'API application' -Uri "/applications/$($state.ApiObjectId)"
}

if ($IncludeBlueprintRoleAssignment -and $state.BlueprintSpObjectId) {
    $roleId = '4aa6e624-eee0-40ab-bdd8-f9639038a614'
    $assignments = Invoke-PocGraph -Uri "/servicePrincipals/$($state.BlueprintSpObjectId)/appRoleAssignments"
    foreach ($a in $assignments.value | Where-Object { $_.appRoleId -eq $roleId }) {
        Remove-PocObject -Label 'blueprint agent-user permission' `
            -Uri "/servicePrincipals/$($state.BlueprintSpObjectId)/appRoleAssignments/$($a.id)"
    }
}

# The blueprint itself. Its principal goes with it.
if ($state.BlueprintObjectId) {
    Remove-PocObject -Label "blueprint $($state.BlueprintName)" -Uri "/applications/$($state.BlueprintObjectId)" -Beta
}

# Restore the sign-in client's permission grant, if the fallback path ever ran.
# Only reached when Entra refused the unprivileged attempt - normally there is
# nothing here to undo.
if ($state.ClientGrantId) {
    if ($state.ClientGrantCreatedByPoc) {
        Remove-PocObject -Label 'sign-in client permission grant' -Uri "/oauth2PermissionGrants/$($state.ClientGrantId)"
    } elseif ($state.ClientGrantOriginalScope -and $PSCmdlet.ShouldProcess('sign-in client grant', 'Restore original scopes')) {
        Invoke-PocGraph -Method PATCH -Uri "/oauth2PermissionGrants/$($state.ClientGrantId)" -Body @{
            scope = $state.ClientGrantOriginalScope
        } | Out-Null
        Write-Host '  Restored the original scopes on the sign-in client grant' -ForegroundColor Green
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
foreach ($f in @('poc.state.json', '.env', 'http\.env')) {
    $path = Join-Path $repoRoot $f
    if ((Test-Path $path) -and $PSCmdlet.ShouldProcess($f, 'Delete local file')) {
        Remove-Item $path -Force
        Write-Host "  Removed $f" -ForegroundColor Green
    }
}

Write-Host ''
Write-Host 'Teardown complete.' -ForegroundColor Green
Write-Host 'Deleted directory objects sit in the recycle bin for 30 days.' -ForegroundColor DarkGray
