<#
.SYNOPSIS
Shared helpers for the Agent ID / MCP attribution PoC.

Everything the setup scripts need: device code sign-in, Graph calls, JWT
decoding, and a small JSON state file that chains the scripts together.

Import with:
    Import-Module .\tools\PocCommon.psm1 -Force
#>

$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:StatePath = Join-Path $script:RepoRoot 'poc.state.json'

# The Azure CLI public client. Pre-consented for Microsoft Graph in every
# tenant, which is what makes device code sign-in work without registering
# a bootstrap application first.
$script:DeviceCodeClientId = '04b07795-8ddb-461a-bbee-02f9e1bf7b46'
# Microsoft Graph Command Line Tools. Used when a read needs a scope the CLI
# client is not pre-authorized for, such as the usage reports.
$script:GraphCliClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'

$script:GraphV1 = 'https://graph.microsoft.com/v1.0'
$script:GraphBeta = 'https://graph.microsoft.com/beta'
$script:GraphResourceAppId = '00000003-0000-0000-c000-000000000000'

# Identifiers that are the same in every tenant and are published by Microsoft.
# Redaction leaves these alone: replacing them would remove the meaning without
# protecting anything.
$script:PocPublicIds = @(
    '00000000-0000-0000-0000-000000000000',
    '00000003-0000-0000-c000-000000000000', # Microsoft Graph
    '04b07795-8ddb-461a-bbee-02f9e1bf7b46', # Azure CLI public client
    '14d82eec-204b-4c2f-b7e8-296a70dab67e', # Microsoft Graph Command Line Tools
    'fb60f99c-7a34-4190-8149-302f77469936', # AAD Token Exchange endpoint
    '4aa6e624-eee0-40ab-bdd8-f9639038a614'  # AgentIdentity.Create.AgentUser role
)

# Claims that carry no analytical value and are specific to one token. Kept as
# a marker rather than deleted, so the shape of a real token stays visible.
$script:PocOpaqueClaims = @('aio', 'rh', 'uti', 'sid', 'xms_ftd', 'nonce', 'x5t', 'kid')

function Get-PocState {
    <#
    .SYNOPSIS
    Reads the PoC state file. Returns an empty object when it does not exist.
    #>
    if (Test-Path $script:StatePath) {
        return Get-Content $script:StatePath -Raw | ConvertFrom-Json
    }
    return [pscustomobject]@{}
}

function Set-PocState {
    <#
    .SYNOPSIS
    Merges values into the PoC state file.

    .EXAMPLE
    Set-PocState @{ ApiAppId = $appId; ApiSpObjectId = $spId }
    #>
    param(
        [Parameter(Mandatory)]
        [hashtable] $Values
    )

    $state = Get-PocState
    $merged = @{}
    foreach ($p in $state.PSObject.Properties) { $merged[$p.Name] = $p.Value }
    foreach ($k in $Values.Keys) { $merged[$k] = $Values[$k] }

    $merged | ConvertTo-Json -Depth 10 | Set-Content -Path $script:StatePath -Encoding utf8
    Write-Host "  state -> $($Values.Keys -join ', ')" -ForegroundColor DarkGray
}

function Assert-PocState {
    <#
    .SYNOPSIS
    Fails fast with a readable message when a prerequisite value is missing.
    #>
    param(
        [Parameter(Mandatory)] [string[]] $Name
    )

    $state = Get-PocState
    $missing = @()
    foreach ($n in $Name) {
        if (-not $state.$n) { $missing += $n }
    }
    if ($missing.Count -gt 0) {
        throw "Missing state: $($missing -join ', '). Run the earlier setup script first."
    }
    return $state
}

function Connect-PocGraph {
    <#
    .SYNOPSIS
    Signs in with the OAuth device code flow and caches the token in state.

    .DESCRIPTION
    Prints a code and a URL. Complete sign-in in a browser — on any machine,
    with any account — and the function returns once the token is issued.

    Use this rather than an interactive broker: it works against a tenant that
    is not the machine's primary, and it never touches the Windows account.
    #>
    param(
        [Parameter(Mandatory)] [string] $TenantId,
        [string] $Scope = 'https://graph.microsoft.com/.default',
        [string] $ClientId,
        [string] $StateKey = 'AdminToken',
        [switch] $Force
    )

    if (-not $ClientId) { $ClientId = $script:DeviceCodeClientId }
    $expiryKey = "${StateKey}ExpiresOn"

    if (-not $Force) {
        $state = Get-PocState
        $cachedToken = if ($state.PSObject.Properties.Name -contains $StateKey) { $state.$StateKey } else { $null }
        $cachedExpiry = if ($state.PSObject.Properties.Name -contains $expiryKey) { $state.$expiryKey } else { $null }
        if ($cachedToken -and $cachedExpiry) {
            $expires = [datetimeoffset]::FromUnixTimeSeconds([long]$cachedExpiry)
            if ($expires -gt [datetimeoffset]::UtcNow.AddMinutes(5)) {
                Write-Host "Reusing cached token (expires $($expires.ToLocalTime().ToString('HH:mm:ss')))." -ForegroundColor DarkGray
                return $cachedToken
            }
        }
    }

    $deviceCodeBody = @{
        client_id = $ClientId
        scope     = "$Scope offline_access"
    }

    $dc = Invoke-RestMethod -Method Post `
        -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/devicecode" `
        -Body $deviceCodeBody `
        -ContentType 'application/x-www-form-urlencoded'

    Write-Host ''
    Write-Host '  ---------------------------------------------------------' -ForegroundColor Cyan
    Write-Host "  Open:  $($dc.verification_uri)" -ForegroundColor Cyan
    Write-Host "  Code:  $($dc.user_code)" -ForegroundColor Yellow
    Write-Host '  ---------------------------------------------------------' -ForegroundColor Cyan
    Write-Host ''

    # Put the code on the clipboard and open the browser — saves retyping it.
    try {
        Set-Clipboard -Value $dc.user_code
        Write-Host '  (code copied to clipboard)' -ForegroundColor DarkGray
        Start-Process $dc.verification_uri | Out-Null
    } catch {
        Write-Host '  (open the URL manually)' -ForegroundColor DarkGray
    }

    $deadline = (Get-Date).AddSeconds([int]$dc.expires_in)
    $interval = [int]$dc.interval
    if ($interval -lt 3) { $interval = 3 }

    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds $interval

        $tok = $null
        try {
            $tok = Invoke-RestMethod -Method Post `
                -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
                -Body @{
                    grant_type  = 'urn:ietf:params:oauth:grant-type:device_code'
                    client_id   = $ClientId
                    device_code = $dc.device_code
                } `
                -ContentType 'application/x-www-form-urlencoded'
        } catch {
            $err = $_.ErrorDetails.Message | ConvertFrom-Json -ErrorAction SilentlyContinue

            # Expected while the user is still completing sign-in.
            if ($err.error -eq 'authorization_pending') { $tok = $null }
            elseif ($err.error -eq 'slow_down') { $interval += 5; $tok = $null }
            else { throw "Device code sign-in failed: $($err.error) - $($err.error_description)" }
        }

        # Deliberately checked outside the catch: `continue` inside a switch or
        # a catch does not reliably continue the enclosing loop in PowerShell.
        if (-not $tok) { continue }

        $claims = ConvertFrom-PocJwt -Token $tok.access_token
        Write-Host "Signed in as $($claims.upn ?? $claims.preferred_username)" -ForegroundColor Green

        # Secondary tokens (different client, different scopes) are cached under
        # their own key so they never displace the admin token.
        $values = @{
            TenantId  = $TenantId
            AdminUpn  = ($claims.upn ?? $claims.preferred_username)
        }
        $values[$StateKey] = $tok.access_token
        $values[$expiryKey] = [datetimeoffset]::UtcNow.AddSeconds([int]$tok.expires_in).ToUnixTimeSeconds()
        Set-PocState $values
        return $tok.access_token
    }

    throw 'Device code sign-in timed out.'
}

function Get-PocReportsClientId {
    <#
    .SYNOPSIS
    Client ID to use for device-code sign-in when reading the usage reports.
    #>
    return $script:GraphCliClientId
}

function Invoke-PocGraph {
    <#
    .SYNOPSIS
    Calls Microsoft Graph with readable errors.

    .EXAMPLE
    Invoke-PocGraph -Method POST -Uri "$GraphV1/applications" -Body @{ displayName = 'x' }
    #>
    param(
        [string] $Method = 'GET',
        [Parameter(Mandatory)] [string] $Uri,
        $Body,
        [string] $Token,
        [hashtable] $ExtraHeaders,
        [switch] $Beta
    )

    if (-not $Token) {
        $state = Get-PocState
        $Token = $state.AdminToken
        if (-not $Token) { throw 'No token. Run Connect-PocGraph first.' }
    }

    if ($Uri -notmatch '^https?://') {
        $base = if ($Beta) { $script:GraphBeta } else { $script:GraphV1 }
        $Uri = "$base$Uri"
    }

    $headers = @{
        Authorization  = "Bearer $Token"
        'OData-Version' = '4.0'
    }

    # Some Graph queries need an opt-in header — ConsistencyLevel for $count and
    # $search, or Prefer: include-unknown-enum-members to read enum values the
    # published metadata does not list yet.
    if ($ExtraHeaders) {
        foreach ($key in $ExtraHeaders.Keys) { $headers[$key] = $ExtraHeaders[$key] }
    }

    $params = @{
        Method      = $Method
        Uri         = $Uri
        Headers     = $headers
        ContentType = 'application/json'
    }
    if ($null -ne $Body) {
        $params.Body = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 10 }
    }

    try {
        return Invoke-RestMethod @params
    } catch {
        $detail = $_.ErrorDetails.Message
        $status = $_.Exception.Response.StatusCode.value__
        throw "Graph $Method $Uri failed ($status): $detail"
    }
}

function ConvertFrom-PocJwt {
    <#
    .SYNOPSIS
    Decodes a JWT payload. Does not validate the signature — this is for
    inspecting claims, not for making trust decisions.
    #>
    param(
        [Parameter(Mandatory, ValueFromPipeline)] [string] $Token
    )

    process {
        $payload = $Token.Split('.')[1]
        $payload = $payload.Replace('-', '+').Replace('_', '/')
        switch ($payload.Length % 4) {
            2 { $payload += '==' }
            3 { $payload += '=' }
        }
        $json = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload))
        return $json | ConvertFrom-Json
    }
}

function Show-PocTokenClaims {
    <#
    .SYNOPSIS
    Prints the claims that matter for attribution, in a fixed order, so tokens
    from different flows can be compared side by side.
    #>
    param(
        [Parameter(Mandatory)] [string] $Token,
        [string] $Label = 'Token'
    )

    $c = ConvertFrom-PocJwt -Token $Token

    Write-Host ''
    Write-Host "== $Label ==" -ForegroundColor Cyan

    $interesting = @(
        'idtyp', 'sub', 'oid', 'upn', 'preferred_username', 'name',
        'appid', 'azp', 'azpacr', 'xms_par_app_azp',
        'xms_sub_fct', 'xms_act_fct', 'xms_idrel',
        'aud', 'scp', 'roles', 'tid'
    )

    foreach ($k in $interesting) {
        $v = $c.$k
        if ($null -ne $v) {
            if ($v -is [array]) { $v = $v -join ' ' }
            Write-Host ('  {0,-20} {1}' -f $k, $v)
        }
    }

    $shown = $interesting
    $others = $c.PSObject.Properties.Name | Where-Object { $_ -notin $shown }
    if ($others) {
        Write-Host "  (other claims: $($others -join ', '))" -ForegroundColor DarkGray
    }
    return $c
}

function Get-PocAgentUserToken {
    <#
    .SYNOPSIS
    Runs the three-step acquisition that yields a token whose subject is the
    agent user.

    .DESCRIPTION
    Step 1  Blueprint token, scoped to one agent identity through fmi_path.
    Step 2  Exchange it for a credential that represents the agent identity.
    Step 3  Present both to request a token for the agent user.

    The result is an ordinary user token. That is the whole point: it can be
    used as an On-Behalf-Of assertion, which an application-only token cannot.

    .PARAMETER Scope
    The resource being requested. Defaults to the MCP server's scope.
    #>
    param(
        [string] $Scope,
        [switch] $ReturnAll
    )

    $state = Assert-PocState -Name 'TenantId', 'BlueprintAppId', 'BlueprintSecret', 'AgentIdentityId', 'AgentUserId'
    if (-not $Scope) { $Scope = $state.McpScope }

    $tenantId = $state.TenantId
    $tokenUrl = "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token"
    $assertionType = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'

    # Step 1
    $bpForAgent = (Invoke-RestMethod -Method Post -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body @{
        client_id     = $state.BlueprintAppId
        scope         = 'api://AzureADTokenExchange/.default'
        grant_type    = 'client_credentials'
        client_secret = $state.BlueprintSecret
        fmi_path      = $state.AgentIdentityId
    }).access_token

    # Step 2
    $agentAssertion = (Invoke-RestMethod -Method Post -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body @{
        client_id             = $state.AgentIdentityId
        scope                 = 'api://AzureADTokenExchange/.default'
        grant_type            = 'client_credentials'
        client_assertion_type = $assertionType
        client_assertion      = $bpForAgent
    }).access_token

    # Step 3
    $agentUserToken = (Invoke-RestMethod -Method Post -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body @{
        client_id                          = $state.AgentIdentityId
        scope                              = $Scope
        grant_type                         = 'user_fic'
        client_assertion_type              = $assertionType
        client_assertion                   = $bpForAgent
        user_id                            = $state.AgentUserId
        user_federated_identity_credential = $agentAssertion
    }).access_token

    if ($ReturnAll) {
        return [pscustomobject]@{
            BlueprintToken = $bpForAgent
            AgentAssertion = $agentAssertion
            AgentUserToken = $agentUserToken
        }
    }
    return $agentUserToken
}

function Get-PocAgentIdentityToken {
    <#
    .SYNOPSIS
    Acquires an application-only token whose principal is the agent identity.

    .DESCRIPTION
    This is the pattern common today, reproduced faithfully: the
    agent authenticates as itself and nothing else. The resulting token carries
    app roles rather than delegated scopes, and its subject is the application.

    Step 1  Blueprint token, scoped to one agent identity through fmi_path.
    Step 2  Exchange it for a token addressed to the target resource.

    .PARAMETER Scope
    The resource being requested, in /.default form.
    #>
    param(
        [Parameter(Mandatory)] [string] $Scope
    )

    $state = Assert-PocState -Name 'TenantId', 'BlueprintAppId', 'BlueprintSecret', 'AgentIdentityId'
    $tokenUrl = "https://login.microsoftonline.com/$($state.TenantId)/oauth2/v2.0/token"
    $assertionType = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'

    $bpForAgent = (Invoke-RestMethod -Method Post -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body @{
        client_id     = $state.BlueprintAppId
        scope         = 'api://AzureADTokenExchange/.default'
        grant_type    = 'client_credentials'
        client_secret = $state.BlueprintSecret
        fmi_path      = $state.AgentIdentityId
    }).access_token

    return (Invoke-RestMethod -Method Post -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body @{
        client_id             = $state.AgentIdentityId
        scope                 = $Scope
        grant_type            = 'client_credentials'
        client_assertion_type = $assertionType
        client_assertion      = $bpForAgent
    }).access_token
}

function Write-PocDotEnv {
    <#
    .SYNOPSIS
    Projects the state file into http/.env so the REST Client demo can read it
    with {{$dotenv NAME}}.
    #>
    $state = Get-PocState
    $lines = @(
        '# Generated by tools/PocCommon.psm1 - do not commit, do not edit by hand.',
        "# Written $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')."
    )
    # Admin sign-in artifacts stay in the state file. Neither service nor the
    # REST Client demo needs them, and a bearer token for a Global Administrator
    # has no business sitting in a dotenv that two processes and an editor
    # extension all read.
    $notForDotEnv = @('AdminToken', 'AdminTokenExpiresOn', 'ReportsToken', 'ReportsTokenExpiresOn', 'AdminUpn')
    foreach ($p in $state.PSObject.Properties | Sort-Object Name) {
        if ($notForDotEnv -contains $p.Name) { continue }
        $lines += "$($p.Name)=$($p.Value)"
    }

    # http/.env feeds the REST Client demo; the root .env feeds the Node services.
    foreach ($target in @((Join-Path $script:RepoRoot 'http\.env'), (Join-Path $script:RepoRoot '.env'))) {
        $lines | Set-Content -Path $target -Encoding utf8
        Write-Host "Wrote $target" -ForegroundColor Green
    }
}

function Protect-PocEvidence {
    <#
    .SYNOPSIS
    Replaces tenant-specific identifiers in an evidence object with stable
    placeholders, so the result can be published.

    .DESCRIPTION
    Evidence files are the most useful artifacts in this repo and the most
    likely to leak a tenant. This walks the object and rewrites it:

      - Identifiers known from the state file become role-labelled placeholders
        (<tenant-id>, <agent-user-object-id>, and so on), so a reader can still
        tell which object a claim points at.
      - Any other GUID or address becomes a numbered placeholder.
      - Well-known Microsoft identifiers are left intact.
      - Per-token noise (aio, rh, uti, sid, xms_ftd) becomes <redacted>.

    Replacement is by value and stable within a call, so two claims that held
    the same identifier still hold the same placeholder. That property is what
    makes the application-only evidence readable: azp, oid and sub collapsing
    to one value is the finding, and it survives redaction.
    #>
    param(
        [Parameter(Mandatory)] $InputObject
    )

    $state = Get-PocState
    $labels = [ordered]@{
        TenantId                = 'tenant-id'
        BlueprintAppId          = 'blueprint-app-id'
        BlueprintObjectId       = 'blueprint-object-id'
        BlueprintSpObjectId     = 'blueprint-sp-object-id'
        AgentIdentityId         = 'agent-identity-app-id'
        AgentIdentitySpObjectId = 'agent-identity-object-id'
        AgentUserId             = 'agent-user-object-id'
        AgentUserUpn            = 'agent-user-upn'
        ApiAppId                = 'api-app-id'
        ApiObjectId             = 'api-object-id'
        ApiSpObjectId           = 'api-sp-object-id'
        McpAppId                = 'mcp-app-id'
        McpObjectId             = 'mcp-object-id'
        McpSpObjectId           = 'mcp-sp-object-id'
        SponsorUserId           = 'sponsor-object-id'
        AdminUpn                = 'admin-upn'
    }

    $script:PocScrubMap = [ordered]@{}
    foreach ($key in $labels.Keys) {
        $prop = $state.PSObject.Properties | Where-Object { $_.Name -eq $key }
        if ($prop -and $prop.Value) {
            $script:PocScrubMap[[string]$prop.Value] = "<$($labels[$key])>"
        }
    }
    $script:PocScrubCounters = @{ guid = 0; upn = 0; subject = 0 }

    return (Convert-PocEvidenceNode -Node $InputObject)
}

function Get-PocScrubPlaceholder {
    param([string] $Value, [string] $Kind)

    if ($script:PocScrubMap.Contains($Value)) { return $script:PocScrubMap[$Value] }
    $script:PocScrubCounters[$Kind]++
    $script:PocScrubMap[$Value] = "<$Kind-$($script:PocScrubCounters[$Kind])>"
    return $script:PocScrubMap[$Value]
}

function Convert-PocScrubText {
    param([string] $Text)

    if ([string]::IsNullOrEmpty($Text)) { return $Text }

    foreach ($known in @($script:PocScrubMap.Keys)) {
        if ($Text.Contains($known)) { $Text = $Text.Replace($known, $script:PocScrubMap[$known]) }
    }

    $guidPattern = '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'
    foreach ($guid in ([regex]::Matches($Text, $guidPattern) | ForEach-Object { $_.Value } | Select-Object -Unique)) {
        if ($script:PocPublicIds -contains $guid.ToLower()) { continue }
        $Text = $Text.Replace($guid, (Get-PocScrubPlaceholder -Value $guid -Kind 'guid'))
    }

    $upnPattern = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
    foreach ($upn in ([regex]::Matches($Text, $upnPattern) | ForEach-Object { $_.Value } | Select-Object -Unique)) {
        $Text = $Text.Replace($upn, (Get-PocScrubPlaceholder -Value $upn -Kind 'upn'))
    }

    return $Text
}

function Convert-PocEvidenceNode {
    param($Node, [string] $Name = '')

    if ($null -eq $Node) { return $null }
    if ($Name -and ($script:PocOpaqueClaims -contains $Name)) { return '<redacted>' }

    if ($Node -is [string]) {
        $scrubbed = Convert-PocScrubText -Text $Node
        # A pairwise subject is not a GUID and will not have matched anything
        # above, but it still identifies one user to one application.
        if ($Name -eq 'sub' -and $scrubbed -eq $Node -and $Node.Length -gt 20) {
            return (Get-PocScrubPlaceholder -Value $Node -Kind 'subject')
        }
        return $scrubbed
    }

    if ($Node -is [System.Collections.IDictionary]) {
        $out = [ordered]@{}
        foreach ($key in $Node.Keys) { $out[$key] = Convert-PocEvidenceNode -Node $Node[$key] -Name $key }
        return [pscustomobject]$out
    }

    if ($Node -is [System.Collections.IEnumerable]) {
        # The leading comma stops PowerShell unwrapping a single-element array
        # on return, which would turn a one-entry roles claim into a bare string
        # and change the shape of the evidence without any error.
        $items = @(foreach ($item in $Node) { Convert-PocEvidenceNode -Node $item })
        return , $items
    }

    if ($Node.PSObject.Properties.Name.Count -gt 0 -and $Node -isnot [ValueType]) {
        $out = [ordered]@{}
        foreach ($p in $Node.PSObject.Properties) { $out[$p.Name] = Convert-PocEvidenceNode -Node $p.Value -Name $p.Name }
        return [pscustomobject]$out
    }

    return $Node
}

function Save-PocEvidence {
    <#
    .SYNOPSIS
    Writes an evidence file to docs/evidence, redacted by default.

    .DESCRIPTION
    Redacted output is safe to commit. -Unredacted writes alongside it with an
    .unredacted.json suffix, which .gitignore excludes — use it only when the
    real identifiers are needed to debug, and never share the result.

    .EXAMPLE
    Save-PocEvidence -Name 'gates-g3-g4' -Data $result
    #>
    param(
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] $Data,
        [switch] $Unredacted
    )

    $dir = Join-Path $script:RepoRoot 'docs\evidence'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    $path = Join-Path $dir "$Name.json"
    Protect-PocEvidence -InputObject $Data | ConvertTo-Json -Depth 12 | Set-Content -Path $path -Encoding utf8
    Write-Host "Evidence written to docs\evidence\$Name.json" -ForegroundColor Green

    if ($Unredacted) {
        $rawPath = Join-Path $dir "$Name.unredacted.json"
        $Data | ConvertTo-Json -Depth 12 | Set-Content -Path $rawPath -Encoding utf8
        Write-Host "  Also wrote $Name.unredacted.json - gitignored, do not share." -ForegroundColor Yellow
    }

    return $path
}

Export-ModuleMember -Function `
    Get-PocState, Set-PocState, Assert-PocState, Connect-PocGraph, `
    Invoke-PocGraph, ConvertFrom-PocJwt, Show-PocTokenClaims, `
    Get-PocAgentUserToken, Get-PocAgentIdentityToken, Write-PocDotEnv, `
    Get-PocReportsClientId, Protect-PocEvidence, Save-PocEvidence
