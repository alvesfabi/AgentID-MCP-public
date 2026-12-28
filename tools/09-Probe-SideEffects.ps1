<#
.SYNOPSIS
Answers the four side-effect questions that published documentation leaves open.

.DESCRIPTION
docs/side-effects.md settles eleven of its fourteen rows by citation. Four need a
tenant to answer: whether an agent user flows through outbound provisioning (S9),
whether group-based licensing reaches it (S4), whether it inflates usage and
adoption reporting (S12), and whether it surfaces in address lists and people
pickers (S1).

Every call here is a GET. Nothing is created, modified or deleted, no
provisioning cycle is triggered, and no licence is assigned.

Read-only carries a cost worth stating plainly: some of these questions can only
be settled completely by an action that writes. Where that is the case the script
reports how far reading gets you and names the write that would finish the job,
rather than presenting a partial answer as a whole one.

Several questions also have a precondition the tenant may not meet. There is
nothing to learn about group-based licensing in a tenant with no licensed groups.
Where a precondition is missing the result is INCONCLUSIVE and the script names
what would have to exist — a negative that only reflects an empty tenant is worse
than no answer, because it looks like one.

.PARAMETER SaveEvidence
Also write the collected results to docs/evidence/side-effect-probe.json.

.PARAMETER WithReports
Sign in a second time for the Microsoft 365 usage reports. The device-code client
used elsewhere is not pre-authorized for `Reports.Read.All`, so the S12 report
half needs its own token. This triggers a device-code sign-in.

.PARAMETER MaxServicePrincipals
Caps the S9 scan. Graph offers no filter for "has a provisioning job", so finding
one means asking service principals in turn.

.EXAMPLE
pwsh tools\09-Probe-SideEffects.ps1

.EXAMPLE
pwsh tools\09-Probe-SideEffects.ps1 -WithReports -SaveEvidence
#>
[CmdletBinding()]
param(
    [switch] $SaveEvidence,
    [switch] $WithReports,
    [int] $MaxServicePrincipals = 250
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'PocCommon.psm1') -Force

$state = Get-PocState
$token = Connect-PocGraph -TenantId $state.TenantId

$eventual = @{ ConsistencyLevel = 'eventual' }
$findings = [System.Collections.Generic.List[object]]::new()

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

function Show-Section {
    param([string] $Title)
    Write-Host ''
    Write-Host "== $Title " -NoNewline -ForegroundColor Cyan
    Write-Host ('=' * [Math]::Max(0, 62 - $Title.Length)) -ForegroundColor Cyan
}

function Get-Prop {
    param($Object, [string] $Name)
    if ($null -eq $Object) { return $null }
    if ($Object.PSObject.Properties.Name -contains $Name) { return $Object.$Name }
    return $null
}

function Get-Count {
    param($Value)
    if ($null -eq $Value) { return 0 }
    return @($Value).Count
}

# A probe that stops on the first missing permission answers nothing. Failures
# are recorded and reported, not thrown.
function Get-GraphOrNull {
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [hashtable] $Headers,
        [string] $UseToken,
        [switch] $Beta,
        [switch] $Quiet
    )
    $callToken = if ($UseToken) { $UseToken } else { $token }
    try {
        if ($Beta) {
            return Invoke-PocGraph -Token $callToken -Uri $Uri -ExtraHeaders $Headers -Beta
        }
        return Invoke-PocGraph -Token $callToken -Uri $Uri -ExtraHeaders $Headers
    } catch {
        if (-not $Quiet) {
            $message = $_.Exception.Message
            if ($message -match 'Authorization_RequestDenied|\(403\)') {
                Write-Host "  [permission] $Uri" -ForegroundColor Yellow
                Write-Host '               The signed-in token lacks the scope for this read.' -ForegroundColor DarkGray
            } else {
                Write-Host "  [failed] $Uri" -ForegroundColor Yellow
                Write-Host "           $message" -ForegroundColor DarkGray
            }
        }
        return $null
    }
}

function Add-Finding {
    param(
        [string] $Id,
        [string] $Question,
        [ValidateSet('YES', 'NO', 'PARTIAL', 'INCONCLUSIVE')] [string] $Verdict,
        [string] $Detail,
        [string] $ToFinish = ''
    )
    $findings.Add([pscustomobject]@{
        id       = $Id
        question = $Question
        verdict  = $Verdict
        detail   = $Detail
        toFinish = $ToFinish
    })

    $colour = switch ($Verdict) {
        'YES'          { 'Red' }      # a side effect that fires is the finding
        'NO'           { 'Green' }
        'PARTIAL'      { 'Yellow' }
        default        { 'DarkYellow' }
    }
    Write-Host ''
    Write-Host "  $Id verdict: " -NoNewline
    Write-Host $Verdict -ForegroundColor $colour
    Write-Host "  $Detail" -ForegroundColor Gray
    if ($ToFinish) {
        Write-Host "  To settle it: $ToFinish" -ForegroundColor DarkGray
    }
}

Write-Host ''
Write-Host 'Side-effect probe — read-only. No object is created or changed.' -ForegroundColor Cyan
Write-Host "Agent user: $($state.AgentUserId)" -ForegroundColor DarkGray

# --------------------------------------------------------------------------
# S1 — address lists and people pickers
# --------------------------------------------------------------------------
Show-Section 'S1  Address lists and people pickers'

$agentUser = Get-GraphOrNull ("/users/$($state.AgentUserId)?`$select=id,displayName,userPrincipalName," +
    'mail,mailNickname,proxyAddresses,showInAddressList,userType,accountEnabled,onPremisesSyncEnabled')

if (-not $agentUser) {
    Add-Finding -Id 'S1' -Question 'Does the agent user appear in address lists and people pickers?' `
        -Verdict 'INCONCLUSIVE' -Detail 'The agent user could not be read.'
} else {
    $mail = Get-Prop $agentUser 'mail'
    $showInAddressList = Get-Prop $agentUser 'showInAddressList'
    $proxyAddresses = Get-Prop $agentUser 'proxyAddresses'

    Write-Host "  displayName       : $(Get-Prop $agentUser 'displayName')"
    Write-Host "  userPrincipalName : $(Get-Prop $agentUser 'userPrincipalName')"
    Write-Host "  mail              : $(if ($mail) { $mail } else { '(null)' })"
    Write-Host "  proxyAddresses    : $(if (Get-Count $proxyAddresses) { $proxyAddresses -join ', ' } else { '(none)' })"
    Write-Host "  showInAddressList : $(if ($null -eq $showInAddressList) { '(null)' } else { $showInAddressList })"

    # A people picker is a Graph search over /users. Issue the query the picker
    # issues, using a term drawn from the agent's own display name.
    $term = (Get-Prop $agentUser 'displayName')
    if ($term) { $term = ($term -split '\s+')[0] } else { $term = 'Agent' }

    Write-Host ''
    Write-Host "  People-picker query, searching on '$term':"

    $searchHit = $false
    $search = Get-GraphOrNull "/users?`$search=`"displayName:$term`"&`$select=id,displayName&`$top=50" -Headers $eventual
    if ($search) {
        $searchHit = [bool](@(Get-Prop $search 'value') | Where-Object { $_.id -eq $state.AgentUserId })
        Write-Host "    `$search returned $(Get-Count (Get-Prop $search 'value')) user(s); agent present: $searchHit"
    }

    $filterHit = $false
    $escaped = $term -replace "'", "''"
    $byPrefix = Get-GraphOrNull "/users?`$filter=startswith(displayName,'$escaped')&`$select=id,displayName&`$top=50"
    if ($byPrefix) {
        $filterHit = [bool](@(Get-Prop $byPrefix 'value') | Where-Object { $_.id -eq $state.AgentUserId })
        Write-Host "    startswith() returned $(Get-Count (Get-Prop $byPrefix 'value')) user(s); agent present: $filterHit"
    }

    $inPicker = $searchHit -or $filterHit

    # Two different surfaces, and they answer differently. Directory-backed
    # pickers read Graph. The Exchange global address list only holds mail
    # recipients, so an account with no mail attribute has no entry to show.
    if ($inPicker -and -not $mail) {
        Add-Finding -Id 'S1' -Question 'Does the agent user appear in address lists and people pickers?' `
            -Verdict 'PARTIAL' `
            -Detail ('Directory-backed people pickers return it — it answers the same /users queries a picker issues. ' +
                     'It has no mail attribute, so it is not an Exchange mail recipient and has no global address list entry. ' +
                     'Employees can find it wherever the picker reads Entra, and cannot in Outlook.') `
            -ToFinish 'Confirm the address-list half in Exchange Online (Get-Recipient), which Graph cannot answer.'
    } elseif ($inPicker -and $mail) {
        Add-Finding -Id 'S1' -Question 'Does the agent user appear in address lists and people pickers?' `
            -Verdict 'YES' `
            -Detail ('Directory-backed people pickers return it, and it is mail-enabled, so an address list entry is ' +
                     "likely too (showInAddressList = $showInAddressList).") `
            -ToFinish 'Confirm in Exchange Online (Get-Recipient) — the address list is an Exchange surface, not a Graph one.'
    } else {
        Add-Finding -Id 'S1' -Question 'Does the agent user appear in address lists and people pickers?' `
            -Verdict 'NO' `
            -Detail 'Neither the $search nor the startswith() query returned it under the signed-in context.' `
            -ToFinish 'Repeat as an ordinary employee — picker results are trimmed by the caller''s permissions.'
    }
}

# --------------------------------------------------------------------------
# S4 — group-based licensing
# --------------------------------------------------------------------------
Show-Section 'S4  Group-based licensing'

$licensing = Get-GraphOrNull "/users/$($state.AgentUserId)?`$select=id,usageLocation,assignedLicenses,licenseAssignmentStates"

$usageLocation = $null
$assignedByGroup = @()
if ($licensing) {
    $usageLocation = Get-Prop $licensing 'usageLocation'
    $assignedLicenses = Get-Prop $licensing 'assignedLicenses'
    $assignmentStates = Get-Prop $licensing 'licenseAssignmentStates'

    Write-Host "  usageLocation    : $(if ($usageLocation) { $usageLocation } else { '(null)' })"
    Write-Host "  assignedLicenses : $(Get-Count $assignedLicenses)"

    foreach ($assignmentState in @($assignmentStates)) {
        if ($null -eq $assignmentState) { continue }
        $byGroup = Get-Prop $assignmentState 'assignedByGroup'
        $source = if ($byGroup) { "group $byGroup" } else { 'direct' }
        Write-Host "    skuId $(Get-Prop $assignmentState 'skuId')  state=$(Get-Prop $assignmentState 'state')  source=$source"
        $stateError = Get-Prop $assignmentState 'error'
        if ($stateError -and $stateError -ne 'None') {
            Write-Host "      error: $stateError" -ForegroundColor Yellow
        }
        if ($byGroup) { $assignedByGroup += $byGroup }
    }
}

# Which groups hold this account, and do any of them carry a licence?
Write-Host ''
Write-Host '  Group membership:'

$licensedGroupsHolding = @()
$memberOf = Get-GraphOrNull "/users/$($state.AgentUserId)/memberOf"
if ($memberOf) {
    $groups = @(Get-Prop $memberOf 'value') | Where-Object {
        (Get-Prop $_ '@odata.type') -eq '#microsoft.graph.group'
    }
    if ((Get-Count $groups) -eq 0) {
        Write-Host '    (member of no groups)' -ForegroundColor DarkGray
    }
    foreach ($group in $groups) {
        $detail = Get-GraphOrNull ("/groups/$($group.id)?`$select=id,displayName,groupTypes," +
            'membershipRule,assignedLicenses,licenseProcessingState') -Quiet
        if (-not $detail) { continue }

        $groupLicences = Get-Prop $detail 'assignedLicenses'
        $rule = Get-Prop $detail 'membershipRule'
        $kind = if ($rule) { 'dynamic' } else { 'assigned' }

        Write-Host "    $(Get-Prop $detail 'displayName')  [$kind]  licences=$(Get-Count $groupLicences)"
        if ($rule) { Write-Host "      rule: $rule" -ForegroundColor DarkGray }
        if (Get-Count $groupLicences) { $licensedGroupsHolding += $detail }
    }
}

# And does the tenant contain any licensed group at all? Without one there is
# no experiment here, only an empty tenant.
$licensedGroupsInTenant = @()
$allGroups = Get-GraphOrNull "/groups?`$select=id,displayName,assignedLicenses,membershipRule&`$top=999"
if ($allGroups) {
    $licensedGroupsInTenant = @(Get-Prop $allGroups 'value') | Where-Object {
        (Get-Count (Get-Prop $_ 'assignedLicenses')) -gt 0
    }
    Write-Host ''
    Write-Host "  Licensed groups in this tenant: $(Get-Count $licensedGroupsInTenant)"
    foreach ($licensedGroup in $licensedGroupsInTenant) {
        Write-Host "    $(Get-Prop $licensedGroup 'displayName')"
    }
}

$precondition = "Create a licensed group whose membership includes the agent user — a dynamic group is the " +
    "sharper test, since documentation states dynamic groups do collect agent users. Then re-run."

if (Get-Count $assignedByGroup) {
    Add-Finding -Id 'S4' -Question 'Does group-based licensing auto-assign a licence to an agent user?' `
        -Verdict 'YES' `
        -Detail ("A licence on this account carries assignedByGroup = $($assignedByGroup -join ', '). " +
                 'Group-based licensing reaches agent users, so an agent user landing in a licensed group consumes a licence with no direct assignment.')
} elseif (Get-Count $licensedGroupsHolding) {
    Add-Finding -Id 'S4' -Question 'Does group-based licensing auto-assign a licence to an agent user?' `
        -Verdict 'NO' `
        -Detail ("The account is in $(Get-Count $licensedGroupsHolding) licensed group(s) and holds no licence from any of them. " +
                 'Group-based licensing appears not to process agent users.') `
        -ToFinish ($(if (-not $usageLocation) {
                     'usageLocation is null, which blocks licence assignment on its own — set it before trusting this negative.'
                   } else {
                     'Allow time for the licensing service to process, then re-read licenseAssignmentStates.'
                   }))
} elseif (Get-Count $licensedGroupsInTenant) {
    Add-Finding -Id 'S4' -Question 'Does group-based licensing auto-assign a licence to an agent user?' `
        -Verdict 'INCONCLUSIVE' `
        -Detail 'The tenant has licensed groups, but none of them contains the agent user, so nothing has been tested.' `
        -ToFinish $precondition
} else {
    Add-Finding -Id 'S4' -Question 'Does group-based licensing auto-assign a licence to an agent user?' `
        -Verdict 'INCONCLUSIVE' `
        -Detail 'No group in this tenant carries a licence, so there is no group-based licensing to observe.' `
        -ToFinish $precondition
}

# --------------------------------------------------------------------------
# S9 — outbound provisioning
# --------------------------------------------------------------------------
Show-Section 'S9  Outbound provisioning to connected applications'

Write-Host '  Applications this agent user is assigned to:'
$assignments = Get-GraphOrNull "/users/$($state.AgentUserId)/appRoleAssignments"
$assignedResourceIds = @()
if ($assignments) {
    $rows = @(Get-Prop $assignments 'value')
    if ((Get-Count $rows) -eq 0) {
        Write-Host '    (none)' -ForegroundColor DarkGray
    }
    foreach ($row in $rows) {
        Write-Host "    $(Get-Prop $row 'resourceDisplayName')"
        $assignedResourceIds += (Get-Prop $row 'resourceId')
    }
}

# Graph has no "has a provisioning job" filter, so the jobs have to be found by
# asking. Narrow to service principals that could plausibly carry one rather
# than walking every principal in the tenant.
Write-Host ''
Write-Host '  Searching for provisioning jobs...'

$candidates = @()
$spPage = Get-GraphOrNull ("/servicePrincipals?`$select=id,displayName,appId,tags," +
    'applicationTemplateId,servicePrincipalType,appRoleAssignmentRequired&$top=999')
if ($spPage) {
    $candidates = @(Get-Prop $spPage 'value') | Where-Object {
        (Get-Prop $_ 'servicePrincipalType') -ne 'ManagedIdentity' -and (
            (Get-Prop $_ 'applicationTemplateId') -or
            (@(Get-Prop $_ 'tags') -contains 'WindowsAzureActiveDirectoryIntegratedApp')
        )
    }
}

$scanned = 0
$jobsFound = @()
foreach ($candidate in $candidates) {
    if ($scanned -ge $MaxServicePrincipals) { break }
    $scanned++
    Write-Progress -Activity 'Scanning for provisioning jobs' `
        -Status "$scanned / $([Math]::Min((Get-Count $candidates), $MaxServicePrincipals)): $(Get-Prop $candidate 'displayName')" `
        -PercentComplete ([int](100 * $scanned / [Math]::Max(1, [Math]::Min((Get-Count $candidates), $MaxServicePrincipals))))

    # Most principals have no synchronization capability and answer with an
    # error. That is the expected case, so it is silenced.
    $jobs = Get-GraphOrNull "/servicePrincipals/$($candidate.id)/synchronization/jobs" -Quiet
    if (-not $jobs) { continue }
    foreach ($job in @(Get-Prop $jobs 'value')) {
        $jobsFound += [pscustomobject]@{
            servicePrincipalId = $candidate.id
            appName            = Get-Prop $candidate 'displayName'
            assignmentRequired = Get-Prop $candidate 'appRoleAssignmentRequired'
            jobId              = Get-Prop $job 'id'
            templateId         = Get-Prop $job 'templateId'
            scheduleState      = Get-Prop (Get-Prop $job 'schedule') 'state'
            statusCode         = Get-Prop (Get-Prop $job 'status') 'code'
            agentAssigned      = $assignedResourceIds -contains $candidate.id
        }
    }
}
Write-Progress -Activity 'Scanning for provisioning jobs' -Completed
Write-Host "  Scanned $scanned of $(Get-Count $candidates) candidate service principal(s)."

foreach ($job in $jobsFound) {
    Write-Host ''
    Write-Host "    app                : $($job.appName)" -ForegroundColor Green
    Write-Host "    job                : $($job.templateId)  schedule=$($job.scheduleState)  status=$($job.statusCode)"
    Write-Host "    assignment required: $($job.assignmentRequired)"
    Write-Host "    agent user assigned: $($job.agentAssigned)"
}

if ((Get-Count $jobsFound) -eq 0) {
    Add-Finding -Id 'S9' -Question 'Does an agent user flow through outbound provisioning to connected applications?' `
        -Verdict 'INCONCLUSIVE' `
        -Detail 'No provisioning job was found on any candidate application, so no outbound flow exists in this tenant to observe.' `
        -ToFinish 'Configure provisioning on one application, put the agent user in its scope, then re-run.'
} else {
    $reachable = @($jobsFound | Where-Object { $_.agentAssigned -or -not $_.assignmentRequired })
    if (Get-Count $reachable) {
        Add-Finding -Id 'S9' -Question 'Does an agent user flow through outbound provisioning to connected applications?' `
            -Verdict 'PARTIAL' `
            -Detail ("$(Get-Count $reachable) provisioning job(s) could reach this account: it is either assigned to the " +
                     'application or the application does not require assignment. Being in scope is not the same as having been provisioned.') `
            -ToFinish ('Run provision-on-demand for the agent user against that job and read the result. ' +
                       'That call writes to the target application, which is why it is not done here.')
    } else {
        Add-Finding -Id 'S9' -Question 'Does an agent user flow through outbound provisioning to connected applications?' `
            -Verdict 'NO' `
            -Detail ("$(Get-Count $jobsFound) provisioning job(s) exist, all requiring assignment, and this account is assigned to none of them. " +
                     'Nothing would flow outbound as configured.') `
            -ToFinish 'Assign the agent user to a provisioning-enabled application to test the positive case.'
    }
}

# --------------------------------------------------------------------------
# S12 — usage and adoption reporting
# --------------------------------------------------------------------------
Show-Section 'S12  Usage and adoption reporting'

$totalUsers = Get-GraphOrNull '/users/$count' -Headers $eventual

# /users/$count with a filter returns -1 rather than a count, so membership in
# the collection is established by listing it instead. The collection that
# answers this query is the collection $count counts.
$agentListed = $false
$agentRow = Get-GraphOrNull "/users?`$filter=id eq '$($state.AgentUserId)'&`$select=id" -Headers $eventual
if ($agentRow) { $agentListed = (Get-Count (Get-Prop $agentRow 'value')) -gt 0 }

Write-Host "  Directory user count             : $(if ($null -ne $totalUsers) { $totalUsers } else { '(unavailable)' })"
Write-Host "  Agent user in the /users collection: $(if ($agentListed) { 'yes' } else { 'no' })"

$concealed = $null
$reportsToken = $null
if ($WithReports) {
    Write-Host ''
    Write-Host '  Signing in for report scopes (Reports.Read.All, ReportSettings.Read.All)...' -ForegroundColor Cyan
    $reportsToken = Connect-PocGraph -TenantId $state.TenantId `
        -ClientId (Get-PocReportsClientId) `
        -Scope 'https://graph.microsoft.com/Reports.Read.All https://graph.microsoft.com/ReportSettings.Read.All' `
        -StateKey 'ReportsToken'
}

$reportSettings = Get-GraphOrNull '/admin/reportSettings' -UseToken $reportsToken
if ($reportSettings) {
    $concealed = Get-Prop $reportSettings 'displayConcealedNames'
    Write-Host "  Reports conceal user names      : $concealed"
}

$inUsageReport = $null
$reportRows = $null
$upn = Get-Prop $agentUser 'userPrincipalName'
$usageCsv = Get-GraphOrNull "/reports/getOffice365ActiveUserDetail(period='D7')" -UseToken $reportsToken
if ($usageCsv) {
    $lines = @(($usageCsv -split "`r?`n") | Where-Object { $_.Trim() })
    $reportRows = [Math]::Max(0, (Get-Count $lines) - 1)
    Write-Host "  M365 active user detail rows    : $reportRows"
    if ($upn) {
        $inUsageReport = [bool](@($lines) | Where-Object { $_ -like "*$upn*" })
        Write-Host "  Agent UPN present in that report: $inUsageReport"
    }
}

# When the tenant conceals names in reports, the agent cannot be matched by UPN.
# Licence assignment answers it another way: the usage reports track licensed
# users, so comparing the report row count against the licensed population shows
# what the report is really counting, and whether the agent is in that set.
$licensedCount = $null
$agentLicensed = $false
$allUsers = Get-GraphOrNull "/users?`$select=id,assignedLicenses&`$top=999"
if ($allUsers) {
    $licensedUsers = @(Get-Prop $allUsers 'value') | Where-Object {
        (Get-Count (Get-Prop $_ 'assignedLicenses')) -gt 0
    }
    $licensedCount = Get-Count $licensedUsers
    $agentLicensed = [bool](@($licensedUsers) | Where-Object { $_.id -eq $state.AgentUserId })
    Write-Host "  Licensed users in the tenant    : $licensedCount"
    Write-Host "  Agent user licensed             : $agentLicensed"
}

$directoryDetail = if ($agentListed) {
    "The agent user is returned by the /users collection that /users/`$count counts — the tenant total reads " +
    "$totalUsers and this account is one of them. Any report or licence reconciliation built on a directory user " +
    'count includes one entry per agent.'
} else {
    'The agent user was not returned by the /users collection, so directory user totals appear to exclude it.'
}

if ($inUsageReport -eq $true) {
    Add-Finding -Id 'S12' -Question 'Do agent users inflate user counts in usage and adoption reporting?' `
        -Verdict 'YES' `
        -Detail ($directoryDetail + ' It also appears as a row in the Microsoft 365 active user detail report, so adoption metrics count it as a person.')
} elseif ($null -ne $reportRows -and $null -ne $licensedCount -and -not $agentLicensed) {
    Add-Finding -Id 'S12' -Question 'Do agent users inflate user counts in usage and adoption reporting?' `
        -Verdict 'PARTIAL' `
        -Detail ($directoryDetail +
                 " The Microsoft 365 adoption reports are a different population: $reportRows report row(s) against " +
                 "$licensedCount licensed user(s), so they track licences rather than directory objects. This agent user " +
                 'holds no licence and does not appear there. Directory totals include it; M365 adoption metrics do not.') `
        -ToFinish ('That separation holds only while the agent is unlicensed. Licence it — directly or through a group, ' +
                   'per S4 — and it joins the adoption population too.')
} elseif ($inUsageReport -eq $false) {
    Add-Finding -Id 'S12' -Question 'Do agent users inflate user counts in usage and adoption reporting?' `
        -Verdict 'PARTIAL' `
        -Detail ($directoryDetail + ' It does not appear in the Microsoft 365 active user detail report — consistent with an account ' +
                 'created through Graph, which establishes the identity without provisioning Microsoft 365 capabilities.') `
        -ToFinish 'Re-test with an agent user created through Teams or Agent 365, which does provision M365 capabilities.'
} else {
    Add-Finding -Id 'S12' -Question 'Do agent users inflate user counts in usage and adoption reporting?' `
        -Verdict 'PARTIAL' `
        -Detail ($directoryDetail + ' The Microsoft 365 usage reports could not be read with this token.') `
        -ToFinish ('Re-run with -WithReports, which signs in separately for Reports.Read.All, or read the same ' +
                   'figures in the Microsoft 365 admin center under Reports > Usage.')
}

# --------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------
Show-Section 'Summary'

Write-Host ''
$findings | Format-Table -AutoSize -Property id, verdict, question | Out-String | Write-Host

Write-Host 'YES means the side effect fires and needs a decision. INCONCLUSIVE means' -ForegroundColor DarkGray
Write-Host 'the tenant does not yet hold the preconditions to answer, not that the' -ForegroundColor DarkGray
Write-Host 'answer is no. Carry these into docs/side-effects.md with the same wording.' -ForegroundColor DarkGray

if ($SaveEvidence) {
    Save-PocEvidence -Name 'side-effect-probe' -Data ([pscustomobject]@{
        capturedAt = (Get-Date).ToUniversalTime().ToString('o')
        tenantId   = $state.TenantId
        findings   = $findings
    }) | Out-Null
}

Write-Host ''
