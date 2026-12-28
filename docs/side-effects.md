# What introducing agent users changes in a directory

An agent user is a real user object. That is the design, and it is the point: the
governance an organization already runs on users — groups, access packages, sign-in logs,
access reviews, joiner/mover/leaver — reaches agents without inventing a parallel system
for them. It also means anything written to operate on "users" will include it unless
scoped otherwise.

This half of the PoC matters as much as the token flow. The token flow answers *can we do
this*; this answers *what it changes*, which is the question an enterprise security review
actually asks.

**Source of these answers.** Everything marked *Documented* comes from Microsoft's
published Agent ID documentation, with the page cited. That is deliberate: a statement
from the product documentation is stronger evidence for a reader than a result from one
lab tenant, and it does not need re-verifying per environment. Rows marked *Undocumented*
are where the documentation is silent and only a tenant experiment can answer — those are
collected at the end as the remaining work.

---

## The distinction that governs this entire page

Agent ID creates four object types, and the two that carry access are **not**
interchangeable:

| Object | Directory type | Governed as |
|---|---|---|
| Agent identity blueprint | Application | An app registration |
| Agent identity blueprint principal | Service principal | A service principal |
| **Agent identity** | Service principal | A service principal |
| **Agent user** | **User** | **A user** |

Most of the nuance below follows from a control that applies to one of these and not the
other. When reading any answer, check which object it applies to.

---

## Summary

| # | Area | Status | Short answer |
|---|---|---|---|
| S1 | Address lists | **Measured** | Found by directory people pickers; no mailbox, so no Exchange address list |
| S2 | Dynamic groups | **Documented** | **Yes — dynamic groups do sweep them in** |
| S3 | Conditional Access | **Documented** | Agent-specific targets, by design; existing "All users" policies do not carry over |
| S4 | Licensing | Partial | Licences *can* be assigned; auto-assignment untested |
| S5 | Sign-in logs | **Documented** | Full support, with a dedicated portal filter |
| S6 | Authentication methods | **Documented** | Cannot hold passwords or passkeys at all |
| S7 | Lifecycle workflows | **Documented** | Sponsorship auto-transfers to manager on JML |
| S8 | Access packages | **Documented** | Supported, including direct assignment |
| S9 | Outbound provisioning | **Undocumented** | Untested here — no provisioning job in this tenant |
| S10 | Directory roles | **Documented** | Privileged roles blocked by design |
| S11 | Collaboration surfaces | **Documented** | Graph-created agent users get no mailbox and no Teams presence |
| S12 | Reporting | **Measured** | Counted in directory totals; absent from M365 adoption metrics while unlicensed |
| S13 | Attribution | **Documented** | Sponsor required, auto-transfers to manager |
| S14 | Deletion | **Documented** | Cascade cleanup, 30-day window, quota held until permanent deletion |

---

## S3 — Conditional Access

**The most important row on the page, and the design is deliberate.** Agent users are
governed by targets built for agents, not by the targets built for employees. Reading the
documentation as a list of gaps misreads it; it is a separation of concerns.

Agent-specific targeting exists today:

- Policies scope to **All agent users** or **All agent identities**, with grant controls
  including *Block*.
- **Report-only** mode is supported, so policies can be evaluated safely before enforcement.
- **Custom security attributes** categorize agents and can be targeted — this is the
  documented answer to scale, and the way to express "this class of agent, these controls"
  without enumerating principals.
- Agent risk conditions from ID Protection can be used as a condition.
- An **Agent execution environments (Preview)** condition brings device-compliance controls
  to agents running on managed endpoints.

That is a governance surface with real reach, and it is agent-aware in ways a user-shaped
policy could not be.

**What this changes for an existing estate.** The documentation lists the following as *not
currently supported*:

> - Policies targeting all users don't include agent's user accounts.
> - Scoping a Conditional Access policy to include or exclude agent's user account based
>   on their group membership
> - A Conditional Access policy targeting agent identities won't apply to the agent's user
>   account.
> - A Conditional Access policy targeting agent identities using agent identity blueprint
>   covers only the agent identity, not the agent's user account.

*(Conditional Access for Agents in Microsoft Entra)*

Read together: an existing estate built on *All users* and refined with group
include/exclude does not carry over. Agent users are addressed through the agent targets
above, and through custom security attributes rather than group membership.

The practical consequence is a sequencing one: **authoring the agent-targeted policies is
part of onboarding agents**, the same way a new population of users gets its policies
before it starts working. Until those policies exist there is nothing scoped to these
accounts to evaluate, and nothing raises an error to announce it — which is why it belongs
on the onboarding checklist rather than the review-it-later list.

This also explains the `conditionalAccessStatus: notApplied` observed on every sign-in in
this PoC: no agent-targeted policy exists in this tenant yet.

### Does a policy on the agent identity also stop its agent user?

**No, and it is worth getting right.** The intuition is that blocking the parent must stop
the child, since an agent user has no credentials of its own. The protocol works
differently.

The agent user impersonation flow *(Agent's user account impersonation protocol)* acquires
three tokens:

| Step | Requested by | `scope` | Evaluated by CA? |
|---|---|---|---|
| T1 | blueprint | `api://AzureADTokenExchange/.default` | No — excluded endpoint |
| T2 | agent identity | `api://AzureADTokenExchange/.default` | No — excluded endpoint |
| T3 | agent identity, `grant_type=user_fic` | the real resource | **Yes — subject is the agent user** |

The agent identity never requests a token for a real resource in this flow. Both of its
acquisitions target `api://AzureADTokenExchange`, which is the endpoint documentation lists
as outside Conditional Access. The single evaluated acquisition is T3, and its subject is
the agent user — which is precisely what the unsupported list says an agent-identity policy
does not cover.

So a *Block* policy scoped to agent identities governs that identity's own app-only access;
the impersonation path is governed by the policies that target the agent user.

**This is not an unprotected path**, and the documentation says so directly:

> Agent flows are protected because Conditional Access protects token acquisition from the
> agent identity **or agent's user account**.

*(Conditional Access for Agents in Microsoft Entra)*

The "or" carries the design. Each subject is protected at its own acquisition point: the
agent identity for app-only access, the agent user for impersonation access. Everything
needed to govern T3 exists — *All agent users*, custom security attributes, agent risk
conditions, device compliance. What does not exist is **inheritance**.

The operational rule that follows:

> An agent with an agent user is governed by **two** policies: one targeting agent
> identities for its app-only access, one targeting *All agent users* for its impersonation
> access. The immediate stop for the agent user is that second policy, or disabling the
> directory object.

This is worth verifying per tenant rather than taken on trust, since it rests on reading
the protocol rather than on a statement that says it in these words.

**Documented exclusions**, all on the same page, worth knowing before designing controls:

- A blueprint acquiring a token to create an agent identity or agent user.
- Any intermediate exchange at the `AAD Token Exchange Endpoint: Public`
  (resource ID `fb60f99c-7a34-4190-8149-302f77469936`).
- When Security defaults are enabled.
- Any resource not protected by Entra — an agent using an API key bypasses the token
  pipeline entirely, so no policy applies.

**Licensing.** Conditional Access for agents requires Entra ID P1 or P2 **and** an Agent
365 licence per user. The documentation states enforcement of that licensing is "coming
soon", so plan against the documented requirement rather than against current behaviour.

---

## S2 — Dynamic groups

**Documented, and it is a yes:**

> An agent's user account can be added to Microsoft Entra groups, including dynamic
> groups, enabling it to inherit permissions granted to those groups. It can't, however,
> be added to role-assignable groups.

*(Learn about the agent's user account)*

This is the mechanism that lets agents inherit access the same way people do, with no
agent-specific plumbing. It also means a dynamic rule written for humans will collect agent
users, so existing rules are worth a review — and an explicit exclusion where that
inheritance is not intended — before agent users are created at any scale.

Note the interaction with S3, and it is the most useful design note on this page: **groups
are the mechanism for granting access to agent users; custom security attributes are the
mechanism for constraining them.** Conditional Access scopes agent users by attribute rather
than by group membership, so reach for the right tool on each side.

---

## S6 — Authentication methods

**Documented, and this one is reassuring:**

> The agent's user account can't have credentials like passwords or passkeys. The only
> credential type it supports is the agent identity reference to its parent.

*(Learn about the agent's user account)*

It authenticates only by presenting a token issued to its parent agent identity, is
restricted from interactive sign-in, and in production the underlying credential should be
a Federated Identity Credential. There is no password to phish, spray, or leak.

The security boundary is therefore the agent identity's credential, not the user account.

---

## S10 — Directory roles

**Documented, and constrained by design:**

> Administrative role restrictions: The agent's user account can't be assigned privileged
> administrator roles. […] Custom role assignment and role-assignable groups aren't
> available to the agent's user account.

Its baseline is described as similar to a guest user, with more capability to enumerate
users and groups. *(Learn about the agent's user account)*

Note the asymmetry with the other object: **agent identities** can receive Entra roles
through access packages. The privileged-role restriction protects the user account, not the
agent identity behind it.

---

## S14 — Deletion and recovery

**Documented in detail**, and it answers the orphan question directly.

Deleting a blueprint or blueprint principal triggers **cascade cleanup**: Entra soft
deletes all child agent identities and agent users automatically. *(Learn how agent
identity deletion works)*

Four operational behaviours worth carrying into a runbook:

1. **The cleanup is asynchronous** — "there can be a delay of hours or days."
2. **Restore order matters.** Restoring the blueprint principal *before* cleanup runs
   leaves children untouched; restoring it *after* does not reverse the cascade, and each
   child must then be restored individually.
3. **Soft-deleted objects still consume quota** for the full 30 days. With a limit of 250
   agent identities per blueprint under app-only permissions, deletion does not free space
   until permanent deletion — which can be forced if needed.
4. **The audit actor is the cleanup task**: *Delete Agent Identities Task*, with a blank
   app ID. That is the internal process performing the cascade, and knowing its name saves
   an investigation when those entries appear.

Prefer **disable** over delete for temporary suspension: it stops authentication while
leaving objects in place.

---

## S5 — Sign-in and audit logs

**Documented, and better supported than this PoC assumed.**

There is a dedicated `agentSignIn` event type and a **built-in portal filter**:
*Monitoring & health* → *Sign-in logs*, then filter by **Agent type** (Agent ID user /
Agent Identity / Agent Identity Blueprint / Not Agentic) or **Is Agent** (Yes / No).
*(Microsoft Entra Agent ID logs)*

That is simpler than the non-interactive filtering used by `08-Show-SignInChain.ps1`, and
it is what should be shown to an identity audience.

In the **audit** log, activity is recorded under the base identity type — blueprint
activity as *application* events, agent identity as *service principal* events, and the
agent user as **user events**. Agent involvement is identified by the `agentType` property
on `initiatedBy`, `performedBy` and `targetResources`; any value other than `notAgentic`
means an agent was involved. The `blueprintId` property correlates an instance back to its
template.

Two practical notes:

- Reading `agentIdentityBlueprintPrincipal` or `agentIDuser` from Graph requires the
  `Prefer: include-unknown-enum-members` header — they are evolvable enum members and are
  otherwise omitted.
- Because agents sign in with both delegated and app-only permissions, their sign-ins
  "might appear across each of the four sign-in log types". A query against one tab is not
  a complete picture.

---

## S8 and S13 — Access packages, and who is accountable

**Access packages support agents** *(Governing Agent Identities)*. An assignment policy
offers *For users, service principals, and agent identities in your directory* with an
**All agents** option. Three request paths exist: the agent identity can request
programmatically, its sponsor can request on its behalf, or an admin can directly assign
**the agent identity or agent user** to the package. Assignments can carry an expiry, and
the sponsor is notified as it approaches.

**Accountability is a required field, not a convention.** Agent ID defines three
relationships *(Administrative relationships in Microsoft Entra Agent ID)*:

| Role | Purpose | Required? |
|---|---|---|
| **Owner** | Technical administration — configuration, credentials | Optional |
| **Sponsor** | Business accountability for purpose and lifecycle | **Required** for agent identities and blueprints |
| **Manager** | Organizational hierarchy; can request access packages | Optional |

Sponsors can be users or groups, but **not** role-assignable groups and **not**
assigned-membership security groups; dynamic groups and assigned M365 groups are allowed.
Owners may be users or service principals, but not groups.

One subtlety worth flagging: the sponsor relationship **on the agent user** is the B2B
guest sponsor relationship, and those sponsors are *not* authorized to change the user.
Sponsors of the agent *identity* have real lifecycle authority. Same word, different
powers.

**Succession is automatic**: if a sponsor leaves, sponsorship transfers to their manager,
so no agent is left unowned.

---

## S7 — Lifecycle Workflows

**The sponsor lifecycle is supported, and it closes the orphaned-agent problem.** Three
agent-related tasks exist, classified as mover and leaver tasks *(Agent identity sponsor
tasks in Lifecycle Workflows)*:

- Send email to manager about sponsorship changes
- Send email to co-sponsors about sponsor changes
- **Transfer agent identity sponsorships to manager**

The third is the substantive one. When a sponsor leaves or changes role, sponsorship moves
up to that person's manager automatically. An agent never silently loses its accountable
human, which is the classic failure of service accounts: the owner leaves, nobody inherits,
and the account outlives everyone who understood it. Here the JML process an organization
already runs for its people carries the agent estate with it.

Note the scope precisely: these tasks govern **the humans sponsoring agents**. Whether an
agent user is itself swept into a joiner/mover/leaver workflow written for employees — and
what a leaver workflow would do to one — is not addressed in the documentation and remains
open.

---

## S1, S11 — Address lists and collaboration surfaces

**Answered, for the path this PoC uses.** Documentation is explicit about what Graph-based
creation does and does not do:

> Creating an agent's user account directly through the Microsoft Graph API establishes the
> identity in Microsoft Entra but doesn't provision Microsoft 365 capabilities.

*(Learn about the agent's user account)*

This PoC creates its agent user through Graph, as any externally-hosted, pro-code agent
would. So the account has **no mailbox and no Teams presence**, and the collaboration-surface
risk does not arise. Mailboxes and Teams participation come from creating the agent through
Microsoft Teams with Agent 365 — a different product path, and not one an agent running
outside Microsoft 365 would take.

Directory visibility is a separate question, and the probe answers it: the agent user **is**
returned by both queries a people picker issues — `$search` on `displayName` and a
`startswith()` filter. That is what makes an agent discoverable when someone needs to find
it and assign work to it. It is not an Exchange mail recipient (`mail` is null,
`proxyAddresses` empty), so it has no global address list entry and does not appear in
Outlook.

The split is the useful part, and it is a sensible default: **discoverable in the directory,
absent from mail.** Measured with
`tools\09-Probe-SideEffects.ps1`. The Exchange half is confirmable with `Get-Recipient` in
Exchange Online, which Graph cannot answer.

---

## S4 — Licensing

**Partially documented.** Licences *can* be assigned to an agent user, and doing so is
"often necessary for provisioning Microsoft 365 resources". Conditional Access for agents
requires an Agent 365 licence per user; ID Governance for agents requires M365 E7, or an
Agent 365 licence with at least Entra ID P1 or M365 E3.

What is **not** documented is whether **group-based licensing automatically assigns** a
licence to an agent user that lands in a licensed group. Given S2 — agent users do join
dynamic groups — confirming this is what makes licence consumption a planned number rather
than a discovered one, and it is worth testing directly.

---

## What the tenant probe settled, and what is still open

`tools\09-Probe-SideEffects.ps1` asks the four questions documentation does not answer. It
is read-only, and it carries each one as far as reading can go.

| # | Question | Result here |
|---|---|---|
| S1 | Does a Graph-created agent user appear in address lists and people pickers? | **Answered** — visible to directory pickers, absent from mail. See §S1, S11 |
| S12 | Do agent users inflate user counts in usage and adoption reporting? | **Answered** — counted in directory totals, absent from M365 adoption while unlicensed |
| S4 | Does group-based licensing auto-assign a licence to an agent user? | Open — no licensed group in this tenant |
| S9 | Does an agent user flow through outbound provisioning to connected applications? | Open — no provisioning job in this tenant |

### S12 — counted in the directory, absent from adoption metrics

Two populations, and they answer differently.

**Directory counts include agent users.** The tenant reads 64 users and the agent user is
one of them, returned by the same `/users` collection that `/users/$count` counts. Any
headcount, licence reconciliation, or report built on a directory user count includes one
entry per agent — correct for an inventory of identities, worth adjusting for a headcount of
people.

**Microsoft 365 adoption metrics do not.** The active user detail report returns 26 rows
against 25 licensed users in the tenant — it tracks licences, not directory objects. This
agent user holds no licence and does not appear in it.

The tenant conceals user names in reports (`displayConcealedNames` is true), so the agent
could not be matched by UPN directly. The row-count-to-licence-count correlation is what
settles it, and it is consistent: adoption reporting follows the licensed population.

**The separation is conditional, and that is the part to plan around.** It holds only while
the agent is unlicensed. Licence the account — directly, or through a group if S4 turns out
to auto-assign — and it joins the adoption population as well. An organisation that
licenses agents for mailbox access should expect them in usage and adoption metrics from
that point on.

Measured with `tools\09-Probe-SideEffects.ps1 -WithReports`, which signs in separately for
`Reports.Read.All` and `ReportSettings.Read.All`.

### S4 and S9 — the tenant does not hold the preconditions

Neither is a negative result. This tenant has no licensed group and no provisioning job, so
there is nothing to observe in either case.

To make S4 conclusive, put a licence on a dynamic group whose rule captures the agent user.
Documentation confirms dynamic groups do collect agent users, so the question is only
whether the licensing service then processes the account. Note that `usageLocation` is null
on this agent user, which blocks licence assignment on its own — set it first, or a
negative result will be measuring the wrong thing.

To make S9 conclusive, enable provisioning on one application and put the agent user in
scope. Reading stops at "in scope"; confirming that an object was actually written to the
target needs provision-on-demand, which writes to that application and is therefore not
something the probe does on its own.

S7's second half — whether human joiner/mover/leaver workflows scope agent users — belongs
on this list too.

---

## Sources

All Microsoft Learn, retrieved 2026-08-20:

- [Learn about the agent's user account](https://learn.microsoft.com/en-us/entra/agent-id/agent-users)
- [Conditional Access for Agents in Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id)
- [Governing Agent Identities](https://learn.microsoft.com/en-us/entra/id-governance/agent-id-governance-overview)
- [Microsoft Entra Agent ID logs](https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents)
- [Learn how agent identity deletion works](https://learn.microsoft.com/en-us/entra/agent-id/concept-agent-identity-deletion)
- [Administrative relationships in Microsoft Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/agent-owners-sponsors-managers)
- [Manage agent identities in your organization](https://learn.microsoft.com/en-us/entra/agent-id/manage-agent-identities-admin)
- [Agent identity sponsor tasks in Lifecycle Workflows](https://learn.microsoft.com/en-us/entra/id-governance/agent-sponsor-tasks)
- [Token claims reference for agent IDs](https://learn.microsoft.com/en-us/entra/agent-id/agent-token-claims)
- [Agent's user account impersonation protocol](https://learn.microsoft.com/en-us/entra/agent-id/agent-user-oauth-flow)
- [Recommended policies for autonomous agents](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-autonomous-agents)
