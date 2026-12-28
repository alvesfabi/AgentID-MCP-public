# Agent identity across an MCP hop

A proof of concept for a specific, narrow question:

> When an agent calls a downstream API through an MCP server, can the API tell
> that *the agent* acted — rather than recording every action as coming from the
> MCP server?

## The problem this reproduces

A platform team put an MCP server in front of their APIs. The MCP server holds
an application permission and uses its own credential to call downstream. It
works, and every action in the system of record is attributed to the MCP server.

That is not a misconfiguration. An application permission produces a token whose
only subject is the application. There is no user in it to attribute anything
to. The behaviour is the definition of the permission type.

The consequence is that per-user authorization is impossible, the audit trail
names the wrong actor, and enabling writes is hard to justify to a security
review.

## What is in here

```
tools/     PowerShell setup. Device code sign-in, so it works against a tenant
           that is not the machine's primary account.
http/      The live demo, as VS Code REST Client requests.
src/api/   The downstream API. Reports the principal it observed, and enforces
           authorization per subject.
src/mcp/   The MCP server. Validates, exchanges On-Behalf-Of, calls the API.
docs/      Findings and captured evidence.
```

## Running it

### Prerequisites

- PowerShell 7
- Node.js 20 or later
- VS Code with the REST Client extension (`humao.rest-client`)
- An account with Global Administrator in the target tenant
- Agent 365 licensing in the tenant

### 0. Create the blueprint

```powershell
pwsh tools\00-Setup-Blueprint.ps1 -TenantId <tenant-id> -SponsorUserId <user-object-id>
```

Skip if you already have a blueprint — pass its app id and secret to step 2
instead. The script records both in `poc.state.json` when it creates one.

### 1. Set up the directory objects

```powershell
pwsh tools\01-Setup-AppRegistrations.ps1 -TenantId <tenant-id>
```

Signs in with device code — a code and a URL, completed in a browser. Creates
the downstream API and the MCP server registrations, exposes their scopes, and
grants the MCP server delegated access to the API.

```powershell
pwsh tools\02-Setup-AgentIdentity.ps1 `
    -BlueprintAppId <blueprint-app-id> `
    -BlueprintSecret '<secret>' `
    -SponsorUserId <user-object-id>
```

Creates the agent identity and its agent user, and grants the consent that lets
the agent act on that user's behalf. Runs gates G1 and G2 as it goes.

Both scripts are idempotent — re-running reuses whatever is already recorded in
`poc.state.json`.

### 2. Run the gates

```powershell
pwsh tools\03-Test-ObOGate.ps1 -SaveEvidence
```

| Gate | Question | If it fails |
|---|---|---|
| G1 | Can an agent user be created through Graph? | The agent user path is closed in this tenant |
| G2 | Is the token delegated — a scope claim, and no `idtyp: app`? | Same |
| **G3** | **Does Entra accept it as an On-Behalf-Of assertion?** | **The hypothesis is wrong — fall back to forwarding** |
| G4 | Does the exchanged token keep the agent user as subject? | Attribution may need the actor claim instead |

G3 is the whole PoC. Everything after it is packaging. It runs before any
application code so that a negative result costs an afternoon rather than a week.

All four passed on 2026-08-20. See `docs/findings.md`.

### 3. Run the live demo

```powershell
npm install
npm run start:api    # terminal 1
npm run start:mcp    # terminal 2
```

Then open `http\demo-agent-user-obo.http` and send the requests top to bottom.
Each response feeds the next.

### Suggested running order in front of an audience

Suggested order for the Entra admin center: show the problem before the solution, and run the
flow **before** touring the portal, because sign-in logs take five to ten minutes to
appear. Both patterns write to the same ledger, so the contrast is visible in a
single response.

1. **`pwsh tools\04-Test-AppOnlyBaseline.ps1`** — the current pattern. The write
   succeeds and the record names an application. Pause here; this is the state
   the audience already recognises.
2. **`.http` Part 1** — the three-step acquisition. Stop after 1.3 and read the
   claims: the subject is the agent user, the actor is the agent identity.
3. **`.http` 2.1** — `/whoami` on the MCP server. `subjectKind` reads
   `agent user`, decoded from `xms_sub_fct`. Say plainly that this only appears
   because the resource asked for it — it is the step teams miss.
4. **`.http` Part 2** — invoke the tool. `identityPresentedToMcp` and
   `identityObservedByApi` report the same `oid` across the hop.
5. **`.http` 2.3** — read the ledger. Two records, same text, different
   attribution. This is the punchline.
6. **`.http` 3.3** — wrong audience, rejected. Validation is real, not decorative.

If a token expires mid-demo, re-send 1.1 through 1.3; nothing else needs restarting.

## Reading the results

The claim that matters is `oid` on the token the API receives. If it is the
agent user's object id, the subject survived the exchange and the downstream
system can attribute and authorize against it.

Map downstream records on `oid`. Never on `sub`: `sub` is audience-specific and
differs per resource, so a mapping built on it breaks silently the moment
another audience is introduced.

`azp` will name the MCP server after the exchange. That is expected — an
exchange makes the middle tier the actor. Attribution to the agent comes from
the subject, not the actor.

### The claims that say "this is an agent"

`xms_sub_fct` carries `13` for an agent user and `11` for an agent identity, and
it survives the exchange — so the downstream API can tell it is serving an agent
rather than a person.

**These claims are optional and off by default.** A resource that does not
request them in `optionalClaims.accessToken` receives a token indistinguishable
from an ordinary user's. Nothing errors; the distinction is simply unavailable.
`01-Setup-AppRegistrations.ps1` sets them on both resources and reconciles them
on every run.

`xms_par_app_azp` names the blueprint on the token the MCP server receives. It
is absent after the exchange, because it describes the parent of the actor and
the actor becomes the MCP server.

### Where Entra records it

Both hops appear in the sign-in logs as **non-interactive user** sign-ins, with the
agent user as the subject on each. The default sign-in logs tab shows interactive
sign-ins only, so agent activity is absent from the view most people check first.
The portal also carries native **Is Agent** and **Agent type** filters, which are
the quickest way to isolate this traffic.

Each record carries an `agent` block on the Graph beta endpoint, and
`agentSubjectParentId` names the agent identity **on both hops** — including after
the exchange, where the token no longer carries it. Attribution to the agent is
therefore recoverable from the logs whether or not the resource opted in to the
claims. Runtime authorization still needs the claims; investigation does not.

```powershell
pwsh tools\08-Show-SignInChain.ps1        # the chain, as Entra recorded it
pwsh tools\07-Probe-PortalVisibility.ps1  # where each object appears in the portal
pwsh tools\09-Probe-SideEffects.ps1       # what creating an agent user affects
```

Sign-in logs lag by roughly five to ten minutes, and the non-interactive and service
principal logs require Entra ID P1 or above.

`docs/implementation-guide.md` sets out what each of the three components has to
configure. `docs/findings.md` records what was observed.
`docs/agent-claims-explained.md` explains how to read the agent marker claims, and
the three parsing rules a resource server has to follow to read them safely.

## Teardown

```powershell
pwsh tools\99-Teardown.ps1
```

Deletes everything the scripts created. Worth running: an agent user is a real
user object in the directory, and leaving test ones behind distorts inventory.

