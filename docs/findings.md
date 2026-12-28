# Findings

## The agent marker claims: present, but only if the resource asks

The claims that identify a token as belonging to an agent are **optional claims that
require opt-in on the resource application registration**:

| Claim | Meaning |
|---|---|
| `xms_sub_fct` | subject facets — `11` agent identity, `13` agent user |
| `xms_act_fct` | actor facets — `11` agent identity |
| `xms_tnt_fct` | tenant facets |
| `xms_par_app_azp` | the blueprint behind the calling agent |
| `idtyp` | `app` on app-only tokens, `user` on user tokens with `include_user_token` |
| `xms_idrel` | relationship between subject and resource tenant |

Microsoft Graph opts in, so tokens addressed to Graph carry them. A resource that does
not opt in receives none of them. After adding `optionalClaims.accessToken` to the API
and MCP registrations, **every one of them appeared.**

Opt-in is per resource, and that is the integration step to plan for. A resource server
that has not opted in receives a token carrying a UPN that looks like an ordinary user's,
because the marker claims are simply not present in it. There is no error to catch, so a
policy that depends on telling an agent from a person needs the opt-in verified rather
than assumed.

`01-Setup-AppRegistrations.ps1` sets `optionalClaims` on both resources and reconciles
them on every run, so a registration made before the claims were needed is brought into
line automatically.

### What the claims say at each hop

| Claim | Agent identity, autonomous | Agent user → MCP | After exchange → API |
|---|---|---|---|
| `idtyp` | `app` | **`user`** | **`user`** |
| `xms_sub_fct` | `11` agent identity | **`13` agent user** | **`13` agent user** |
| `xms_act_fct` | `11` agent identity | `11` agent identity | *(no `11`)* |
| `xms_par_app_azp` | the blueprint | the blueprint | **absent** |

Three things follow.

**The downstream API can tell it is serving an agent.** `xms_sub_fct` carries `13`
before and after the exchange. A policy of the form *"agents may do less than people"*
is enforceable — provided the resource opted in.

**`idtyp` cannot carry the agent-versus-human decision.** By default it is emitted only
for app-only tokens, so `idtyp === 'user'` fails against a valid user token. Adding
`include_user_token` to the optional claim fixes that, and both resources here now do —
but it does not help, because an agent user and a person both produce `user`. The
published reference says so outright: use `xms_sub_fct` value `13` to tell them apart.
See `agent-claims-explained.md`.

**`xms_par_app_azp` names the blueprint before the exchange, and is absent after it.**
The claim describes the parent of the *actor*, and after the exchange the actor is the
MCP server, which has no parent blueprint. The MCP server can therefore see which
blueprint an agent descends from; the downstream API identifies the agent user instead.
The blueprint is still recoverable after the fact — see the sign-in logs below.

### Facet values are multivalued, unordered, and padded

Observed values included `xms_sub_fct: "11 3 9"`, `"13 3"`, and `"3 13"` — the same
meaning in different orders. Even numbers appeared throughout (`18 7`, `1 16`, `10 1`)
and are padding to be discarded.

Three rules for any implementation: **do not assume order**, **ignore even values**, and
**ignore values you do not recognise** — the list grows, and a resource server that
rejects the unfamiliar will break on the next addition.

---

## The sign-in logs carry an agent block the token does not

Every sign-in record for this flow carries an `agent` property, on the Graph **beta**
`auditLogs/signIns` endpoint. Read back after a run:

| Hop | Event type | App → resource | `agentType` | `agentSubjectType` | `parentAppId` | `agentSubjectParentId` |
|---|---|---|---|---|---|---|
| Blueprint authenticates | servicePrincipal | blueprint → token exchange | `agentIdentityBlueprintPrincipal` | `notAgentic` | — | — |
| Agent identity authenticates | servicePrincipal | agent identity → token exchange | `agenticAppInstance` | `notAgentic` | **blueprint** | — |
| 1 | nonInteractiveUser | agent identity → MCP | `agenticAppInstance` | **`agentIDuser`** | **blueprint** | **agent identity** |
| 2 | nonInteractiveUser | MCP → API | `notAgentic` | **`agentIDuser`** | *(empty)* | **agent identity** |

**`agentSubjectParentId` survives the exchange.** The access token loses
`xms_par_app_azp` at the second hop, but the log still names the agent identity behind
the agent user. Attribution to the agent is therefore available after the fact
regardless of whether the resource opted in to the claims.

This separates two questions that are easy to conflate:

- **Runtime authorization** — what the API can decide on while handling the request. This
  comes from the token, so it depends on the optional claims being requested.
- **After-the-fact attribution** — what an investigation can reconstruct. This comes from
  the sign-in logs, and works whether or not the resource opted in.

An investigation capability is not an authorization capability. A resource that skipped
the opt-in is still auditable centrally, but cannot make agent-aware decisions itself.

Two operational caveats:

- The `agent` block is on the **beta** endpoint today. Treat it as preview surface before
  building a detection on it.
- Sign-in logs lag real time by roughly **five to ten minutes**, which matters when
  demonstrating the flow live.

### Where agent sign-ins are recorded

Both hops are recorded as **non-interactive user** sign-ins, so they sit outside the
interactive view the portal opens on. Two ways to bring them up: the native **Is Agent**
and **Agent type** filters, which is the direct route, or the non-interactive user
sign-ins tab. Non-interactive and service principal sign-in logs require Entra ID P1 or
above.

---

## Where these objects appear in the portal

Measured by issuing the queries the blades are built on, and by checking membership of the
plain collections rather than fetching each object by id — a successful lookup by id says
nothing about whether a list blade includes the object.

| Object | `@odata.type` | Blade | Listed? |
|---|---|---|---|
| Agent user | `agentUser` | Users → All users | **Yes**, `userType: Member` |
| Blueprint | `agentIdentityBlueprint` | App registrations | **Yes** |
| Blueprint principal | `agentIdentityBlueprintPrincipal` | Enterprise applications | Yes, `servicePrincipalType: Application` |
| Agent identity | `agentIdentity` | Agents → Agent identities | **Yes — its own blade, not Enterprise applications** |

Every object in this design is a **derived type**, not the base type it resembles. That is
what drives the visibility differences.

The agent identity is `#microsoft.graph.agentIdentity`, derived from `servicePrincipal`
with `servicePrincipalType: ServiceIdentity`. It is returned by a full enumeration of
`/servicePrincipals`, but the Enterprise applications blade lists plain service principals
only — the same reason managed identities have a separate experience. Changing the
*Application type* filter does not reveal it.

The documented enumerator is a dedicated endpoint that returns agent identities only:

```http
GET /servicePrincipals/microsoft.graph.agentIdentity
```

It carries its own permission, `AgentIdentity.Read.All`, and its own directory role,
**Agent ID Administrator**.

**The operational consequence.** Inventory, attestation and detection tooling should target
the dedicated endpoint rather than an enumeration of Enterprise applications. The test
tenant held fifteen agent identities — all fully governable, all reached through
`/servicePrincipals/microsoft.graph.agentIdentity` and the Agents blade. Tooling that
resolves principals with `/servicePrincipals?$filter=appId eq '…'` should use the object id
instead; for an agent identity, `appId` and `objectId` are the same value.

---

**The MCP server does not need to forward the agent's identity.** It might seem that the
middle tier would have to pass it along as an application-level header, with the
downstream API trusting the MCP server to be honest about it. That is unnecessary. The
standard On-Behalf-Of flow carries the subject natively, and the API verifies it
cryptographically rather than trusting a header.

Three consequences follow:

- The downstream API needs **delegated** permissions, not application permissions.
- The MCP server needs a **confidential client credential** to perform the exchange.
- Authorization becomes per-subject and therefore expressible: the API can allow or deny
  each agent user individually, which is precisely what an application permission cannot
  express.

## Caveats 

- This was tested against a **custom API that validates its own tokens**. Whether a
  commercial ITSM platform accepts an Entra access token, and which claim it maps to a
  user record, is a separate question that has to be answered against that product.
- The agent user is **a real user object in the directory**. It occupies directory scope,
  appears in queries, and is subject to lifecycle policy. See `side-effects.md`.
- One agent identity maps to **one** agent user. A design in which many people's requests
  flow through a single agent will attribute all of them to that one agent user — which
  is an improvement over attributing them to the MCP server, but it is still not
  per-person attribution.
