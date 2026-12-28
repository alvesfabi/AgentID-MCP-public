# Implementation guide

What has to be configured, in each of the three components, for a downstream service to
attribute an action to the agent that caused it — and to know that it was an agent.

Each item below was exercised in the PoC. Nothing here is aspirational.

---

## The short version

| Component | Must do |
|---|---|
| Downstream API | Request the agent optional claims. Expose a **delegated** scope. Validate signature, issuer and audience. Authorize on `oid`. |
| MCP server | Request the agent optional claims. Hold a confidential credential. Perform the On-Behalf-Of exchange. |
| Agent | Acquire an **agent user** token, not an application-only one. |

The single step most likely to be missed is the first one in each row.

---

## 1. The downstream API

### Request the optional claims

Without this, the API cannot distinguish an agent from a person. It receives a normal
user token with a UPN and no error, because the marker claims are simply not present —
so any agent-specific policy has nothing to match on.

On the API's app registration, under `optionalClaims.accessToken`:

```jsonc
{
  "optionalClaims": {
    "accessToken": [
      { "name": "idtyp", "additionalProperties": ["include_user_token"] },
      { "name": "xms_idrel" },
      { "name": "xms_tnt_fct" },
      { "name": "xms_sub_fct" },      // 11 agent identity, 13 agent user
      { "name": "xms_act_fct" },      // 11 agent identity
      { "name": "xms_par_app_azp" }   // the blueprint, for logging only
    ]
  }
}
```

In this repo: `tools/01-Setup-AppRegistrations.ps1`, the `$AgentOptionalClaims` block.
It is applied at creation **and reconciled on every run**, so an application registered
before the claims were needed is brought into line automatically.

### Expose a delegated scope, not only an application role

An application role produces a token with no subject. There is nothing to attribute the
action to and nothing to authorize against. This is the root cause of the original
problem, and no amount of downstream logic can recover from it.

### Validate properly

Signature against the tenant JWKS, issuer, and audience. A service that decodes without
verifying will accept a token minted for a different audience — demonstrated in the PoC
by presenting an MCP-audience token to the API, which returns 401.

See `src/shared/auth.js`.

### Authorize on `oid`

`sub` is audience-specific: the same principal has a different `sub` at every resource.
The PoC shows this directly — `sub` changes across the exchange while `oid` does not. A
mapping built on `sub` works until a second resource is introduced, then breaks silently.

### Read the facets defensively

```js
// Multivalued, unordered, padded with even numbers.
const facets = String(claims.xms_sub_fct ?? '')
  .split(' ')
  .map(Number)
  .filter((v) => Number.isInteger(v) && v % 2 === 1);

const isAgentUser = facets.includes(13);
```

Three rules: do not assume order, discard even values, ignore values you do not
recognise. The list grows.

**Absence is not "human".** A token with no facet claim may belong to a person, or it may
belong to an agent and have been issued to a resource that never opted in. Treating those
as the same case is how an agent inherits a person's privileges. Distinguish
*not-an-agent* from *cannot-tell* — `attributionOf` in this repo reports the second as
`unknown - this resource did not receive the agent marker claims`.

---

## 2. The MCP server

### Request the optional claims too

The MCP server is itself a resource. It needs the same opt-in to see what is calling it.

### Hold a confidential credential

The exchange is performed by a confidential client. A public client cannot do it.

### Perform the exchange

```http
POST /{tenant}/oauth2/v2.0/token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&client_id={mcp-app-id}
&client_secret={secret}
&assertion={the inbound agent user token}
&scope={downstream-api-scope}
&requested_token_use=on_behalf_of
```

The inbound token must be a **user** token. An application-only token is rejected —
which is precisely why the agent user matters.

The MCP server needs the downstream scope granted as a delegated permission, and consent
recorded. Without it the exchange fails with `AADSTS65001`.

### Do not attribute on `azp`

After the exchange, `azp` is the MCP server. An implementation that logs `azp` as the
actor reproduces exactly the problem it set out to solve. Attribution comes from the
subject.

---

## 3. The agent

Acquire a token whose **subject is the agent user**, in three steps:

1. Blueprint token, scoped to one agent identity via `fmi_path`, audience
   `api://AzureADTokenExchange`.
2. Exchange it for an assertion representing the agent identity.
3. `grant_type=user_fic`, presenting `user_id` (the agent user's object id) and
   `user_federated_identity_credential` (the assertion from step 2).

See `Get-PocAgentUserToken` in `tools/PocCommon.psm1`, and Part 1 of
`http/demo-agent-user-obo.http` for the raw requests.

The agent needs consent to the MCP server's scope. Granting it with
`consentType: Principal` scoped to the agent user is the narrow form: the agent may act
for that one user and no other.

An agent that authenticates with `client_credentials` instead produces an
application-only token, and the whole chain collapses back to the original problem.



Where per-person attribution is required, the human's identity has to enter the chain —
which means the agent acting on behalf of a user rather than autonomously, and that is a
different flow with different consent requirements.
