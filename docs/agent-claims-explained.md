# Reading the agent marker claims

An access token issued to a resource that opted in carries several claims describing
*what kind of principal* is acting. This document explains how to read them, and — more
importantly — how **not** to read them.

Everything below was observed against a live tenant with real tokens. The four-run table
is the key evidence: it was produced by asking for the same logical token four times in a
row.

---

## The short version

```
subjectFactor        : agent user, production
actorFactor          : production, third party, agent identity
identityRelationship : 1 22
```

These are decoded views of three raw claims:

| Field shown | Raw claim | Answers |
|---|---|---|
| `subjectFactor` | `xms_sub_fct` | What kind of principal is this token *about*? |
| `actorFactor` | `xms_act_fct` | What kind of principal *obtained* it? |
| `identityRelationship` | `xms_idrel` | How the subject relates to the resource tenant. |

So `subjectFactor: "agent user, production"` means: **the subject is an agent user**, in a
production tenant. And `actorFactor: "…, agent identity"` means **an agent identity
obtained the token**.

Subject and actor are different questions, and after a token exchange they diverge. That
divergence is the point.

---

## Facet values

The facet claims (`xms_sub_fct`, `xms_act_fct`, `xms_tnt_fct`) are **space-separated lists
of integers**. Valid values are always odd, starting at 1.

The published reference defines exactly two, and they are the two that matter here:

| Value | Meaning |
|---|---|
| **11** | **AgentIdentity** |
| **13** | **AgentIDUser** (the agent's own user account) |

Other odd values do appear in real tokens — this PoC observed `1`, `3`, `7` and `9` — and
they describe unrelated properties of the principal and tenant. They are outside the
published agent reference, and the official guidance is explicit: *ignore the values that
aren't relevant to your application.*

So the rule for a resource server is narrow and stable: **look for 11 and 13, ignore
everything else.**

---

## The three rules

These are not stylistic preferences. Each one corresponds to an observed behaviour that
will break a naive implementation.

### 1. Order is not stable

The same logical token, requested four times consecutively:

| Run | `xms_sub_fct` | `xms_act_fct` | `xms_idrel` | `xms_tnt_fct` |
|---|---|---|---|---|
| 1 | `3 13` | `3 11 9` | `1 30` | `3 12` |
| 2 | `3 13` | `3 11 9` | `1 28` | `3 20` |
| 3 | `3 13` | `3 9 11` | `1 18` | `3 12` |
| 4 | `3 13` | `11 9 3` | `1 16` | `3 10` |

`xms_act_fct` came back as `3 11 9`, then `3 9 11`, then `11 9 3` — three orderings of the
same three values, in four consecutive calls.

**Consequence:** never compare a facet claim as a string, and never read it by position.
`claims.xms_act_fct === '3 11 9'` passes and fails at random. Parse to a set and test
membership.

### 2. Even values are padding — discard them

In the table above the odd values are stable (`3` and `13`; `1`) while the even values
change on every call: `30`, `28`, `18`, `16`. They carry no meaning.

**Consequence:** filter to odd values before interpreting anything.

### 3. Ignore values you do not recognise

The list of defined values grows as the platform adds principal types. A resource server
that rejects a token because it contains an unfamiliar facet will start failing when the
next value is introduced — with no code change on its side.

**Consequence:** match the values you care about, ignore the rest. Never treat an unknown
value as an error.

---

## Reference implementation

```javascript
const AGENT_IDENTITY_FACET = 11;
const AGENT_USER_FACET = 13;

/** Splits a facet claim into the numeric values that carry meaning. */
function facetValues(claim) {
  if (claim === undefined || claim === null) return [];
  const raw = Array.isArray(claim) ? claim : String(claim).split(' ');
  return raw
    .map((v) => Number.parseInt(v, 10))
    .filter((v) => Number.isInteger(v) && v % 2 === 1);   // rule 2
}

const isAgentUser = (claims) =>
  facetValues(claims.xms_sub_fct).includes(AGENT_USER_FACET);   // rules 1 and 3
```

Set membership, odd values only, no reaction to anything unrecognised.

---

## What the claims say at each hop

Observed across the three token shapes in this design:

| Claim | Agent identity, app-only | Agent user → MCP | After exchange → API |
|---|---|---|---|
| `idtyp` | `app` | **`user`** | **`user`** |
| `xms_sub_fct` | `11` agent identity | **`13` agent user** | **`13` agent user** |
| `xms_act_fct` | `11` agent identity | `11` agent identity | *(no `11`)* |
| `xms_par_app_azp` | the blueprint | the blueprint | *(absent)* |
| `scp` | *(absent)* | `Tools.Invoke` | `Records.ReadWrite` |
| `roles` | `Records.ReadWrite.All` | *(absent)* | *(absent)* |

Three things follow.

**The subject survives the exchange.** `xms_sub_fct` carries `13` both before and after, so
a downstream API can tell it is serving an agent rather than a person. A policy of the form
*agents may do less than people* is enforceable.

**The actor changes, correctly.** `xms_act_fct` loses `11` after the exchange, because the
actor is now the middle tier rather than the agent. Read attribution from the **subject**,
not the actor.

**`idtyp` does not answer the question people expect it to.** By default it is emitted
only for app-only tokens, so a check written as `idtyp === 'user'` fails against a
perfectly valid user token. Both app registrations in this PoC therefore add the
`include_user_token` property, and user tokens now carry `idtyp: user`:

```jsonc
{ "name": "idtyp", "essential": false, "additionalProperties": ["include_user_token"] }
```

That fixes the missing claim — and demonstrates why the claim cannot carry the decision.
The published reference states it directly:

> The `idtyp` value alone doesn't distinguish a human user from an agent's user account.
> Use the `xms_sub_fct` claim (value `13` = agent's user account) to differentiate these
> scenarios.

Both hops in this PoC now report `idtyp: user` — the same value a human employee produces.
The distinction exists in exactly one place: `xms_sub_fct`.

---

## `identityRelationship` — `xms_idrel`

This claim states how the subject relates to the resource tenant. It uses the same
odd-values-only encoding, and it is fully documented:

| Value | Meaning | | Value | Meaning |
|---|---|---|---|---|
| 1 | Member user | | 17 | Native identity user with profile |
| 3 | MSA member user | | 19 | Native identity user |
| 5 | Guest user | | 21 | Native identity Teams meeting participant |
| **7** | **Service principal** | | 23 | Passthrough authenticated Teams participant |
| 9 | Device principal | | 25 | Native identity content sharing user |
| 11 | GDAP user | | 27 | Fully synced MTO member |
| 13 | SPLess application | | 29 | Weak MTO user |
| 15 | Passthrough | | 31 | DAP user |
| | | | 33 | Federated managed identity |

Applied to the tokens in this design:

| Token | Raw | Odd value | Meaning |
|---|---|---|---|
| Agent identity, app-only | `7 18` | 7 | Service principal |
| Agent user → MCP | `1 30` | 1 | **Member user** |
| After exchange → API | `10 1` | 1 | **Member user** |

The agent user reports as a **member user** — the same relationship a human employee has.
This is consistent with the directory, where the agent user carries `userType: Member`.

It is worth being clear about what this claim does and does not tell you. It answers
*what kind of relationship does the subject have with this tenant*, not *is the subject a
person*. An agent user is a genuine member of the tenant, so `1` is the correct and
expected answer — and it is the same answer a human produces. Attribution comes from
`xms_sub_fct`, not from here.

---

## The prerequisite everyone misses

**None of these claims appear unless the resource asks for them.** They are optional
claims and must be declared on the resource's own app registration:

```jsonc
"optionalClaims": {
  "accessToken": [
    { "name": "idtyp",           "essential": false,
      "additionalProperties": ["include_user_token"] },
    { "name": "xms_sub_fct",     "essential": false },
    { "name": "xms_act_fct",     "essential": false },
    { "name": "xms_tnt_fct",     "essential": false },
    { "name": "xms_idrel",       "essential": false },
    { "name": "xms_par_app_azp", "essential": false }
  ]
}
```

Opt-in is per resource, and it is worth verifying rather than assuming. A resource that has
not opted in receives a token that looks like an ordinary user's, complete with a UPN,
because the marker claims are not present in it. There is no error to catch, so a policy
that depends on telling an agent from a person needs the opt-in confirmed on **each**
resource it protects.

Two consequences worth planning around:

- Each resource must opt in **individually**. A shared middle tier opting in does not cover
  the APIs behind it.
- When the claims are absent, report the subject kind as *unknown*, never as *human*.
  Treating an unmarked token as a person is how an agent inherits a user's privileges.

These claims are documented in
[Token claims reference for agent IDs](https://learn.microsoft.com/en-us/entra/agent-id/agent-token-claims).
They are Microsoft extension claims — the `xms_` prefix marks them as such — rather than
standard OIDC claims, and they do not appear in the general optional claims reference.
Note also the platform's own framing: **clients** should treat these tokens as opaque and
not parse them; only **resource servers** validating a token are expected to read the
claims.

---

## Attribution without the claims

If a resource has not opted in, the distinction is unavailable **in the token** — but the
sign-in logs still record it. Each sign-in carries an agent block naming the agent identity
behind the agent user, on both hops, including after the exchange.

Two different questions, with two different answers:

| Question | Source | Needs the opt-in? |
|---|---|---|
| What may this caller do, right now? | the token | **Yes** |
| Who acted, after the fact? | sign-in logs | No |

An investigation capability is not an authorization capability. A resource that skipped the
opt-in remains centrally auditable, but cannot make agent-aware decisions itself.
