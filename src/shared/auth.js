/**
 * Shared token validation.
 *
 * Both services validate properly — signature, issuer, audience — rather than
 * decoding and trusting. A demo that skips validation proves nothing about
 * whether the pattern is safe to run in production.
 *
 * This is a requirement, not a stylistic choice. The guidance is explicit that
 * a resource server verifies the token cryptographically before it reads a
 * single claim out of it:
 *
 *   "Web APIs must validate access tokens sent to them by a client. They must
 *    only accept tokens containing one of their AppId URIs as the aud claim."
 *
 *   "it should first validate the signature of the token and the issuer
 *    against the values in the OpenID discovery document."
 *
 *   "Validating and accepting tokens meant for another resource is an example
 *    of the confused deputy problem."
 *
 * https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens#validate-tokens
 * https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation
 *
 * An MCP server has more riding on this than an ordinary API, because it sits
 * in the middle of a delegation chain: it accepts a token and then exchanges
 * that same token for a new one. Whatever identity is accepted at this hop is
 * the identity that travels downstream.
 */

import { createRemoteJWKSet, jwtVerify, decodeJwt } from 'jose';

const tenantId = process.env.TenantId;
if (!tenantId) {
  throw new Error('TenantId is not set. Run the setup scripts to generate .env.');
}

const jwks = createRemoteJWKSet(
  new URL(`https://login.microsoftonline.com/${tenantId}/discovery/v2.0/keys`)
);

// Tokens carrying requestedAccessTokenVersion 2 are issued by the v2 endpoint.
const issuer = `https://login.microsoftonline.com/${tenantId}/v2.0`;

/**
 * Verifies a bearer token for the given audience and returns its claims.
 *
 * jwtVerify performs the three checks the guidance calls for, against keys
 * fetched from the tenant's published JWKS:
 *
 *   signature   issued by Microsoft Entra ID, and unaltered since
 *   issuer      came from this tenant's v2.0 endpoint
 *   audience    addressed to this resource, and not to a different one
 *
 * The tenant claim is pinned by construction rather than compared afterwards:
 * both the issuer and the key set above are tenant-specific, so a token from
 * another tenant is rejected before any claim is read.
 *
 * Two checks are deliberately left to the caller, because they are
 * authorization rather than authentication:
 *
 *   the actor     requireScope, below
 *   the subject   each service decides which subjects it is willing to act for
 *
 * https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation
 *
 * @param {string} authorizationHeader the raw Authorization header
 * @param {string} audience the app id or identifier URI this service accepts
 */
export async function verifyToken(authorizationHeader, audience) {
  if (!authorizationHeader?.startsWith('Bearer ')) {
    const err = new Error('Missing or malformed Authorization header');
    err.status = 401;
    throw err;
  }

  const token = authorizationHeader.slice('Bearer '.length).trim();

  try {
    const { payload } = await jwtVerify(token, jwks, { issuer, audience });
    return { claims: payload, token };
  } catch (cause) {
    const err = new Error(`Token validation failed: ${cause.message}`);
    err.status = 401;
    // Decoding the rejected token makes audience mismatches obvious in the log,
    // which is the failure most likely to come up while wiring this together.
    try {
      err.rejectedClaims = decodeJwt(token);
    } catch {
      // Not a JWT at all. Nothing more to say about it.
    }
    throw err;
  }
}

/**
 * Fails the request unless the token carries the required delegated scope.
 *
 * Scope lives in `scp` for delegated tokens and in `roles` for app-only ones.
 * Checking only `scp` is deliberate: an app-only token must not reach a path
 * that is meant to act for a subject.
 */
export function requireScope(claims, required) {
  const granted = (claims.scp ?? '').split(' ').filter(Boolean);
  if (!granted.includes(required)) {
    const err = new Error(
      `Missing scope '${required}'. Token carries: ${granted.join(' ') || '(none)'}` +
      (claims.roles ? ` | roles: ${claims.roles.join(' ')}` : '')
    );
    err.status = 403;
    throw err;
  }
}

/**
 * Facet values carried by xms_sub_fct, xms_act_fct and xms_tnt_fct.
 *
 * These claims are multivalued and unordered. Only odd values are meaningful —
 * the even ones are padding and must be ignored. Unknown values must also be
 * ignored: the list grows, and a resource server that rejects what it does not
 * recognise will break on the next addition.
 *
 * Only 11 and 13 are defined in the published agent reference, and only those
 * two drive any decision here. The remaining labels are descriptive colour for
 * the demo output. See docs/agent-claims-explained.md.
 * https://learn.microsoft.com/en-us/entra/agent-id/agent-token-claims
 */
const FACETS = {
  1: 'test',
  3: 'production',
  5: 'first-party MSS',
  7: 'first-party infrastructure',
  9: 'third party',
  11: 'agent identity',
  13: 'agent user',
  17: 'service principal required by app-only client'
};

const AGENT_IDENTITY_FACET = 11;
const AGENT_USER_FACET = 13;

/** Splits a facet claim into the numeric values that carry meaning. */
function facetValues(claim) {
  if (claim === undefined || claim === null) return [];
  const raw = Array.isArray(claim) ? claim : String(claim).split(' ');
  return raw
    .map((v) => Number.parseInt(v, 10))
    .filter((v) => Number.isInteger(v) && v % 2 === 1);
}

/** Renders a facet claim as names, for humans reading a response body. */
function describeFacets(claim) {
  const values = facetValues(claim);
  if (values.length === 0) return null;
  return values.map((v) => FACETS[v] ?? `unknown (${v})`).join(', ');
}

/**
 * Extracts the claims that matter for attribution, in one shape, so responses
 * from different flows can be compared line by line.
 */
export function attributionOf(claims) {
  const subjectFacets = facetValues(claims.xms_sub_fct);
  const actorFacets = facetValues(claims.xms_act_fct);

  // Absence is ambiguous. A token with no facet claim may be a human's, or it
  // may be an agent's issued to a resource that never opted in. Saying 'human'
  // in that case would be a guess presented as a fact.
  const markersPresent = subjectFacets.length > 0;

  return {
    identityType: claims.idtyp ?? (claims.scp ? 'user' : 'app'),

    // The acting principal. Map downstream records on oid — never on sub,
    // which is audience-specific and differs per resource.
    subjectObjectId: claims.oid ?? null,
    subjectUpn: claims.upn ?? claims.preferred_username ?? null,
    subjectName: claims.name ?? null,

    // Audience-specific. Recorded to make the point, not to be relied on.
    subjectPairwise: claims.sub ?? null,

    // The client that presented the token — after an exchange, the middle tier.
    actorAppId: claims.azp ?? claims.appid ?? null,

    // The blueprint the agent identity descends from. Opt-in, and intended for
    // logging and attribution only — not for authorization decisions.
    parentBlueprintAppId: claims.xms_par_app_azp ?? null,

    // What kind of principal this is, decoded rather than left as integers.
    subjectKind: !markersPresent
      ? 'unknown - this resource did not receive the agent marker claims'
      : subjectFacets.includes(AGENT_USER_FACET)
        ? 'agent user'
        : subjectFacets.includes(AGENT_IDENTITY_FACET)
          ? 'agent identity'
          : 'human user or ordinary application',
    actorIsAgentIdentity: actorFacets.length > 0 ? actorFacets.includes(AGENT_IDENTITY_FACET) : null,

    subjectFactor: describeFacets(claims.xms_sub_fct),
    actorFactor: describeFacets(claims.xms_act_fct),
    identityRelationship: claims.xms_idrel ?? null,

    scopes: claims.scp ?? null,
    roles: claims.roles ?? null,
    audience: claims.aud ?? null,
    tenantId: claims.tid ?? null
  };
}

/**
 * True when the token's subject is an agent user.
 *
 * Returns false both when the subject is a person and when the marker claims
 * are absent. A caller that needs to distinguish those two cases must check
 * subjectKind — silently treating "not marked" as "human" is how an agent ends
 * up with a person's privileges.
 */
export function isAgentUser(claims) {
  return facetValues(claims.xms_sub_fct).includes(AGENT_USER_FACET);
}

/** True when the marker claims are present at all — i.e. the resource opted in. */
export function hasAgentMarkers(claims) {
  return facetValues(claims.xms_sub_fct).length > 0;
}

/** Minimal JSON response helper — keeps the servers free of a web framework. */
export function sendJson(res, status, body) {
  const payload = JSON.stringify(body, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(payload)
  });
  res.end(payload);
}

export async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    return {};
  }
}
