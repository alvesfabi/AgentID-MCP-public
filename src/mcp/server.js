/**
 * MCP server — the middle tier, and the place where attribution is
 * currently lost.
 *
 * It does three things:
 *   1. Validates the inbound token from the agent.
 *   2. Exchanges it On-Behalf-Of for a token addressed to the downstream API.
 *   3. Calls the API and reports both identities side by side.
 *
 * Step 2 is the one under test. An application-only token cannot be exchanged,
 * which is why an autonomous agent appears to have no path across this hop.
 * An agent user token can be, because it is a user token.
 */

import 'dotenv/config';
import http from 'node:http';
import { verifyToken, requireScope, attributionOf, sendJson, readBody } from '../shared/auth.js';

const port = Number(process.env.MCP_PORT ?? 7072);
const tenantId = process.env.TenantId;
const clientId = process.env.McpAppId;
const clientSecret = process.env.McpSecret;
const apiScope = process.env.ApiScope;
const apiBase = `http://localhost:${process.env.API_PORT ?? 7071}`;

for (const [name, value] of Object.entries({ tenantId, clientId, clientSecret, apiScope })) {
  if (!value) throw new Error(`${name} is not set. Run the setup scripts first.`);
}

const tokenEndpoint = `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`;

function log(message, detail) {
  console.log(`[mcp ${new Date().toISOString()}] ${message}`);
  if (detail) console.log(JSON.stringify(detail, null, 2));
}

/**
 * The On-Behalf-Of exchange.
 *
 * The subject of the assertion is carried through to the new token; the MCP
 * server becomes the actor. That ordering is what makes the pattern work here:
 * attribution to the agent comes from the subject, not from the actor.
 */
async function exchangeOnBehalfOf(assertion, scope) {
  const body = new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
    client_id: clientId,
    client_secret: clientSecret,
    assertion,
    scope,
    requested_token_use: 'on_behalf_of'
  });

  const response = await fetch(tokenEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body
  });

  const payload = await response.json();
  if (!response.ok) {
    const err = new Error(payload.error_description ?? payload.error ?? 'exchange failed');
    err.status = 502;
    err.oauthError = payload.error;
    throw err;
  }
  return payload.access_token;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${port}`);

  if (url.pathname === '/health') {
    return sendJson(res, 200, { status: 'ok', audience: clientId, downstreamScope: apiScope });
  }

  // The inbound token is verified before any claim below is trusted: signature
  // against the tenant JWKS, issuer, and audience. The implementation is in
  // src/shared/auth.js. Reading the claims without that check would let any
  // caller assert whichever identity it wanted, and this hop hands the token
  // onward, so that identity would be carried into the downstream call.
  // https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens#validate-tokens
  let claims;
  let inboundToken;
  try {
    ({ claims, token: inboundToken } = await verifyToken(req.headers.authorization, clientId));
  } catch (err) {
    log(`Rejected inbound token: ${err.message}`);
    return sendJson(res, err.status ?? 401, { error: err.message });
  }

  const inbound = attributionOf(claims);
  log(`Inbound ${req.method} ${url.pathname}`, inbound);

  if (url.pathname === '/whoami') {
    return sendJson(res, 200, {
      message: 'This is the principal the MCP server observed on the inbound call.',
      inbound
    });
  }

  // The one tool this MCP server exposes. Named for what it does downstream.
  if (url.pathname === '/tools/create-record' && req.method === 'POST') {
    try {
      requireScope(claims, 'Tools.Invoke');
    } catch (err) {
      return sendJson(res, err.status ?? 403, { error: err.message, inbound });
    }

    const body = await readBody(req);

    let downstreamToken;
    try {
      downstreamToken = await exchangeOnBehalfOf(inboundToken, apiScope);
    } catch (err) {
      log(`Exchange failed: ${err.message}`);
      return sendJson(res, err.status ?? 502, {
        error: 'On-Behalf-Of exchange failed',
        oauthError: err.oauthError,
        detail: err.message,
        hint: 'An application-only assertion is rejected here. Only a user token — including an agent user token — can be exchanged.',
        inbound
      });
    }

    const apiResponse = await fetch(`${apiBase}/records`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${downstreamToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ summary: body.summary ?? 'Created through the MCP server' })
    });

    const apiPayload = await apiResponse.json();

    return sendJson(res, apiResponse.status, {
      // The comparison that settles the question: the identity presented to the
      // MCP server, and the identity the API ended up recording.
      identityPresentedToMcp: inbound,
      identityObservedByApi: apiPayload.observed ?? null,
      record: apiPayload.record ?? null,
      apiError: apiPayload.error ?? null
    });
  }

  return sendJson(res, 404, {
    error: 'Not found',
    paths: ['/health', '/whoami', '/tools/create-record']
  });
});

server.listen(port, () => {
  console.log(`MCP server listening on http://localhost:${port}`);
  console.log(`  audience          ${clientId}`);
  console.log(`  downstream scope  ${apiScope}`);
});
