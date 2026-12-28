/**
 * Downstream platform API — stands in for a real system of record.
 *
 * Its only real job is to answer one question honestly: who does this API
 * believe is acting? Every response reports the principal it observed, so the
 * difference between an application-only call and a delegated call is visible
 * rather than argued about.
 *
 * It also enforces authorization per subject, because the requirement is not
 * only "record who acted" but "allow it only if that principal is permitted".
 */

import 'dotenv/config';
import http from 'node:http';
import { verifyToken, requireScope, attributionOf, sendJson, readBody } from '../shared/auth.js';

const port = Number(process.env.API_PORT ?? 7071);
const audience = process.env.ApiAppId;
const requiredScope = 'Records.ReadWrite';

if (!audience) {
  throw new Error('ApiAppId is not set. Run tools/01-Setup-AppRegistrations.ps1 first.');
}

// Records created during the demo, so attribution can be shown as persisted
// state rather than only as a log line.
const records = [];

/**
 * Per-subject authorization.
 *
 * Populated at startup from the principals the setup scripts created. A
 * subject that authenticates successfully but is not listed here is rejected —
 * which is the behaviour the scenario requires, and which an application
 * permission cannot express at all.
 */
const permittedSubjects = new Map();
if (process.env.AgentUserId) {
  permittedSubjects.set(process.env.AgentUserId, {
    label: process.env.AgentUserUpn ?? 'agent user',
    canWrite: true
  });
}
if (process.env.TestUserId) {
  permittedSubjects.set(process.env.TestUserId, {
    label: process.env.TestUserUpn ?? 'test user',
    canWrite: true
  });
}

function log(message, detail) {
  const stamp = new Date().toISOString();
  console.log(`[api ${stamp}] ${message}`);
  if (detail) console.log(JSON.stringify(detail, null, 2));
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${port}`);

  if (url.pathname === '/health') {
    return sendJson(res, 200, { status: 'ok', audience, permittedSubjects: permittedSubjects.size });
  }

  if (url.pathname === '/records' && req.method === 'GET' && !req.headers.authorization) {
    // Unauthenticated read of the ledger, purely so the demo can show what got
    // written without needing another token.
    return sendJson(res, 200, { records });
  }

  // Verified, not decoded — signature, issuer and audience are all checked in
  // src/shared/auth.js before the claims below are used for anything. The
  // audience check is what stops this API from honouring a token that was
  // addressed to the MCP server, which is the confused deputy case.
  // https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens#validate-tokens
  let claims;
  try {
    ({ claims } = await verifyToken(req.headers.authorization, audience));
  } catch (err) {
    log(`Rejected: ${err.message}`, err.rejectedClaims ? { aud: err.rejectedClaims.aud } : undefined);
    return sendJson(res, err.status ?? 401, { error: err.message });
  }

  const observed = attributionOf(claims);
  log(`Request ${req.method} ${url.pathname}`, observed);

  if (url.pathname === '/whoami') {
    return sendJson(res, 200, {
      message: 'This is the principal the downstream API believes is acting.',
      observed
    });
  }

  if (url.pathname === '/records' && req.method === 'POST') {
    const appRoles = claims.roles ?? [];
    const isApplicationOnly = !claims.scp && appRoles.includes('Records.ReadWrite.All');

    if (isApplicationOnly) {
      // The common current state, reproduced faithfully. An application
      // permission is granted, so the call succeeds — and the record names the
      // application, because there is no other principal in the token to name.
      const body = await readBody(req);
      const record = {
        id: records.length + 1,
        createdAt: new Date().toISOString(),
        summary: body.summary ?? '(no summary provided)',
        createdBySubjectObjectId: observed.subjectObjectId,
        createdBySubjectUpn: null,
        createdBySubjectKind: observed.subjectKind,
        carriedByApplication: observed.actorAppId,
        parentBlueprintAppId: observed.parentBlueprintAppId,
        attributionNote:
          'Application-only call. The acting principal is the application itself. ' +
          'Nothing in this token identifies who or what triggered the request.'
      };
      records.push(record);

      log(`Created record ${record.id} attributed to an application`, {
        subject: observed.subjectObjectId
      });
      return sendJson(res, 201, {
        record,
        observed,
        note: 'This is what an application permission produces. The write succeeds; the attribution names the application rather than the agent. Authorization per user is not possible here — there is no user in the token to authorize.'
      });
    }

    try {
      // Delegated scope. A token that reaches here without one, and without a
      // usable application role, has no basis to act at all.
      requireScope(claims, requiredScope);
    } catch (err) {
      log(`Forbidden: ${err.message}`);
      return sendJson(res, err.status ?? 403, {
        error: err.message,
        hint: 'An application-only token carries no subject, so it cannot be attributed. That is the behaviour under test, not a bug.',
        observed
      });
    }

    const permission = permittedSubjects.get(observed.subjectObjectId);
    if (!permission?.canWrite) {
      log(`Denied: subject ${observed.subjectObjectId} is not permitted`);
      return sendJson(res, 403, {
        error: 'Subject is not permitted to write records.',
        subjectObjectId: observed.subjectObjectId,
        hint: 'Authorization is evaluated against the subject of the token, not the calling application.',
        observed
      });
    }

    const body = await readBody(req);
    const record = {
      id: records.length + 1,
      createdAt: new Date().toISOString(),
      summary: body.summary ?? '(no summary provided)',

      // The attribution wanted on the record: the acting principal,
      // recorded by object id, plus the middle tier that carried the call.
      createdBySubjectObjectId: observed.subjectObjectId,
      createdBySubjectUpn: observed.subjectUpn,
      createdBySubjectKind: observed.subjectKind,
      carriedByApplication: observed.actorAppId,
      parentBlueprintAppId: observed.parentBlueprintAppId
    };
    records.push(record);

    log(`Created record ${record.id} for ${permission.label}`);
    return sendJson(res, 201, { record, observed });
  }

  return sendJson(res, 404, { error: 'Not found', paths: ['/health', '/whoami', '/records'] });
});

server.listen(port, () => {
  console.log(`Downstream API listening on http://localhost:${port}`);
  console.log(`  audience        ${audience}`);
  console.log(`  required scope  ${requiredScope}`);
  console.log(`  permitted       ${[...permittedSubjects.values()].map((p) => p.label).join(', ') || '(none)'}`);
});
