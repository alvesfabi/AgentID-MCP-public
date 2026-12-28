/**
 * Decodes a JWT payload and prints the claims that matter for attribution.
 *
 * Does not validate the signature. This is for reading tokens during the demo,
 * not for making trust decisions — the services do proper validation.
 *
 * Usage:
 *   node tools/decode-jwt.js "<token>"
 *   node tools/decode-jwt.js --all "<token>"
 */

const args = process.argv.slice(2);
const showAll = args.includes('--all');
const token = args.find((a) => !a.startsWith('--'));

if (!token) {
  console.error('Usage: node tools/decode-jwt.js [--all] "<token>"');
  process.exit(1);
}

const parts = token.split('.');
if (parts.length < 2) {
  console.error('That does not look like a JWT.');
  process.exit(1);
}

const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));

// Ordered so tokens from different flows line up when compared.
const ordered = [
  'idtyp',
  'oid',
  'sub',
  'upn',
  'preferred_username',
  'name',
  'appid',
  'azp',
  'azpacr',
  'xms_par_app_azp',
  'xms_sub_fct',
  'xms_act_fct',
  'xms_idrel',
  'aud',
  'scp',
  'roles',
  'tid',
  'iss',
  'exp'
];

const annotations = {
  idtyp: 'user = can be used as an On-Behalf-Of assertion; app = cannot',
  oid: 'the stable subject identifier — map downstream records on this',
  sub: 'audience-specific: differs per resource, never map on it',
  azp: 'the client that presented the token; after an exchange, the middle tier',
  xms_par_app_azp: 'parent blueprint — for logging and attribution, not authorization',
  xms_sub_fct: 'subject factor: 13 indicates an agent user',
  xms_act_fct: 'actor factor: 11 indicates an agent identity',
  scp: 'delegated scopes — present only on user tokens',
  roles: 'application permissions — present on app-only tokens'
};

console.log('');
for (const key of ordered) {
  const value = claims[key];
  if (value === undefined) continue;
  const printed = Array.isArray(value) ? value.join(' ') : value;
  const note = annotations[key] ? `   // ${annotations[key]}` : '';
  console.log(`  ${key.padEnd(20)} ${printed}${note}`);
}

if (showAll) {
  const rest = Object.keys(claims).filter((k) => !ordered.includes(k));
  if (rest.length) {
    console.log('\n  --- other claims ---');
    for (const key of rest) {
      console.log(`  ${key.padEnd(20)} ${JSON.stringify(claims[key])}`);
    }
  }
} else {
  const rest = Object.keys(claims).filter((k) => !ordered.includes(k));
  if (rest.length) console.log(`\n  (${rest.length} more claims — pass --all to see them)`);
}

const expiry = claims.exp ? new Date(claims.exp * 1000) : null;
if (expiry) {
  const minutes = Math.round((expiry - Date.now()) / 60000);
  console.log(`\n  expires ${expiry.toISOString()} (${minutes} minutes from now)`);
}
console.log('');
