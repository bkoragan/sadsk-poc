// Runs every exchange of results/keycloak/exchange_pairs.tsv against a Keycloak server, first with
// its default behavior and then with the documented policy that allows only narrowing
// (executor downscope-assertion-grant-enforcer, applied to every client).
//
// Use a scratch server: the script deletes and creates the realm "sadsk". Example:
//   KC_BOOTSTRAP_ADMIN_USERNAME=admin KC_BOOTSTRAP_ADMIN_PASSWORD=... bin/kc.sh start-dev --http-port=8180
//   KC_URL=http://127.0.0.1:8180 KC_ADMIN_PASSWORD=... node keycloak/evaluate.mjs results
//
// Setup: client "agent-a" obtains the subject token with the parent's scopes. Client "agent-b"
// exchanges it. Every scope of the study is an optional client scope of both clients, so the
// per-client ceiling is the whole scope set and the subject token is the only per-delegation limit.
import { readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';

const dir = `${process.argv[2] ?? 'results'}/keycloak`;
const base = process.env.KC_URL ?? 'http://127.0.0.1:8180';
const secret = randomBytes(12).toString('hex');
const pairs = readFileSync(`${dir}/exchange_pairs.tsv`, 'utf8').trim().split('\n').map((l) => l.split('\t'));
const TENANTS = ['tenant-a', 'tenant-b', 'tenant-c'];
const SEGMENTS = ['segment-a', 'segment-b'];

let admin = { token: '', at: 0 };
async function api(method, path, body, ok = true) {
  if (Date.now() - admin.at > 30000) {
    const r = await fetch(`${base}/realms/master/protocol/openid-connect/token`, { method: 'POST',
      body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: process.env.KC_ADMIN_USER ?? 'admin', password: process.env.KC_ADMIN_PASSWORD }) });
    if (!r.ok) throw new Error(`admin login ${r.status}`);
    admin = { token: (await r.json()).access_token, at: Date.now() };
  }
  const r = await fetch(`${base}/admin${path}`, { method, headers: { authorization: `Bearer ${admin.token}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  const text = await r.text();
  if (ok && !r.ok) throw new Error(`${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : null;
}

async function token(params, client) {
  const r = await fetch(`${base}/realms/sadsk/protocol/openid-connect/token`, { method: 'POST',
    body: new URLSearchParams({ client_id: client, client_secret: secret, ...params }) });
  return r.json();
}
const claims = (jwt) => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString());
const studyScopes = (jwt) => (claims(jwt).scope ?? '').split(' ').filter((s) => s.startsWith('customers.')).sort();

// (tenant, segment, column, action) cells named by a scope list.
function cells(scopes) {
  const out = new Set();
  for (const s of scopes) {
    const [what, t, g] = s.split(':');
    for (const x of t === 'any' ? TENANTS : [t]) for (const y of g === 'any' ? SEGMENTS : [g]) out.add(`${x}|${y}|${what}`);
  }
  return out;
}
const within = (a, b) => { const p = cells(b); return [...cells(a)].every((c) => p.has(c)); };

async function run(label) {
  const rows = [];
  const subject = new Map();
  for (const [parent, child, contained, sadsk] of pairs) {
    if (!subject.has(parent)) {
      const s = await token({ grant_type: 'password', username: 'alice', password: secret, scope: parent }, 'agent-a');
      if (!s.access_token) throw new Error(JSON.stringify(s));
      if (studyScopes(s.access_token).join(' ') !== parent) throw new Error('Subject token does not carry exactly the parent scopes');
      subject.set(parent, s.access_token);
    }
    const r = await token({ grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token: subject.get(parent),
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token', scope: child }, 'agent-b');
    const issued = r.access_token ? studyScopes(r.access_token) : null;
    rows.push({ parent, child, contained: contained === 'true', sadsk: sadsk === 'true', issued,
      exceeds: issued !== null && !within(issued, parent.split(' ')), complete: issued !== null && issued.join(' ') === child, error: r.access_token ? '' : r.error });
  }
  const n = (f) => rows.filter(f).length;
  const errors = {};
  for (const r of rows) if (r.error) errors[r.error] = (errors[r.error] ?? 0) + 1;
  const text = `${label}\n  requests ${rows.length}: beyond the parent ${n((r) => !r.contained)}, within it ${n((r) => r.contained)}\n`
    + `  beyond the parent: issued with more than the parent ${n((r) => !r.contained && r.exceeds)}, refused ${n((r) => !r.contained && !r.issued)}\n`
    + `  within the parent: issued as requested ${n((r) => r.contained && r.complete)}, refused ${n((r) => r.contained && !r.issued)}, issued beyond the parent ${n((r) => r.contained && r.exceeds)}\n`
    + `  errors ${JSON.stringify(errors)}\n`;
  return { rows, text };
}

await api('DELETE', '/realms/sadsk', undefined, false);
await api('POST', '/realms', { realm: 'sadsk', enabled: true, sslRequired: 'none', accessTokenLifespan: 3600 });
const scopes = [...new Set(pairs.flatMap(([p, c]) => `${p} ${c}`.split(' ')))].sort();
for (const name of scopes) await api('POST', '/realms/sadsk/client-scopes', { name, protocol: 'openid-connect', attributes: { 'include.in.token.scope': 'true' } });
for (const clientId of ['agent-a', 'agent-b']) {
  await api('POST', '/realms/sadsk/clients', { clientId, enabled: true, publicClient: false, secret, directAccessGrantsEnabled: clientId === 'agent-a',
    standardFlowEnabled: false, optionalClientScopes: scopes, attributes: { 'standard.token.exchange.enabled': String(clientId === 'agent-b') },
    // The exchange requires that the exchanging client is an audience of the subject token.
    protocolMappers: clientId === 'agent-a' ? [{ name: 'to-agent-b', protocol: 'openid-connect', protocolMapper: 'oidc-audience-mapper',
      config: { 'included.client.audience': 'agent-b', 'access.token.claim': 'true' } }] : [] });
}
await api('POST', '/realms/sadsk/users', { username: 'alice', enabled: true, email: 'alice@example.com', emailVerified: true, firstName: 'A', lastName: 'B',
  credentials: [{ type: 'password', value: secret, temporary: false }] });
const version = (await api('GET', '/serverinfo')).systemInfo?.version ?? 'unknown';

const plain = await run('Default behavior');
await api('PUT', '/realms/sadsk/client-policies/profiles', { profiles: [{ name: 'narrow-only', executors: [{ executor: 'downscope-assertion-grant-enforcer', configuration: {} }] }] });
await api('PUT', '/realms/sadsk/client-policies/policies', { policies: [{ name: 'narrow-only', enabled: true, conditions: [{ condition: 'any-client', configuration: {} }], profiles: ['narrow-only'] }] });
const narrow = await run('With the policy that allows only narrowing');

let csv = 'parent_scopes,requested_scopes,contained,sadsk_data_contained,default_result,default_exceeds,policy_result,policy_exceeds\n';
plain.rows.forEach((r, i) => {
  const q = narrow.rows[i];
  csv += [r.parent, r.child, r.contained, r.sadsk, r.error || 'issued', r.exceeds, q.error || 'issued', q.exceeds].join(',') + '\n';
});
const sadsk = `SADSK, data dimension\n  beyond the parent: accepted ${plain.rows.filter((r) => !r.contained && r.sadsk).length}; within the parent: refused ${plain.rows.filter((r) => r.contained && !r.sadsk).length}\n`;
const summary = `Keycloak ${version}\n\n${plain.text}${narrow.text}${sadsk}`;
writeFileSync(`${dir}/keycloak_results.csv`, csv);
writeFileSync(`${dir}/keycloak_summary.txt`, summary);
console.log(summary);
