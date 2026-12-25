// Creates two realms on a scratch Keycloak server for the end-to-end study: "tpcc" with default
// behavior and "tpcc-strict" with the policy that allows only narrowing (as in keycloak/evaluate.mjs).
//   KC_URL=... KC_ADMIN_PASSWORD=... KC_CLIENT_SECRET=... node e2e/setup_keycloak.mjs results/e2e/scopes.txt
import { readFileSync } from 'node:fs';

const base = process.env.KC_URL ?? 'http://127.0.0.1:8180';
const secret = process.env.KC_CLIENT_SECRET;
const scopes = readFileSync(process.argv[2], 'utf8').trim().split('\n');
let admin = { token: '', at: 0 };
async function api(method, path, body, ok = true) {
  if (Date.now() - admin.at > 30000) {
    const r = await fetch(`${base}/realms/master/protocol/openid-connect/token`, { method: 'POST',
      body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: process.env.KC_ADMIN_USER ?? 'admin', password: process.env.KC_ADMIN_PASSWORD }) });
    if (!r.ok) throw new Error(`admin login ${r.status}`);
    admin = { token: (await r.json()).access_token, at: Date.now() };
  }
  const r = await fetch(`${base}/admin${path}`, { method, headers: { authorization: `Bearer ${admin.token}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  if (ok && !r.ok) throw new Error(`${method} ${path}: ${r.status} ${await r.text()}`);
}
for (const realm of ['tpcc', 'tpcc-strict']) {
  const at = `/realms/${realm}`;
  await api('DELETE', at, undefined, false);
  await api('POST', '/realms', { realm, enabled: true, sslRequired: 'none', accessTokenLifespan: 7200 });
  for (const name of scopes) await api('POST', `${at}/client-scopes`, { name, protocol: 'openid-connect', attributes: { 'include.in.token.scope': 'true' } });
  for (const clientId of ['planner', 'coordinator']) {
    await api('POST', `${at}/clients`, { clientId, enabled: true, publicClient: false, secret, directAccessGrantsEnabled: clientId === 'planner',
      standardFlowEnabled: false, optionalClientScopes: scopes, attributes: { 'standard.token.exchange.enabled': String(clientId === 'coordinator') },
      protocolMappers: clientId === 'planner' ? [{ name: 'to-coordinator', protocol: 'openid-connect', protocolMapper: 'oidc-audience-mapper',
        config: { 'included.client.audience': 'coordinator', 'access.token.claim': 'true' } }] : [] });
  }
  for (const username of ['terminal', 'supervisor']) await api('POST', `${at}/users`, { username, enabled: true, email: `${username}@example.com`, emailVerified: true,
    firstName: 'A', lastName: 'B', credentials: [{ type: 'password', value: secret, temporary: false }] });
  if (realm === 'tpcc-strict') {
    await api('PUT', `${at}/client-policies/profiles`, { profiles: [{ name: 'narrow-only', executors: [{ executor: 'downscope-assertion-grant-enforcer', configuration: {} }] }] });
    await api('PUT', `${at}/client-policies/policies`, { policies: [{ name: 'narrow-only', enabled: true, conditions: [{ condition: 'any-client', configuration: {} }], profiles: ['narrow-only'] }] });
  }
}
console.log(`${scopes.length} scopes, 2 realms`);
