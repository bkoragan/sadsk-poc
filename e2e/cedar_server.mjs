// Cedar engine behind the gateway: one JSON authorization request per input line, "allow" or "deny" per output line.
import { createInterface } from 'node:readline';
import { isAuthorized } from '@cedar-policy/cedar-wasm/nodejs';

for await (const line of createInterface({ input: process.stdin })) {
  const q = JSON.parse(line);
  const r = isAuthorized({
    principal: { type: 'Agent', id: q.agent }, action: { type: 'Action', id: q.action }, resource: { type: 'Table', id: q.table },
    context: { tenant: q.tenant, segment: q.segment }, policies: { staticPolicies: q.policy }, entities: [],
  });
  process.stdout.write((r.type === 'success' ? r.response.decision : 'error') + '\n');
}
