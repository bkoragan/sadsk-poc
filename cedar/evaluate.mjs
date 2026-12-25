// Evaluates every policy in results/cedar_policies.jsonl with the Cedar engine over a finite
// request universe. A request for a column is authorized if the engine allows it on that Column or
// on the whole Table. Output: one line per policy, "agent|tenant|segment|column|action" items.
import { readFileSync, writeFileSync } from 'node:fs';
import { isAuthorized, checkParsePolicySet, getCedarVersion } from '@cedar-policy/cedar-wasm/nodejs';

const dir = process.argv[2] ?? 'results';
const agents = ['agent-a', 'agent-b', 'agent-c', 'agent-d', 'agent-z', 'agent-0', 'forbid-unless-bot', '(other)'];
const tenants = ['tenant-a', 'tenant-b', 'tenant-c'];
const segments = ['segment-a', 'segment-b'];
const columns = ['id', 'name', 'email', 'ssn'];
const actions = ['read', 'write', 'delete'];

const lines = readFileSync(`${dir}/cedar_policies.jsonl`, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
let requests = 0;
const out = lines.map((policy) => {
  if (checkParsePolicySet({ staticPolicies: policy }).type !== 'success') return 'ERROR';
  const allowed = [];
  for (const a of agents) for (const t of tenants) for (const s of segments) for (const act of actions) {
    const ask = (type, id) => {
      requests++;
      const r = isAuthorized({
        principal: { type: 'Agent', id: a }, action: { type: 'Action', id: act }, resource: { type, id },
        context: { tenant: t, segment: s }, policies: { staticPolicies: policy }, entities: [],
      });
      if (r.type !== 'success') throw new Error(JSON.stringify(r));
      return r.response.decision === 'allow';
    };
    const whole = ask('Table', 'customers');
    for (const c of columns) if (whole || ask('Column', `customers.${c}`)) allowed.push(`${a}|${t}|${s}|${c}|${act}`);
  }
  return allowed.join(' ');
});
writeFileSync(`${dir}/cedar_engine_answers.txt`, out.join('\n') + '\n');
console.log(`Cedar ${getCedarVersion()}: ${lines.length} policies, ${requests} requests, ${out.filter((x) => x === 'ERROR').length} not parsed`);
