import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildRequest, decideVerdict, formatPlan, formatResults, planReplay, redactHeaders, replayCandidates, replayLeads, runReplay, FetchLike, PlanItem } from '../src/engine/ReplayEngine';

const APP = 'app.initech.com';
const OID_A = '507f1f77bcf86cd799439011';
const OID_B = '507f1f77bcf86cd799439022';
const SESSION_A = 'Cookie: session=AAA_account_a_secret_token_1234567890';

const entry = (method: string, url: string, status: number, body = '', extraHeaders: [string, string][] = []) => ({
  request: { method, url, headers: [['Cookie', 'session=AAA_account_a_secret_token_1234567890'], ['Accept', 'application/json'], ...extraHeaders].map(([name, value]) => ({ name, value })) },
  response: { status, content: { text: body } }
});

const HAR = { log: { entries: [
  entry('GET', `https://${APP}/api/invoices/${OID_A}`, 200, JSON.stringify({ id: OID_A, amount: 500 })),
  entry('GET', `https://${APP}/api/invoices/${OID_A}/pdf`, 200, 'PDF...'),
  entry('DELETE', `https://${APP}/api/invoices/${OID_A}`, 200, ''),           // a write
  entry('GET', `https://${APP}/api/me`, 200, '{}'),                            // no object id → not a candidate
  entry('GET', `https://${APP}/api/attachments?ownerId=${OID_A}&token=sek_123456789012`, 200, '[]'), // query id, token ignored
  entry('GET', `https://evil-tracker.com/api/orders/${OID_A}`, 200, '')        // out of scope
] } };

const PROGRAM = { scope: ['*.initech.com'], outOfScope: ['support.initech.com'] };

test('replayCandidates: id-bearing requests kept with A\'s real ids; non-id requests dropped; one per route', () => {
  const cands = replayCandidates(HAR);
  const paths = cands.map((c) => `${c.method} ${c.path}`);
  assert.ok(paths.includes('GET /api/invoices/:id'));
  assert.ok(paths.includes('GET /api/invoices/:id/pdf'));
  assert.ok(paths.includes('DELETE /api/invoices/:id'));
  assert.ok(paths.includes('GET /api/attachments?ownerId'));
  assert.ok(paths.includes('GET /api/orders/:id'), 'out-of-scope kept as a candidate; the scope gate drops it at plan time');
  assert.ok(!paths.some((p) => p.endsWith('/api/me')), 'no object id → not a candidate');
  const inv = cands.find((c) => c.path === '/api/invoices/:id' && c.method === 'GET')!;
  assert.deepEqual(inv.objectIds, [OID_A]);
  assert.match(inv.url, new RegExp(OID_A));
});

test('planReplay: only GET in-scope is sent; writes and out-of-scope are planned-skipped (fail closed)', () => {
  const plan = planReplay(replayCandidates(HAR), PROGRAM);
  const get = (p: string, m = 'GET') => plan.find((x) => x.candidate.path === p && x.candidate.method === m)!;
  assert.equal(get('/api/invoices/:id').send, true);
  assert.equal(get('/api/invoices/:id').scope, 'in');
  assert.equal(get('/api/invoices/:id', 'DELETE').send, false, 'writes are not sent in v1');
  assert.match(get('/api/invoices/:id', 'DELETE').skipReason!, /changes state|read-only/);
  assert.equal(get('/api/orders/:id').send, false);
  assert.equal(get('/api/orders/:id').scope, 'unlisted');
  // A host explicitly out of scope is 'out', still never sent.
  const oos = planReplay(replayCandidates(HAR), { scope: ['*'], outOfScope: ['evil-tracker.com'] }).find((x) => x.candidate.host === 'evil-tracker.com')!;
  assert.equal(oos.send, false);
});

test('buildRequest: A\'s session/CSRF headers stripped, B\'s session applied, required headers win', () => {
  const c = replayCandidates(HAR).find((x) => x.path === '/api/invoices/:id' && x.method === 'GET')!;
  const req = buildRequest(c, 'Cookie: session=BBB_account_b', { 'X-Bounty-Username': 'hunter1', 'Accept': 'application/json' });
  assert.equal(req.headers['Cookie'], 'session=BBB_account_b', 'A\'s cookie replaced with B\'s');
  assert.equal(req.headers['X-Bounty-Username'], 'hunter1');
  assert.ok(!Object.values(req.headers).some((v) => v.includes('AAA_account_a')), 'none of A\'s session survives');
  // no-session variant carries no cookie at all
  const na = buildRequest(c, null, {});
  assert.ok(!('Cookie' in na.headers));
});

test('decideVerdict: NO_AUTH, BLOCKED, IDOR (id echoed), ACCESSIBLE (no echo), ERROR — code decides from responses', () => {
  const c = { method: 'GET', url: 'u', host: APP, path: '/api/invoices/:id', objectIds: [OID_A], headers: [], originalStatus: 200 };
  assert.equal(decideVerdict(c, 403, '', 403).verdict, 'BLOCKED');
  assert.equal(decideVerdict(c, 200, JSON.stringify({ id: OID_A, amount: 500 }), 403).verdict, 'IDOR');
  assert.equal(decideVerdict(c, 200, JSON.stringify({ id: OID_B }), 403).verdict, 'ACCESSIBLE', '2xx but A\'s id not echoed → verify');
  assert.equal(decideVerdict(c, 200, 'anything', 200).verdict, 'NO_AUTH', 'unauth 2xx beats everything');
  assert.equal(decideVerdict(c, 500, '', 403).verdict, 'ERROR');
});

const fakeFetch = (byUrlAndAuth: (url: string, hasB: boolean, noAuth: boolean) => { status: number; body: string }): { fn: FetchLike; calls: { url: string; headers: Record<string, string> }[] } => {
  const calls: { url: string; headers: Record<string, string> }[] = [];
  const fn: FetchLike = async (url, init) => {
    calls.push({ url, headers: init.headers });
    const hasB = String(init.headers['Cookie'] ?? '').includes('BBB');
    const noAuth = !('Cookie' in init.headers);
    const { status, body } = byUrlAndAuth(url, hasB, noAuth);
    return { status, text: async () => body };
  };
  return { fn, calls };
};

test('runReplay: sends only planned items as B then no-session; paces; catches errors; never leaks the session', async () => {
  const plan = planReplay(replayCandidates(HAR), PROGRAM).filter((p) => p.candidate.host === APP);
  const waits: number[] = [];
  // B can read A's invoice (IDOR); the pdf is blocked; attachments reachable with no session (NO_AUTH).
  const { fn, calls } = fakeFetch((url, hasB, noAuth) => {
    if (url.includes('/pdf')) return { status: 403, body: '' };
    if (url.includes('/attachments')) return { status: 200, body: '[]' };
    if (url.includes(`/invoices/${OID_A}`)) return noAuth ? { status: 401, body: '' } : { status: 200, body: JSON.stringify({ id: OID_A, amount: 500 }) };
    return { status: 404, body: '' };
  });
  const results = await runReplay(plan, { fetchFn: fn, sleep: async (ms) => { waits.push(ms); }, session: 'Cookie: session=BBB_account_b', required: { 'X-Bounty-Username': 'hunter1' }, rate: { requests: 45, perSeconds: 60 } });
  const v = (p: string) => results.find((r) => r.candidate.path === p)!.verdict;
  assert.equal(v('/api/invoices/:id'), 'IDOR');
  assert.equal(v('/api/invoices/:id/pdf'), 'BLOCKED');
  assert.equal(v('/api/attachments?ownerId'), 'NO_AUTH');
  assert.ok(waits.length > 0 && waits.every((w) => w > 0), 'paced between sends');
  assert.ok(calls.every((c) => c.headers['X-Bounty-Username'] === 'hunter1'), 'required header on every request');
  const dump = JSON.stringify(results) + formatResults(results);
  assert.ok(!dump.includes('BBB_account_b') && !dump.includes('AAA_account_a'), 'no session value in results or output');
});

test('runReplay: an out-of-scope or write item is SKIPPED and never fetched', async () => {
  const plan = planReplay(replayCandidates(HAR), PROGRAM);
  const { fn, calls } = fakeFetch(() => ({ status: 200, body: '' }));
  const results = await runReplay(plan, { fetchFn: fn, sleep: async () => {}, session: 'Cookie: x=y', required: {} });
  assert.equal(results.find((r) => r.candidate.path === '/api/orders/:id')!.verdict, 'SKIPPED');
  assert.equal(results.find((r) => r.candidate.method === 'DELETE')!.verdict, 'SKIPPED');
  assert.ok(!calls.some((c) => c.url.includes('evil-tracker')), 'out-of-scope host is never requested');
  assert.ok(!calls.some((c) => c.url.includes('DELETE') || c.headers === undefined));
});

test('redact + format: session values masked; plan sends nothing; nothing ever says "safe"', () => {
  assert.match(redactHeaders([['Cookie', 'session=secretvalue1234567890'], ['Accept', 'application/json']]), /Cookie: <redacted>; Accept: application\/json/);
  assert.match(redactHeaders({ Authorization: 'Bearer sk_live_abcdef1234567890' }), /Authorization: <redacted>/);
  const plan = planReplay(replayCandidates(HAR), PROGRAM);
  const planText = formatPlan(plan, 'initech');
  assert.match(planText, /NOTHING is sent in plan mode/);
  assert.match(planText, /→ SEND  GET {4}app\.initech\.com\/api\/invoices\/:id/);
  assert.match(planText, /Only test accounts you own/);
  assert.ok(!planText.includes('AAA_account_a'), 'no captured session in the plan');
  assert.doesNotMatch(planText, /\bsafe\b/i);
  assert.doesNotMatch(formatResults([]), /\bsafe\b/i);
});

test('v2 decideVerdict: 2xx with no id echo but a body matching A\'s is IDOR (same object); a different body is ACCESSIBLE', () => {
  const aBody = JSON.stringify({ id: 'x', owner: 'alice', amount: 500, iban: 'GB33BUKB20201555555555', ref: 'INV-2026-0098' });
  const c = { method: 'GET', url: 'u', host: APP, path: '/api/invoices/:id', objectIds: ['opaqueid99'], headers: [], originalStatus: 200, originalBody: aBody } as any;
  assert.equal(decideVerdict(c, 200, aBody, 403).verdict, 'IDOR', 'B got the same object back');
  assert.equal(decideVerdict(c, 200, JSON.stringify({ id: 'y', owner: 'bob', amount: 10, iban: 'GB00AAAA00000000000000', ref: 'INV-2026-5555' }), 403).verdict, 'ACCESSIBLE', 'B got a different object (its own)');
});

test('v2 runReplay: a 429 is backed off and retried once, then the second status decides', async () => {
  const plan = planReplay(replayCandidates(HAR), PROGRAM).filter((p) => p.candidate.path === '/api/invoices/:id');
  let invoiceCalls = 0; const waits: number[] = [];
  const fn: FetchLike = async (url, init) => {
    const hasB = String(init.headers['Cookie'] ?? '').includes('BBB');
    if (url.includes('/invoices/') && hasB) { invoiceCalls++; return invoiceCalls === 1 ? { status: 429, text: async () => '' } : { status: 200, text: async () => JSON.stringify({ id: OID_A }) }; }
    return { status: 403, text: async () => '' };
  };
  const results = await runReplay(plan, { fetchFn: fn, sleep: async (ms) => { waits.push(ms); }, session: 'Cookie: session=BBB_account_b', required: {}, rate: { requests: 45, perSeconds: 60 } });
  assert.equal(results[0]!.verdict, 'IDOR', 'after the 429 retry, the 200 decides');
  assert.ok(invoiceCalls === 2, 'the B request was retried once');
});

test('v2 runReplay: --step approval — a declined request is SKIPPED and never fetched', async () => {
  const plan = planReplay(replayCandidates(HAR), PROGRAM).filter((p) => p.candidate.host === APP && p.candidate.method === 'GET');
  const { fn, calls } = fakeFetch(() => ({ status: 200, body: JSON.stringify({ id: OID_A }) }));
  // approve only the first sendable request
  let seen = 0;
  const results = await runReplay(plan, { fetchFn: fn, sleep: async () => {}, session: 'Cookie: session=BBB', required: {}, approve: async () => (seen++ === 0) });
  const declined = results.filter((r) => r.verdict === 'SKIPPED' && r.detail.includes('declined'));
  assert.ok(declined.length >= 1, 'at least one request was declined');
  // the declined candidate was never fetched
  for (const d of declined) assert.ok(!calls.some((c) => c.url.includes(d.candidate.objectIds[0] ?? 'zz') && c.url.includes(d.candidate.path.split('/').pop() ?? 'zz')));
});

test('v2 replayLeads: IDOR/NO_AUTH become authz-keyed findings (trusted:false — needs a human), BLOCKED/ACCESSIBLE do not', () => {
  const mk = (path: string, verdict: string) => ({ candidate: { method: 'GET', host: APP, path, objectIds: ['x'], headers: [], url: 'u', originalStatus: 200 }, verdict, detail: 'd' } as any);
  const leads = replayLeads([mk('/api/invoices/:id', 'IDOR'), mk('/api/attachments', 'NO_AUTH'), mk('/api/x/:id', 'BLOCKED'), mk('/api/y/:id', 'ACCESSIBLE')]);
  assert.deepEqual(leads.map((l) => l.route!.path).sort(), ['/api/attachments', '/api/invoices/:id']);
  assert.equal(leads[0]!.origin, 'authz');
  assert.ok(leads.every((l) => l.trusted === false), 'a replay hit is a lead, not proof');
  assert.match(leads.find((l) => l.route!.path === '/api/invoices/:id')!.key, /^authz GET \/api\/invoices\/:id$/);
  assert.match(leads.find((l) => l.route!.path === '/api/attachments')!.reason, /NO_AUTH: replay/);
});

test('v2 planReplay --writes: writes become sendable (in-scope), still one representative per route', () => {
  const plan = planReplay(replayCandidates(HAR), PROGRAM, { writes: true });
  const del = plan.find((p) => p.candidate.method === 'DELETE' && p.candidate.host === APP)!;
  assert.equal(del.send, true, 'with --writes, the in-scope DELETE is sendable');
  assert.equal(planReplay(replayCandidates(HAR), PROGRAM, { writes: true }).find((p) => p.candidate.host === 'evil-tracker.com')!.send, false, 'out of scope still never sent');
});

test('replayCandidates: Next.js page navigations (?_rsc) and static assets are not candidates — only real API routes', () => {
  const rsc = [{ name: 'RSC', value: '1' }];
  const har = { log: { entries: [
    { request: { method: 'GET', url: `https://${APP}/app/updates/${OID_A}?_rsc=1a2b3c`, headers: rsc.map((h) => ({ ...h })) }, response: { status: 200, content: { mimeType: 'text/x-component', text: '' } } },
    { request: { method: 'GET', url: `https://${APP}/app/settings?_rsc=9z8y7x`, headers: [] }, response: { status: 200, content: { text: '' } } },
    { request: { method: 'GET', url: `https://${APP}/_next/static/chunks/app.js`, headers: [] }, response: { status: 200, content: { mimeType: 'application/javascript' } } },
    { request: { method: 'GET', url: `https://${APP}/api/posts/${OID_A}`, headers: [] }, response: { status: 200, content: { text: JSON.stringify({ id: OID_A }) } } }
  ] } };
  const cands = replayCandidates(har);
  assert.deepEqual(cands.map((c) => `${c.method} ${c.path}`), ['GET /api/posts/:id'], 'RSC navigations, the ?_rsc token, and the chunk are all dropped');
});
