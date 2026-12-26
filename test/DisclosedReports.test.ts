import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { checkDisclosed, findingWords, formatDisclosed, HEXBRAIN_URL, labelDisclosed } from '../src/engine/DisclosedReports';
import { matchAdvisories } from '../src/engine/AdvisoryCheck';
import { FindingsStore, formatFinding, formatList } from '../src/engine/FindingsStore';
import { authzLeads } from '../src/engine/AuthzReviewer';
import { buildDraftInput, findingTopics } from '../src/engine/DraftExport';

const KEY = 'hb_test_key_123';
const ROUTE_FINDING = { file: 'server/src/routes/issues.js', routePath: '/api/issues/:id/convert', topics: ['access' as const] };
type Call = { url: string; init: { method: string; headers: Record<string, string>; body: string } };
const ok = (body: unknown, calls: Call[]) => async (url: string, init: any) => {
  calls.push({ url, init });
  return { ok: true, status: 200, headers: { get: () => null }, json: async () => body };
};

test('disclosed: the key goes in the Authorization header only; program and class in the body, never the URL', async () => {
  const calls: Call[] = [];
  const r = await checkDisclosed(ROUTE_FINDING, { program: 'Globex', key: KEY, fetchFn: ok({ reports: [] }, calls) });
  assert.equal(r.status, 'checked');
  assert.equal(calls.length, 2, 'access control searches two HexBrain classes');
  for (const c of calls) {
    assert.equal(c.url, HEXBRAIN_URL);
    assert.equal(c.init.method, 'POST');
    assert.equal(c.init.headers.Authorization, `Bearer ${KEY}`);
    assert.ok(!c.url.includes(KEY) && !c.init.body.includes(KEY));
    assert.equal(JSON.parse(c.init.body).program, 'Globex');
  }
  assert.deepEqual(calls.map((c) => JSON.parse(c.init.body).topic), ['Insecure Direct Object Reference', 'Access Control']);
  assert.match(r.note, /no disclosed .* reports on Globex — only public reports are searched; it does not rule out private or undisclosed ones/);
  assert.ok(!formatDisclosed(r).join('\n').includes(KEY));
});

test('disclosed: titles that name the feature are "similar", the rest "same class"; duplicates across classes counted once', async () => {
  const calls: Call[] = [];
  const reports = [
    { id: 1001, title: 'IDOR allows converting any issue into a task', bounty: 500, url: 'https://hackerone.com/reports/1001' },
    { id: 1002, title: 'Access control bypass on billing export' },
    { id: 'x', title: 'malformed id is dropped' }
  ];
  const r = await checkDisclosed(ROUTE_FINDING, { program: 'Acme', key: KEY, fetchFn: ok({ reports }, calls) });
  assert.equal(r.total, 2);
  assert.deepEqual(r.matches.map((m) => [m.id, m.label, m.shared]), [['1001', 'similar', ['convert', 'issue']], ['1002', 'same-class', []]]);
  assert.match(r.note, /1 disclosed report\(s\) on Acme in this class name this feature/);
  assert.match(formatDisclosed(r).join('\n'), /SIMILAR: #1001 IDOR allows converting any issue into a task \(\$500\) {2}\[shares: convert, issue\]/);
});

test('disclosed: never "no reports" when it could not look — no key, no program, HTTP errors, 429, odd answers', async () => {
  assert.match((await checkDisclosed(ROUTE_FINDING, { program: 'X' })).note, /NOT checked — no HEXBRAIN_API_KEY/);
  assert.match((await checkDisclosed(ROUTE_FINDING, { key: KEY })).note, /NOT checked — no --program/);
  const status = (code: number, retry?: string) => async () => ({ ok: false, status: code, headers: { get: (h: string) => (h === 'retry-after' ? retry ?? null : null) }, json: async () => ({}) });
  assert.match((await checkDisclosed(ROUTE_FINDING, { program: 'X', key: KEY, fetchFn: status(401) })).note, /HTTP 401 \(key missing or revoked\)/);
  assert.match((await checkDisclosed(ROUTE_FINDING, { program: 'X', key: KEY, fetchFn: status(429, '120') })).note, /HTTP 429 \(rate limit — 200 calls a day; retry in 120s\)/);
  const thrower = async () => { throw new Error('getaddrinfo ENOTFOUND'); };
  assert.equal((await checkDisclosed(ROUTE_FINDING, { program: 'X', key: KEY, fetchFn: thrower })).status, 'not-checked');
  assert.match((await checkDisclosed(ROUTE_FINDING, { program: 'X', key: KEY, fetchFn: ok({ message: 'hi' }, []) })).note, /unexpected response/);
  assert.match((await checkDisclosed({ ...ROUTE_FINDING, topics: [] }, { program: 'X', key: KEY })).note, /could not tell what kind of bug/);
});

test('feature words: route path words count (params and "api" do not); labels are code-only', () => {
  assert.deepEqual(findingWords({ file: 'server/src/routes/issues.js', routePath: '/api/issues/:id/convert' }).sort(), ['convert', 'issue']);
  assert.deepEqual(labelDisclosed(['upload'], [{ id: '1', title: 'Unrestricted file uploads', url: 'https://hackerone.com/reports/1' }]).map((m) => m.label), ['similar']);
});

test('GitHub advisories now match access-control findings by CWE (CWE-639 / CWE-862 …), not only data-flow kinds', () => {
  const adv = [
    { ghsa: 'GHSA-aaaa-bbbb-cccc', summary: 'Missing authorization when converting issues', description: '', severity: 'high', cwes: ['CWE-862'], url: 'u1' },
    { ghsa: 'GHSA-dddd-eeee-ffff', summary: 'XSS in comments', description: '', severity: 'medium', cwes: ['CWE-79'], url: 'u2' }
  ];
  const m = matchAdvisories({ file: 'server/src/routes/issues.js', code: 'siblings POST /api/issues/:id/convert', sink: '', reason: '', fn: 'convert', topics: ['access'] }, adv);
  assert.deepEqual(m.map((x) => [x.ghsa, x.label]), [['GHSA-aaaa-bbbb-cccc', 'likely-duplicate']]);
});

const dirs: string[] = [];
after(async () => { for (const d of dirs) await fs.rm(d, { recursive: true, force: true }); });

test('stored on the finding, flagged in the list, and similar titles go to the drafter as "read before claiming new"', async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-disclosed-'));
  dirs.push(d);
  const s = new FindingsStore(d);
  const { leads } = authzLeads([{
    file: 'server/src/routes/issues.js', route: { method: 'POST', path: '/api/issues/:id/convert', auth: { kind: 'elsewhere' } }, span: { start: 69, end: 75, cut: false },
    verdict: 'NO_OWNERSHIP_CHECK', reason: 'r', operations: [{ line: 70, code: 'issue.convert()', action: 'write' }], checks: [], unseen: [], ungrounded: 0, trusted: true
  }]);
  const f = (await s.saveRouteLeads('/w', leads)).created[0]!;
  const r = await checkDisclosed(ROUTE_FINDING, { program: 'Acme', key: KEY, fetchFn: ok({ reports: [{ id: 7, title: 'Convert issue IDOR' }] }, []) });
  await s.setDisclosed(f.id, r);
  const got = (await s.get(f.id))!;
  assert.match(formatList([got], []), /⚠ similar disclosed report/);
  assert.match(formatFinding(got), /disclosed: 1 disclosed report\(s\) on Acme/);
  await s.setStatus(f.id, 'triaged');
  await s.setStatus(f.id, 'confirmed', 'two accounts: B converted A\'s issue (200)');
  const draft = buildDraftInput((await s.get(f.id))!);
  assert.match(draft.notes ?? '', /disclosed HackerOne reports on Acme in this class that name this feature \(titles only — read each before claiming this is new\):\n- #7: Convert issue IDOR \(https:\/\/hackerone\.com\/reports\/7\)/);
});

test('/advisories topics come from the flagged code, not sibling files (an SSRF lead was also searched as Open Redirect)', async () => {
  const lead = {
    origin: 'model' as const,
    code: 'const res = await fetch(url, { dispatcher });',
    sink: 'fetch(url) in prefetchImage',
    reason: 'the URL from the request body reaches fetch; the private-address check misses 0.0.0.0',
    // urlGuard.js, the unused sibling, also blocks redirects — its topics describe that file.
    siblings: { topics: ['ssrf', 'redirect'] } as any
  };
  assert.deepEqual(findingTopics(lead), ['ssrf']);
  const calls: Call[] = [];
  await checkDisclosed({ file: 'core/media/image.js', topics: findingTopics(lead) }, { program: 'Globex', key: KEY, fetchFn: ok({ reports: [] }, calls) });
  assert.deepEqual(calls.map((c) => JSON.parse(c.init.body).topic), ['Server-Side Request Forgery']);
  // Fallbacks, in order: the reason, then sibling topics; route findings are access control by origin.
  assert.deepEqual(findingTopics({ ...lead, code: 'x = y', sink: '' }), ['ssrf']);
  assert.deepEqual(findingTopics({ ...lead, code: 'x = y', sink: '', reason: 'unclear' }), ['ssrf', 'redirect']);
  assert.deepEqual(findingTopics({ ...lead, origin: 'route-siblings' as any }), ['access']);
});
