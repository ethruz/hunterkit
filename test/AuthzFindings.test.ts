import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { FindingsStore, formatFinding, formatList, formatSaveSummary } from '../src/engine/FindingsStore';
import { authzLeads, AuthzResult } from '../src/engine/AuthzReviewer';
import { RouteChecks, SiblingGap, siblingLeads } from '../src/engine/SiblingRoutes';
import { buildDraftInput } from '../src/engine/DraftExport';
import { Route } from '../src/engine/RouteMap';

const dirs: string[] = [];
after(async () => { for (const d of dirs) await fs.rm(d, { recursive: true, force: true }); });
async function store(clock: () => Date = () => new Date('2026-11-20T12:00:00Z')) {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-authz-findings-'));
  dirs.push(d);
  return { s: new FindingsStore(d, clock), dir: d };
}

const ROOT = '/work/acme-tasks';
const res = (verdict: AuthzResult['verdict'], p = '/api/tasks/:id/links', extra: Partial<AuthzResult> = {}): AuthzResult => ({
  file: 'server/src/routes/tasks.js',
  route: { method: 'POST', path: p, auth: { kind: 'elsewhere', evidence: 'server/src/app.js:55 requireUser' }, inputs: ['body.linkId'] },
  span: { start: 155, end: 159, cut: false },
  verdict,
  reason: verdict === 'CHECKED' ? 'ownership check at line 156 runs before the first operation (line 157)' : 'the check at line 156 ties only a parent (membership), not the object used at line 157',
  operations: [{ line: 157, code: 'task.links.push(req.body)', action: 'write' }],
  checks: [{ line: 156, code: 'assertProjectAccess(req.user, task.projectId)', kind: 'membership', scope: 'parent', clientValue: false }],
  unseen: [], ungrounded: 0, model: 'deepseek', trusted: true, ...extra
});

test('/authz → findings: only NO_AUTH / NO_OWNERSHIP_CHECK become leads, with the route, the operation and the checks', async () => {
  const { s } = await store();
  const { leads, reviewed } = authzLeads([res('NO_OWNERSHIP_CHECK'), res('CHECKED', '/api/tasks/:id/move'), res('ROLE_ONLY', '/api/achievements/:id'), res('ERROR', '/api/x/:id')]);
  assert.equal(leads.length, 1);
  assert.equal(reviewed.length, 3, 'errors are not counted as reviewed');
  const sum = await s.saveRouteLeads(ROOT, leads, reviewed);
  assert.equal(sum.created.length, 1);
  const f = sum.created[0]!;
  assert.equal(f.status, 'lead');
  assert.equal(f.origin, 'authz');
  assert.equal(f.verdict, 'NO_OWNERSHIP_CHECK');
  assert.deepEqual(f.route, { method: 'POST', path: '/api/tasks/:id/links' });
  assert.equal(f.line, 157);
  assert.equal(f.input, 'the caller-chosen object (path :id; body.linkId)');
  assert.equal(f.sink, 'the write at line 157: task.links.push(req.body)');
  assert.deepEqual(f.checks, ['line 156: membership (parent) assertProjectAccess(req.user, task.projectId)']);
  assert.match(formatSaveSummary(sum, '/f'), /\+ [0-9a-f]{12} {2}POST \/api\/tasks\/:id\/links {2}server\/src\/routes\/tasks\.js:157 {2}\[\/authz NO_OWNERSHIP_CHECK\]/);
});

test('/authz → findings: same route next run is the same finding (seen 2, status kept); a run that does not flag it lists it as cleared, never moves it', async () => {
  let t = 0;
  const { s } = await store(() => new Date(Date.UTC(2026, 10, 20, 12, t++)));
  const first = authzLeads([res('NO_OWNERSHIP_CHECK')]);
  const id = (await s.saveRouteLeads(ROOT, first.leads, first.reviewed)).created[0]!.id;
  await s.setStatus(id, 'triaged');
  // The handler moved (different line), same route: same finding.
  const again = authzLeads([res('NO_OWNERSHIP_CHECK', '/api/tasks/:id/links', { operations: [{ line: 170, code: 'task.links.push(req.body)', action: 'write' }] })]);
  const second = await s.saveRouteLeads(ROOT, again.leads, again.reviewed);
  assert.equal(second.updated[0]!.id, id);
  assert.equal(second.updated[0]!.seen, 2);
  assert.equal(second.updated[0]!.status, 'triaged');
  assert.equal(second.updated[0]!.line, 170);
  // Model verdicts vary: a CHECKED run reports it as cleared and leaves it alone.
  const third = authzLeads([res('CHECKED')]);
  const sum = await s.saveRouteLeads(ROOT, third.leads, third.reviewed);
  assert.deepEqual(sum.cleared!.map((f) => f.id), [id]);
  assert.equal((await s.get(id))!.status, 'triaged');
  assert.match(formatSaveSummary(sum, '/f'), /~ [0-9a-f]{12} .* not flagged this run; status unchanged/);
});

test('/siblings → findings: only an access gap on a route with no access check is saved; a logic gap (issue convert) is not', async () => {
  const { s } = await store();
  const links: Route = { method: 'POST', path: '/api/tasks/:id/links', file: 'server/src/routes/tasks.js', line: 155, framework: 'Express-style', params: ['id'], auth: { kind: 'route', evidence: '' } };
  const convert: Route = { method: 'POST', path: '/api/issues/:id/convert', file: 'server/src/routes/issues.js', line: 69, framework: 'Express-style', params: ['id'], auth: { kind: 'route', evidence: '' } };
  const checks: RouteChecks[] = [
    { route: links, tokens: [], located: true, followed: [] },                     // no access check of its own
    { route: convert, tokens: ['assertProjectAccess'], located: true, followed: [] } // checks access another way
  ];
  const gaps: SiblingGap[] = [
    { route: links, missing: 'assertProjectAccess', have: 4, of: 5, resource: '/api/tasks/:id', kind: 'write', category: 'access', routeHasAccess: false },
    { route: convert, missing: 'assertNotOwnTicket', have: 3, of: 4, resource: '/api/issues/:id', kind: 'write', category: 'logic', routeHasAccess: true }
  ];
  const { leads, reviewed } = siblingLeads(checks, gaps);
  assert.equal(leads.length, 1, 'the logic gap on a route that already checks access is not a lead');
  const sum = await s.saveRouteLeads(ROOT, leads, reviewed);
  const f = sum.created[0]!;
  assert.equal(f.origin, 'route-siblings');
  assert.equal(f.trusted, true);
  assert.equal(f.route!.path, '/api/tasks/:id/links');
  assert.match(f.reason, /no access check: 4 of 5 sibling writes on \/api\/tasks\/:id make assertProjectAccess, this one has none/);
  assert.match(formatFinding(f), /origin {2}: \/siblings — skips a check most routes on the same resource make \(names, not proof\)/);
  assert.doesNotMatch(formatFinding(f), /2nd {5}:|reach {3}:/, 'data-flow fields that do not apply are not shown');
});

test('export: authorization leads are drafted as IDOR or broken access control (names the drafter maps to CWE-639 / CWE-284), never from code words', async () => {
  const { s } = await store();
  const a = authzLeads([res('NO_OWNERSHIP_CHECK', '/api/redirect/:id')]);
  const n = authzLeads([res('NO_AUTH', '/api/public/media/:id')]);
  const sum = await s.saveRouteLeads(ROOT, [...a.leads, ...n.leads]);
  for (const f of sum.created) await s.setStatus(f.id, 'triaged'), await s.setStatus(f.id, 'confirmed', 'two-account test: user B read user A\'s object (200)');
  const [owner, open] = await Promise.all(sum.created.map((f) => s.get(f.id)));
  const d1 = buildDraftInput(owner!);
  assert.equal(d1.vuln_type, 'IDOR');
  assert.match(d1.asset ?? '', /^POST \/api\/redirect\/:id — server\/src\/routes\/tasks\.js:157/);
  assert.match(d1.summary ?? '', /the caller-chosen object \(path :id; body\.linkId\) reaches the write at line 157/);
  assert.equal(buildDraftInput(open!).vuln_type, 'Broken access control');
  assert.deepEqual(d1.steps, [], 'steps always come from the hunter');
});
