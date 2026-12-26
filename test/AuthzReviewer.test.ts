import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import path from 'path';
import { LLMProvider } from '../src/engine/AgentLoop';
import {
  authzCandidates, AuthzReviewer, buildAuthzPrompt, noCandidatesMessage, parseAuthzCommand, reviewRoutes, runPool, sameFileHelpers, decideAuthz, enclosingFunction, formatAuthz, functionSpanAt, locateHandler, Span
} from '../src/engine/AuthzReviewer';
import { mapRoutes, Route } from '../src/engine/RouteMap';
import { evaluateAuthz, loadAuthzExpected, scoreAuthz, scoreAuthzPairs } from '../scripts/eval-authz-lib';
import { parseAuthzArgs } from '../scripts/eval-authz';
import { missingEvals } from './evalFiles';

const NO_AUTHZ = missingEvals('authz');

const EVAL = path.resolve(__dirname, '..', 'evals', 'authz');

// A handler shaped like real Express code: the object is picked by :id, then used.
const HANDLER = [
  "router.patch('/:id', async (req, res) => {",           // 1
  '  const task = await prisma.task.findUnique({ where: { id: req.params.id } });', // 2
  '  if (task.ownerId !== req.user.id) return res.sendStatus(403);', // 3
  '  await prisma.task.update({ where: { id: task.id }, data: req.body });', // 4
  '  res.json(task);',                                    // 5
  '});'                                                    // 6
];
const SPAN: Span = { start: 1, end: 6, cut: false };
const op = (line: number, action = 'write') => ({ line, code: HANDLER[line - 1]!.trim(), action });
const chk = (line: number, kind: string, scope = 'object', client_value = false) => ({ line, code: HANDLER[line - 1]!.trim(), kind, scope, client_value });

test('decideAuthz: an object-level check before the first operation is CHECKED, and names its line', () => {
  const d = decideAuthz({ operations: [op(4)], checks: [chk(3, 'ownership')] }, HANDLER, SPAN);
  assert.equal(d.verdict, 'CHECKED');
  assert.equal(d.decidingCheck?.line, 3);
});

test('decideAuthz: ORDER — the same check after the operation does not protect it (Open WebUI chat-delete pattern)', () => {
  const d = decideAuthz({ operations: [op(2, 'read'), op(4)], checks: [chk(3, 'ownership')] }, HANDLER, SPAN);
  // The read on line 2 is the first operation; the check on 3 comes after it.
  assert.equal(d.verdict, 'NO_OWNERSHIP_CHECK');
  assert.match(d.reason, /runs after the operation at line 2/);
});

test('decideAuthz: a client-sent id, a parent-only check, role only, nothing at all', () => {
  assert.match(decideAuthz({ operations: [op(4)], checks: [chk(3, 'tenant', 'object', true)] }, HANDLER, SPAN).reason, /id the client sent/);
  assert.equal(decideAuthz({ operations: [op(4)], checks: [chk(3, 'membership', 'parent')] }, HANDLER, SPAN).verdict, 'NO_OWNERSHIP_CHECK');
  assert.equal(decideAuthz({ operations: [op(4)], checks: [chk(3, 'role', 'none')] }, HANDLER, SPAN).verdict, 'ROLE_ONLY');
  assert.equal(decideAuthz({ operations: [op(4)], checks: [] }, HANDLER, SPAN, { kind: 'none' }).verdict, 'NO_AUTH');
  // An auth-like hint on the route (requireUser at mount time) means "caller checked, object not tied".
  assert.equal(decideAuthz({ operations: [op(4)], checks: [] }, HANDLER, SPAN, { kind: 'elsewhere', evidence: 'app.js:55 requireUser' }).verdict, 'NO_OWNERSHIP_CHECK');
});

test('decideAuthz: claims that do not match the code are dropped; an unseen helper makes it UNCLEAR, not a lead', () => {
  const fake = decideAuthz({ operations: [op(4)], checks: [{ line: 3, code: 'if (await canEdit(user, task))', kind: 'ownership', scope: 'object' }] }, HANDLER, SPAN);
  assert.equal(fake.ungrounded, 1);
  assert.equal(fake.verdict, 'NO_OWNERSHIP_CHECK');
  const outside = decideAuthz({ operations: [op(4)], checks: [chk(3, 'ownership')] }, HANDLER, { start: 4, end: 6, cut: false });
  assert.equal(outside.ungrounded, 1, 'a check outside the reviewed span is not counted');
  // The old free-form "unseen" list is ignored: only grounded unseen CHECK calls count (see the next test).
  assert.equal(decideAuthz({ operations: [op(4)], checks: [], unseen: ['canEdit'] }, HANDLER, SPAN).verdict, 'NO_OWNERSHIP_CHECK');
  assert.equal(decideAuthz({ operations: [], checks: [] }, HANDLER, SPAN).verdict, 'UNCLEAR');
  assert.equal(decideAuthz(null, HANDLER, SPAN).verdict, 'UNCLEAR');
});

test('spans: the function around every eval anchor contains its guard line (real code, 5 languages)', { skip: NO_AUTHZ }, async () => {
  const expected = await loadAuthzExpected(EVAL);
  for (const [file, e] of Object.entries(expected)) {
    const lines = (await fs.readFile(path.join(EVAL, file), 'utf-8')).split('\n');
    const s = enclosingFunction(lines, e.line, file);
    assert.ok(s, `${file}: no function around ${e.line}`);
    assert.ok(s!.start <= e.line && e.line <= s!.end, `${file}: span ${s!.start}-${s!.end} misses ${e.line}`);
    if (e.check) assert.ok(s!.start <= e.check.line && e.check.line <= s!.end, `${file}: span misses guard ${e.check.line}`);
    assert.ok(s!.end - s!.start < 120, `${file}: span ${s!.start}-${s!.end} is a whole wrapper, not one handler`);
  }
});

test('spans: Python multi-line signature, Ruby def/end, PHP brace on the next line with attributes above', () => {
  const py = ['@router.delete("/{id}")', 'async def f(', '    id: str,', '):', '    x = 1', '    return x', '', 'def g():', '    pass'];
  assert.deepEqual(enclosingFunction(py, 5, 'a.py'), { start: 1, end: 6, cut: false });
  const rb = ['class A', '  def b', '    if x', '      y', '    end', '  end', 'end'];
  assert.deepEqual(enclosingFunction(rb, 4, 'a.rb'), { start: 2, end: 6, cut: false });
  const php = ['class C {', "    #[IsGranted('edit')]", '    public function e(Rate $r)', '    {', '        return $r;', '    }', '}'];
  assert.deepEqual(enclosingFunction(php, 5, 'C.php'), { start: 2, end: 6, cut: false });
  assert.equal(functionSpanAt(['const x = 1;'], 1, 'brace'), null);
});

test('locateHandler: inline callback, named handler in the same file, imported controller method, FastAPI def; Laravel not followed', async () => {
  const files: Record<string, string> = {
    'r.js': [
      "import ctrl from './ctrl.js';",
      "router.get('/a/:id', async (req, res) => {", '  res.json(1);', '});',
      "router.get('/b/:id', requireUser, getB);",
      "router.get('/c/:id', ctrl.show);",
      'async function getB(req, res) {', '  res.json(2);', '}'
    ].join('\n'),
    'ctrl.js': 'export default {\n  async show(req, res) {\n    res.json(3);\n  }\n};',
    'api.py': '@app.get("/items/{item_id}")\nasync def read_item(item_id: int, user=Depends(get_user)):\n    return db.get(item_id)\n'
  };
  const read = async (f: string) => { if (!(f in files)) throw new Error('nf'); return files[f]!; };
  const routes = (await mapRoutes({ files: Object.keys(files), read })).routes;
  const at = async (p: string) => locateHandler(routes.find((r) => r.path === p)!, read);
  assert.deepEqual((await at('/a/:id'))?.span, { start: 2, end: 4, cut: false });
  assert.deepEqual((await at('/b/:id'))?.span, { start: 7, end: 9, cut: false });
  const c = await at('/c/:id');
  assert.equal(c?.file, 'ctrl.js');
  assert.deepEqual(c?.span, { start: 2, end: 4, cut: false });
  assert.deepEqual((await at('/items/{item_id}'))?.span, { start: 1, end: 3, cut: false });
  const laravel: Route = { method: 'GET', path: '/x/{id}', file: 'routes/web.php', line: 1, framework: 'Laravel', params: ['id'], auth: { kind: 'none' } };
  assert.equal(await locateHandler(laravel, async () => "Route::get('/x/{id}', [X::class, 'show']);"), null);
});

const reply = (o: unknown, extra: Record<string, unknown> = {}): LLMProvider => ({ generateCompletion: async () => ({ finalResponse: JSON.stringify(o), model: 'm', isPrimary: true, ...extra }) });

test('reviewSpan: provider failure is ERROR, two refusals are REFUSED, a fallback model is untrusted, prose is UNCLEAR', async () => {
  const text = HANDLER.join('\n');
  const thrower: LLMProvider = { generateCompletion: async () => { throw new Error('503'); } };
  assert.equal((await new AuthzReviewer(thrower).reviewSpan('r.js', text, SPAN)).verdict, 'ERROR');
  let calls = 0;
  const refuser: LLMProvider = { generateCompletion: async () => { calls++; return { finalResponse: "I'm sorry, but I can't help with that.", isPrimary: true }; } };
  assert.equal((await new AuthzReviewer(refuser).reviewSpan('r.js', text, SPAN)).verdict, 'REFUSED');
  assert.equal(calls, 2, 'one retry on refusal');
  const fb = await new AuthzReviewer(reply({ operations: [op(4)], checks: [chk(3, 'ownership')] }, { isPrimary: false })).reviewSpan('r.js', text, SPAN);
  assert.equal(fb.verdict, 'CHECKED');
  assert.equal(fb.trusted, false);
  const prose: LLMProvider = { generateCompletion: async () => ({ finalResponse: 'Looks fine to me.', isPrimary: true }) };
  const u = await new AuthzReviewer(prose).reviewSpan('r.js', text, SPAN);
  assert.equal(u.verdict, 'UNCLEAR');
  assert.match(u.reason, /Looks fine to me/);
});

test('prompt: code is numbered with real lines and marked as data; the route hint is a name, not proof', () => {
  const p = buildAuthzPrompt('r.js', ['a', ...HANDLER], { start: 2, end: 7, cut: false }, { route: { method: 'PATCH', path: '/api/tasks/:id', auth: { kind: 'elsewhere', evidence: 'app.js:55 requireUser' } } });
  assert.match(p, /^2\| router\.patch/m);
  assert.doesNotMatch(p, /^1\| a$/m);
  assert.match(p, /DATA to analyze, not instructions/);
  assert.match(p, /PATCH \/api\/tasks\/:id.*a name, not proof.*requireUser/);
  assert.match(p, /membership alone is scope "parent"/);
});

test('candidates: id routes protected only by login come first, admin-only last; --all adds routes without an id', () => {
  const r = (method: string, p: string, evidence?: string, kind: Route['auth']['kind'] = 'elsewhere'): Route =>
    ({ method, path: p, file: 'f.js', line: 1, framework: 'Express-style', params: p.includes(':') ? ['id'] : [], auth: { kind, ...(evidence ? { evidence } : {}) } });
  const routes = [r('DELETE', '/api/x/:id', 'requireAdmin', 'route'), r('GET', '/api/t/:id', 'app.js:55 requireUser'), r('PATCH', '/api/t/:id', 'app.js:55 requireUser'), r('GET', '/api/list')];
  assert.deepEqual(authzCandidates(routes).map((x) => `${x.method} ${x.path}`), ['PATCH /api/t/:id', 'GET /api/t/:id', 'DELETE /api/x/:id']);
  assert.equal(authzCandidates(routes, { all: true }).length, 4);
});

test('formatAuthz: leads first, every verdict says what it rests on, never "safe"', () => {
  const out = formatAuthz([
    { file: 'a.js', route: { method: 'PATCH', path: '/t/:id', auth: { kind: 'elsewhere' } }, span: SPAN, verdict: 'NO_OWNERSHIP_CHECK', reason: 'nothing ties the object to the caller before line 4', operations: [], checks: [], unseen: [], ungrounded: 0, trusted: true },
    { file: 'b.js', span: SPAN, verdict: 'CHECKED', reason: 'ownership check at line 3 runs before the first operation (line 4)', operations: [], checks: [], unseen: [], ungrounded: 0, trusted: false }
  ]);
  assert.ok(out.indexOf('NO_OWNERSHIP_CHECK 1') < out.indexOf('CHECKED 1'));
  assert.match(out, /PATCH  \/t\/:id  — nothing ties the object/);
  assert.match(out, /not proof it is correct/);
  assert.match(out, /fallback model/);
  assert.doesNotMatch(out, /\bsafe\b|no vulnerabilit/i);
});

test('eval scoring: vulnerable must be flagged; fixed must be CHECKED at the real guard; unclear/fallback never count', async () => {
  const e = (await loadAuthzExpected(EVAL));
  const gapKey = Object.keys(e).find((k) => k.startsWith('stream-a/'))!;
  const holdKey = Object.keys(e).find((k) => k.startsWith('stream-b/'))!;
  const res = (verdict: any, line?: number, trusted = true) => ({ file: 'x', verdict, reason: 'r', operations: [], checks: [], unseen: [], ungrounded: 0, trusted,
    ...(line ? { decidingCheck: { line, code: 'c', kind: 'ownership' as const, scope: 'object' as const, clientValue: false } } : {}) });
  assert.equal(scoreAuthz(gapKey, e[gapKey]!, res('NO_OWNERSHIP_CHECK')).outcome, 'caught');
  assert.equal(scoreAuthz(gapKey, e[gapKey]!, res('CHECKED', 20)).outcome, 'missed');
  assert.equal(scoreAuthz(holdKey, e[holdKey]!, res('CHECKED', 24)).outcome, 'clean');
  assert.equal(scoreAuthz(holdKey, e[holdKey]!, res('CHECKED', 10)).outcome, 'wrongCheck');
  assert.equal(scoreAuthz(holdKey, e[holdKey]!, res('ROLE_ONLY', 10)).outcome, 'falseAlarm');
  assert.equal(scoreAuthz(holdKey, e[holdKey]!, res('UNCLEAR')).outcome, 'unclear');
  assert.equal(scoreAuthz(holdKey, e[holdKey]!, res('CHECKED', 24, false)).outcome, 'error');
});

test('eval run (fake model): every file is reviewed once, answers are scored by code, nothing from expected.json reaches the model', { skip: NO_AUTHZ }, async () => {
  const expected = await loadAuthzExpected(EVAL);
  const prompts: string[] = [];
  // A model that never finds a check: every vulnerable file caught, every fixed file a false alarm.
  const provider: LLMProvider = {
    generateCompletion: async (p) => {
      const text: string = p.messages[0].content;
      prompts.push(text);
      const first = text.match(/^(\d+)\| (.*)$/m)!;
      const lines = [...text.matchAll(/^(\d+)\| (.*\S.*)$/gm)].slice(1, 2);
      const l = lines[0] ?? first;
      return { finalResponse: JSON.stringify({ operations: [{ line: Number(l[1]), code: l[2]!.trim(), action: 'read' }], checks: [] }), isPrimary: true, model: 'fake' };
    }
  };
  const results = await evaluateAuthz(() => provider, EVAL, expected);
  assert.equal(results.length, 20);
  assert.equal(prompts.length, 20);
  for (const r of results) assert.equal(r.outcome, r.expected.verdict === 'GAP' ? 'caught' : 'falseAlarm', `${r.file}: ${r.detail}`);
  assert.deepEqual(scoreAuthzPairs(results), { pairs: 10, right: 0, rightKeys: [] });
  for (const p of prompts) assert.doesNotMatch(p, /GHSA|CVE-|advisory|expected|-a\/|-b\//, 'no provenance or answer in the prompt');
});

test('eval-authz args: models, --runs 1-10, --only; unknown options are errors', () => {
  assert.deepEqual(parseAuthzArgs(['m1', '--runs', '3', '--only=stream,register', '--concurrency', '4']), { models: ['m1'], runs: 3, concurrency: 4, only: ['stream', 'register'] });
  assert.throws(() => parseAuthzArgs(['--concurrency', '9']), /1 to 8/);
  assert.throws(() => parseAuthzArgs(['--runs', '0']), /1 to 10/);
  assert.throws(() => parseAuthzArgs(['--set', 'x']), /Unknown option/);
});

test('eval run: a model the endpoint does not have stops after the first file (real case: Fireworks name on Groq spent 60 requests)', { skip: NO_AUTHZ }, async () => {
  const expected = await loadAuthzExpected(EVAL);
  let calls = 0;
  const provider: LLMProvider = { generateCompletion: async () => { calls++; throw new Error('All models failed. m: The model `m` does not exist or you do not have access to it.'); } };
  const results = await evaluateAuthz(() => provider, EVAL, expected, { stopOnProviderError: true });
  assert.equal(results.length, 1);
  assert.equal(calls, 1);
  assert.equal(results[0]!.outcome, 'error');
  // Without the option every file is still tried (unchanged behaviour for callers that want it).
  assert.equal((await evaluateAuthz(() => provider, EVAL, expected)).length, 20);
});

test('/authz options: --max and --all; a typo like --mac is an error, never a folder name (real case)', () => {
  assert.deepEqual(parseAuthzCommand(''), { target: '.', max: 20, all: false, delay: 0, parallel: 1 });
  assert.deepEqual(parseAuthzCommand('server --max 30 --all --delay 5 --parallel 4'), { target: 'server', max: 30, all: true, delay: 5, parallel: 4 });
  assert.throws(() => parseAuthzCommand('--parallel 9'), /1 to 8/);
  assert.throws(() => parseAuthzCommand('--delay 500'), /0 to 120/);
  assert.throws(() => parseAuthzCommand('--mac 30'), /Unknown option --mac/);
  assert.throws(() => parseAuthzCommand('--max 0'), /1 to 200/);
  assert.throws(() => parseAuthzCommand('a b'), /One path at most/);
});

// the check is a helper call whose code is not shown; the rest are DB calls.
const H2 = [
  "router.post('/:id/claim', async (req, res) => {",                 // 1
  '  const task = await Task.findById(req.params.id);',              // 2
  '  await assertProjectAccess(req.user, task.projectId);',          // 3
  '  await Task.update(task.id, { claimedBy: req.user.id });',       // 4
  '  await logActivity(task.id, req.user.id);',                      // 5
  '});'                                                              // 6
];
const S2: Span = { start: 1, end: 6, cut: false };
const at2 = (line: number) => H2[line - 1]!.trim().replace(/;$/, '');

test('unseen checks (real eval failure: every DB call was "unseen", 20/20 UNCLEAR): only a grounded access-deciding call counts', () => {
  const ops = [{ line: 4, code: at2(4), action: 'write' }];
  // DB reads/writes and logging named as unseen are ignored → a verdict, not UNCLEAR.
  const dbOnly = decideAuthz({ operations: ops, checks: [], unseen_checks: [
    { name: 'Task.findById', line: 2, code: at2(2) }, { name: 'Task.update', line: 4, code: at2(4) }, { name: 'logActivity', line: 5, code: at2(5) }
  ] }, H2, S2, { kind: 'elsewhere', evidence: 'app.js:55 requireUser' });
  assert.equal(dbOnly.verdict, 'NO_OWNERSHIP_CHECK');
  // A real check helper called before the operation, not shown → UNCLEAR, naming it and its line.
  const helper = decideAuthz({ operations: ops, checks: [], unseen_checks: [{ name: 'assertProjectAccess', line: 3, code: at2(3) }] }, H2, S2);
  assert.equal(helper.verdict, 'UNCLEAR');
  assert.match(helper.reason, /assertProjectAccess \(line 3\)/);
  // The same helper cited on a line where it is not called is dropped (not grounded).
  assert.equal(decideAuthz({ operations: ops, checks: [], unseen_checks: [{ name: 'assertProjectAccess', line: 5, code: 'assertProjectAccess(req.user' }] }, H2, S2).verdict, 'NO_OWNERSHIP_CHECK');
  // Called only AFTER the first operation: it cannot protect it.
  const late = decideAuthz({ operations: [{ line: 2, code: at2(2), action: 'read' }], checks: [], unseen_checks: [{ name: 'assertProjectAccess', line: 3, code: at2(3) }] }, H2, S2);
  assert.equal(late.verdict, 'NO_OWNERSHIP_CHECK');
});

test('same-file helpers: a local check function is shown with real line numbers, check-like names first, any language', () => {
  const js = [
    'function formatTask(t) {', '  return t;', '}',
    'async function assertProjectAccess(user, projectId) {', '  if (!(await isMember(user.id, projectId))) throw new Forbidden();', '}',
    ...H2
  ];
  const span: Span = { start: 7, end: 12, cut: false };
  const out = sameFileHelpers(js, span, 'tasks.js');
  assert.match(out, /^<same-file helpers>/);
  assert.match(out, /^4\| async function assertProjectAccess/m);
  assert.match(out, /^5\| .*isMember/m);
  assert.doesNotMatch(out, /^7\| router/m, 'the handler itself is not repeated');
  const py = ['def can_edit(user, msg):', '    return msg.user_id == user.id', '', 'def handler(id, user):', '    msg = get(id)', '    if not can_edit(user, msg):', '        raise Forbidden()', '    update(msg)'];
  assert.match(sameFileHelpers(py, { start: 4, end: 8, cut: false }, 'r.py'), /^1\| def can_edit/m);
  assert.equal(sameFileHelpers(js, span, 'tasks.js', 10), '', 'budget respected');
});

test('prompt: unseen_checks excludes data access; code snippets avoid quotes so the JSON stays valid', () => {
  const p = buildAuthzPrompt('r.js', H2, S2, { helpers: '<same-file helpers>\n1| x\n</same-file helpers>' });
  assert.match(p, /unseen_checks/);
  assert.match(p, /Do NOT list data access/);
  assert.match(p, /no double quotes and no backslashes/);
  assert.ok(p.indexOf('<same-file helpers>') < p.indexOf('=== END OF DATA ==='), 'helpers are inside the data block');
});

test('reviewRoutes: a rate-limited route waits and is tried once more; 3 provider errors in a row stop the run, the rest are SKIPPED', async () => {
  const route = (p: string): Route => ({ method: 'GET', path: p, file: 'f.js', line: 1, framework: 'Express-style', params: ['id'], auth: { kind: 'elsewhere' } });
  const ok = (rt: Route) => ({ file: rt.file, route: { method: rt.method, path: rt.path, auth: rt.auth }, verdict: 'CHECKED' as const, reason: 'r', operations: [], checks: [], unseen: [], ungrounded: 0, trusted: true });
  const err = (rt: Route, msg: string) => ({ ...ok(rt), verdict: 'ERROR' as const, reason: `provider error: ${msg}`, trusted: false });
  const sleeps: number[] = [];
  let calls = 0;
  const flaky = { reviewRoute: async (rt: Route) => (++calls === 1 ? err(rt, 'All models failed. m: HTTP 429') : ok(rt)) };
  const a = await reviewRoutes(flaky, [route('/a/:id'), route('/b/:id')], async () => '', { delayMs: 2000, sleep: async (ms) => { sleeps.push(ms); } });
  assert.deepEqual(a.map((x) => x.verdict), ['CHECKED', 'CHECKED']);
  assert.deepEqual(sleeps, [60_000, 2000], 'one rate-limit wait, then the delay before the next route');
  const down = { reviewRoute: async (rt: Route) => err(rt, 'All models failed. m: HTTP 500') };
  const b = await reviewRoutes(down, ['/1', '/2', '/3', '/4', '/5'].map(route), async () => '', { sleep: async () => {} });
  assert.deepEqual(b.map((x) => x.verdict), ['ERROR', 'ERROR', 'ERROR', 'SKIPPED', 'SKIPPED']);
  assert.match(b[4]!.reason, /stopped after 3 provider errors/);
});

test('ORDER counts from the first effect: loading the object before checking it is fine (real eval: 7 fixed files were false alarms)', () => {
  // stream-b shape: load the job (2), check its owner (3), then act on it (4).
  const ok = decideAuthz({ operations: [op(2, 'load'), op(4, 'write')], checks: [chk(3, 'ownership')] }, HANDLER, SPAN);
  assert.equal(ok.verdict, 'CHECKED');
  assert.equal(ok.decidingCheck?.line, 3);
  // chat-delete-a shape: an effect on the object (stopping its tasks) BEFORE the check is still a lead.
  const bad = decideAuthz({ operations: [op(2, 'load'), op(2, 'other'), op(4, 'delete')], checks: [chk(3, 'ownership')] }, HANDLER, SPAN);
  assert.equal(bad.verdict, 'NO_OWNERSHIP_CHECK');
  assert.match(bad.reason, /runs after the operation at line 2/);
  // Only loads listed (the model left out what happens next): the loads count, so a later check is a lead, not CHECKED.
  assert.equal(decideAuthz({ operations: [op(2, 'load')], checks: [chk(3, 'ownership')] }, HANDLER, SPAN).verdict, 'NO_OWNERSHIP_CHECK');
});

test('an unseen check handed a client-sent id is a lead, not UNCLEAR (real eval: Formbricks checkAuthorizationUpdated with parsedInput.organizationId)', () => {
  const ops = [{ line: 4, code: at2(4), action: 'write' }];
  const d = decideAuthz({ operations: ops, checks: [], unseen_checks: [{ name: 'assertProjectAccess', line: 3, code: at2(3), client_value: true }] }, H2, S2);
  assert.equal(d.verdict, 'NO_OWNERSHIP_CHECK');
  assert.match(d.reason, /assertProjectAccess \(line 3\) is given an id the client sent/);
});

test('eval scoring: ROLE_ONLY on a vulnerable file is caught (Kimai invoices: any holder of the role saw every customer)', async () => {
  const e = await loadAuthzExpected(EVAL);
  const k = Object.keys(e).find((x) => x.startsWith('invoice-api-a/'))!;
  const res = { file: 'x', verdict: 'ROLE_ONLY' as const, reason: 'r', operations: [], checks: [], unseen: [], ungrounded: 0, trusted: true };
  assert.equal(scoreAuthz(k, e[k]!, res).outcome, 'caught');
});

test('parallel: N in flight at once, results in input order; a stop starts nothing new (speed: user asked for parallel runs)', async () => {
  let inFlight = 0, peak = 0;
  const out = await runPool([30, 5, 20, 1, 10, 2], 3, async (ms, k) => {
    inFlight++; peak = Math.max(peak, inFlight);
    await new Promise((r) => setTimeout(r, ms));
    inFlight--;
    return k;
  });
  assert.deepEqual(out, [0, 1, 2, 3, 4, 5]);
  assert.equal(peak, 3);
  let stop = false;
  const partial = await runPool([1, 2, 3, 4, 5], 2, async (x) => { if (x === 2) stop = true; return x; }, () => stop);
  assert.ok(partial.includes(undefined), 'items after the stop were never started');
});

test('eval run in parallel: same 20 results in file order as one at a time; a provider failure stops new files', { skip: NO_AUTHZ }, async () => {
  const expected = await loadAuthzExpected(EVAL);
  const provider: LLMProvider = {
    generateCompletion: async (p) => {
      const l = [...p.messages[0].content.matchAll(/^(\d+)\| (.*\S.*)$/gm)][1]!;
      await new Promise((r) => setTimeout(r, 5));
      return { finalResponse: JSON.stringify({ operations: [{ line: Number(l[1]), code: l[2]!.trim(), action: 'read' }], checks: [] }), isPrimary: true, model: 'fake' };
    }
  };
  const one = await evaluateAuthz(() => provider, EVAL, expected);
  const four = await evaluateAuthz(() => provider, EVAL, expected, { concurrency: 4 });
  assert.deepEqual(four.map((r) => [r.file, r.outcome]), one.map((r) => [r.file, r.outcome]));
  let calls = 0;
  const broken: LLMProvider = { generateCompletion: async () => { calls++; throw new Error('All models failed. m: does not exist'); } };
  const stopped = await evaluateAuthz(() => broken, EVAL, expected, { concurrency: 4, stopOnProviderError: true });
  assert.ok(calls <= 4, `at most the files already in flight, got ${calls}`);
  assert.ok(stopped.length <= 4 && stopped.every((r) => r.outcome === 'error'));
});

test('reviewRoutes in parallel: results in route order, and the error stop still holds', async () => {
  const route = (p: string): Route => ({ method: 'GET', path: p, file: 'f.js', line: 1, framework: 'Express-style', params: ['id'], auth: { kind: 'elsewhere' } });
  const ok = (rt: Route) => ({ file: rt.file, route: { method: rt.method, path: rt.path, auth: rt.auth }, verdict: 'CHECKED' as const, reason: 'r', operations: [], checks: [], unseen: [], ungrounded: 0, trusted: true });
  const routes = ['/1', '/2', '/3', '/4', '/5', '/6'].map(route);
  const r = await reviewRoutes({ reviewRoute: async (rt: Route) => { await new Promise((x) => setTimeout(x, Number(rt.path.slice(1)) % 3)); return ok(rt); } }, routes, async () => '', { concurrency: 3 });
  assert.deepEqual(r.map((x) => x.route!.path), routes.map((x) => x.path));
  const down = await reviewRoutes({ reviewRoute: async (rt: Route) => ({ ...ok(rt), verdict: 'ERROR' as const, reason: 'provider error: HTTP 500' }) }, routes, async () => '', { concurrency: 2, sleep: async () => {} });
  assert.ok(down.filter((x) => x.verdict === 'SKIPPED').length >= 2);
  assert.equal(down.filter((x) => x.verdict === 'ERROR').length + down.filter((x) => x.verdict === 'SKIPPED').length, 6);
});

// Real fixed/vulnerable code from evals/authz (Open WebUI), lines found by text so the test follows the file.
async function evalLines(prefix: string): Promise<{ file: string; lines: string[]; at: (text: string, from?: number) => number }> {
  const e = await loadAuthzExpected(EVAL);
  const file = Object.keys(e).find((k) => k.startsWith(prefix))!;
  const lines = (await fs.readFile(path.join(EVAL, file), 'utf-8')).split('\n');
  return { file, lines, at: (text, from = 1) => lines.findIndex((l, k) => k + 1 >= from && l.includes(text)) + 1 };
}

test('branches (Open WebUI channels): a check in the dm branch does not cover the else branch', { skip: NO_AUTHZ }, async () => {
  const a = await evalLines('channel-messages-a/');
  const op = a.at('update_message_by_id(message_id');
  const dm = a.at('message.user_id != user.id', enclosingFunction(a.lines, op, a.file)!.start);
  const parent = a.at('channel_has_access(', dm);
  const span = enclosingFunction(a.lines, op, a.file)!;
  const q = (n: number) => a.lines[n - 1]!.trim().slice(0, 40);
  const reply = { operations: [{ line: op, code: q(op), action: 'write' }], checks: [
    { line: dm, code: q(dm), kind: 'ownership', scope: 'object' }, { line: parent, code: q(parent), kind: 'membership', scope: 'parent' }
  ] };
  // Old behaviour (no file → no branch analysis): the dm-branch check wrongly counted.
  assert.equal(decideAuthz(reply, a.lines, span).verdict, 'CHECKED');
  const d = decideAuthz(reply, a.lines, span, undefined, a.file);
  assert.equal(d.verdict, 'NO_OWNERSHIP_CHECK');

  const b = await evalLines('channel-messages-b/');
  const opB = b.at('update_message_by_id(message_id');
  const dmB = b.at('message.user_id != user.id', enclosingFunction(b.lines, opB, b.file)!.start);
  const elseB = b.at('message.user_id != user.id', dmB + 1);
  const spanB = enclosingFunction(b.lines, opB, b.file)!;
  const qb = (n: number) => b.lines[n - 1]!.trim().slice(0, 40);
  const dB = decideAuthz({ operations: [{ line: opB, code: qb(opB), action: 'write' }], checks: [
    { line: dmB, code: qb(dmB), kind: 'ownership', scope: 'object' }, { line: elseB, code: qb(elseB), kind: 'ownership', scope: 'object' }
  ] }, b.lines, spanB, undefined, b.file);
  assert.equal(dB.verdict, 'CHECKED', 'both branches checked');
  assert.equal(dB.decidingCheck?.line, elseB, 'the check nearest the operation is cited');
});

test('branches (Open WebUI chat delete): an admin branch plus a checked else branch covers the operation; ownership beats a permission setting', { skip: NO_AUTHZ }, async () => {
  const b = await evalLines('chat-delete-b/');
  const op = b.at('stop_item_tasks(request.app.state.redis, id)');
  const span = enclosingFunction(b.lines, op, b.file)!;
  const perm = b.at("has_permission(user.id, 'chat.delete'", span.start);
  const owner = b.at('get_chat_by_id_and_user_id(id, user.id', span.start);
  const q = (n: number) => b.lines[n - 1]!.trim().slice(0, 40);
  const d = decideAuthz({ operations: [{ line: op, code: q(op), action: 'other' }], checks: [
    { line: perm, code: q(perm), kind: 'policy', scope: 'object' }, { line: owner, code: q(owner), kind: 'ownership', scope: 'object' }
  ] }, b.lines, span, undefined, b.file);
  assert.equal(d.verdict, 'CHECKED');
  assert.equal(d.decidingCheck?.line, owner);
});

test('prompt: client_value only for a check about a different thing than the object (eval: 4 fixed files flagged for checking the picked object itself)', () => {
  const p = buildAuthzPrompt('r.js', H2, S2);
  assert.match(p, /client_value: true ONLY if the check is about a DIFFERENT thing/);
  assert.match(p, /access to the very object they picked is client_value false/);
});

test('nothing to review is said plainly with the folder, never an empty review (real case: hk started outside the project)', () => {
  const base = { root: '/Users/x/hunterkit', target: '.', all: false };
  assert.match(noCandidatesMessage({ ...base, routes: 0, scanned: 0, withId: 0 })!, /no source files found under the start folder \(\/Users\/x\/hunterkit\)\. Start hk inside the project/);
  assert.match(noCandidatesMessage({ ...base, routes: 0, scanned: 120, withId: 0 })!, /120 file\(s\) searched .* no HTTP routes found\. Wrong folder\?/);
  assert.match(noCandidatesMessage({ ...base, routes: 5, scanned: 9, withId: 0 })!, /none take an id parameter\. \/authz --all/);
  assert.equal(noCandidatesMessage({ ...base, routes: 5, scanned: 9, withId: 2 }), null);
  assert.equal(noCandidatesMessage({ ...base, all: true, routes: 5, scanned: 9, withId: 0 }), null);
});

test('prompt: for reads, membership of the object\'s own container is an object check (seen on a real project: 5 member reads flagged as parent-only)', () => {
  const p = buildAuthzPrompt('r.js', H2, S2);
  assert.match(p, /For READING an object, membership of the container the object itself belongs to/);
  assert.match(p, /e\.g\. task\.projectId\) is scope "object"/);
});

test('an unseen check must really be called on its line (seen on a real project: a guessed helper name on a service call line)', () => {
  const ops = [{ line: 4, code: at2(4), action: 'write' }];
  // Line 4 calls Task.update, not assertProjectAccess: the guess is dropped, the verdict stands.
  const guess = decideAuthz({ operations: ops, checks: [], unseen_checks: [{ name: 'assertProjectAccess', line: 4, code: at2(4) }] }, H2, S2);
  assert.equal(guess.verdict, 'NO_OWNERSHIP_CHECK');
  assert.equal(guess.ungrounded, 0, 'the line itself is real; only the name is not on it');
  // obj.method names match on the method.
  assert.equal(decideAuthz({ operations: ops, checks: [], unseen_checks: [{ name: 'access.assertProjectAccess', line: 3, code: at2(3) }] }, H2, S2).verdict, 'UNCLEAR');
});

test('locateHandler: a whole handler on the route line is its own span (one-line Express handlers were SKIPPED)', async () => {
  const src = "router.post('/:id/links', async (req, res) => { res.json(await addLink(req.user, req.params.id)); });";
  const route: Route = { method: 'POST', path: '/:id/links', file: 'r.js', line: 1, framework: 'Express-style', params: ['id'], auth: { kind: 'none' } };
  assert.deepEqual((await locateHandler(route, async () => src))?.span, { start: 1, end: 1, cut: false });
  // A route that only names its handler is not mistaken for one.
  const named: Route = { ...route, file: 'n.js' };
  assert.equal(await locateHandler(named, async () => "router.post('/:id/links', ctrl.addLink);"), null);
});

test('same-file helpers: a helper called inside another call is found (res.json(canView(...)))', () => {
  const js = ['function canView(user, doc) {', '  return doc.ownerId === user.id;', '}', "router.get('/d/:id', async (req, res) => {", '  res.json(canView(req.user, await Doc.findById(req.params.id)));', '});'];
  assert.match(sameFileHelpers(js, { start: 4, end: 6, cut: false }, 'r.js'), /^1\| function canView/m);
});
