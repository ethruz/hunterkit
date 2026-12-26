import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mapRoutes, Route } from '../src/engine/RouteMap';
import { checkCategory, checkTokens, formatSiblings, gapClass, resourceKey, routeChecks, siblingCandidates, siblingGaps } from '../src/engine/SiblingRoutes';

// Fixture app: thin Express routes delegate to a task service; the checks live in the
// service. One service function (addLink) skips the assignee check the others make.
const TASK_SERVICE = [
  "import { assertProjectAccess } from './access.js';",
  'export async function moveTask(user, id, body) {',
  '  const task = await Task.findById(id);',
  '  await assertProjectAccess(user, task.projectId);',
  "  if (!isAssignee(task, user)) throw forbidden();",
  '  return task.save();',
  '}',
  'export async function setColor(user, id, body) {',
  '  const task = await Task.findById(id);',
  '  await assertProjectAccess(user, task.projectId);',
  "  if (!isAssignee(task, user)) throw forbidden();",
  '  return task.save();',
  '}',
  'export async function agreePoints(user, id) {',
  '  const task = await Task.findById(id);',
  '  await assertProjectAccess(user, task.projectId);',
  "  if (!isAssignee(task, user)) throw forbidden();",
  '  return task.save();',
  '}',
  'export async function updateChecklist(user, id, body) {',
  '  const task = await Task.findById(id);',
  '  await assertProjectAccess(user, task.projectId);',
  "  if (!isAssignee(task, user)) throw forbidden();",
  '  return task.save();',
  '}',
  'export async function addLink(user, id, body) {',
  '  const task = await Task.findById(id);',
  '  await assertProjectAccess(user, task.projectId);',
  '  task.links.push(body);',
  '  return task.save();',
  '}',
  'export async function loadTask(user, id) {',
  '  const task = await Task.findById(id);',
  '  await assertProjectAccess(user, task.projectId);',
  '  return task;',
  '}'
].join('\n');

const FILES: Record<string, string> = {
  'server/src/app.js': "import taskRoutes from './routes/tasks.js';\napp.use('/api', requireUser);\napp.use('/api/tasks', taskRoutes);",
  'server/src/routes/tasks.js': [
    "import { Router } from 'express';",
    'import {',
    '  loadTask,',
    '  moveTask,',
    '  setColor,',
    '  agreePoints,',
    '  updateChecklist,',
    '  addLink,',
    "} from '../services/taskService.js';",
    'const router = Router();',
    "router.get('/:id', async (req, res) => { res.json(await loadTask(req.user, req.params.id)); });",
    "router.post('/:id/move', async (req, res) => { res.json(await moveTask(req.user, req.params.id, req.body)); });",
    "router.put('/:id/color', async (req, res) => { res.json(await setColor(req.user, req.params.id, req.body)); });",
    "router.post('/:id/agree-points', async (req, res) => { res.json(await agreePoints(req.user, req.params.id)); });",
    "router.put('/:id/checklist', async (req, res) => { res.json(await updateChecklist(req.user, req.params.id, req.body)); });",
    "router.post('/:id/links', async (req, res) => { res.json(await addLink(req.user, req.params.id, req.body)); });",
    'export default router;'
  ].join('\n'),
  'server/src/services/taskService.js': TASK_SERVICE
};
const read = async (f: string) => { if (!(f in FILES)) throw new Error('not found'); return FILES[f]!; };

test('siblings (service-layer app): the one task write that skips the assignee check its siblings make is flagged', async () => {
  const map = await mapRoutes({ files: Object.keys(FILES), read });
  const checks = await Promise.all(siblingCandidates(map.routes).map((r) => routeChecks(r, read)));
  // Checks are read one level into the service functions the thin routes call.
  const links = checks.find((c) => c.route.path === '/api/tasks/:id/links')!;
  assert.deepEqual(links.followed, ['addLink']);
  assert.deepEqual(links.tokens, ['assertProjectAccess']);
  const gaps = siblingGaps(checks);
  assert.deepEqual(gaps.map((g) => `${g.route.method} ${g.route.path} -${g.missing} ${g.have}/${g.of}`), ['POST /api/tasks/:id/links -isAssignee 4/5']);
  const out = formatSiblings(checks, gaps);
  assert.match(out, /POST {3}\/api\/tasks\/:id\/links {2}— no isAssignee: 4 of 5 sibling writes on \/api\/tasks\/:id make it/);
  assert.match(out, /Names, not proof/);
  assert.doesNotMatch(out, /\bsafe\b|no vulnerabilit/i);
});

test('siblings: same input, same answer (code only — no drift between runs)', async () => {
  const map = await mapRoutes({ files: Object.keys(FILES), read });
  const once = async () => siblingGaps(await Promise.all(siblingCandidates(map.routes).map((r) => routeChecks(r, read))));
  assert.deepEqual(await once(), await once());
});

test('siblings: reads are compared with reads, writes with writes; small groups and checks every sibling makes say nothing', async () => {
  const r = (method: string, p: string): Route => ({ method, path: p, file: 'f.js', line: 1, framework: 'Express-style', params: ['id'], auth: { kind: 'none' } });
  const c = (route: Route, tokens: string[]) => ({ route, tokens, located: true, followed: [] });
  const gaps = siblingGaps([
    c(r('GET', '/a/:id'), ['canRead']),
    c(r('GET', '/a/:id/x'), ['canRead']),
    c(r('POST', '/a/:id/y'), ['canEdit']),
    c(r('POST', '/a/:id/z'), ['canEdit']),
    c(r('POST', '/a/:id/w'), [])
  ]);
  // The GET group has 2 routes (< 3): silent. The POST group: canEdit 2 of 3 → /w flagged; canRead is a read check, not compared with writes.
  assert.deepEqual(gaps.map((g) => `${g.route.path} -${g.missing}`), ['/a/:id/w -canEdit']);
  // A check every member makes is not a gap anywhere.
  assert.deepEqual(siblingGaps([c(r('POST', '/b/:id/1'), ['x']), c(r('POST', '/b/:id/2'), ['x']), c(r('POST', '/b/:id/3'), ['x'])]), []);
  // Handlers that could not be read are never compared (and never counted as "missing" a check).
  assert.deepEqual(siblingGaps([c(r('POST', '/c/:id/1'), ['k']), c(r('POST', '/c/:id/2'), ['k']), { ...c(r('POST', '/c/:id/3'), []), located: false }]), []);
});

test('check tokens: access-deciding calls and inline owner comparisons; type checks and data calls are not checks', () => {
  assert.deepEqual(checkTokens([
    'if (!canEdit(user, post)) throw x;',
    'await assertProjectAccess(user, id);',
    'if (Array.isArray(ids) && !isNaN(n)) {}',
    'if (post.authorId !== req.user.id) return res.sendStatus(403);',
    'if (!task.assignee.equals(user._id)) throw y;',
    'const t = await Task.findById(id);'
  ].join('\n')), ['assertProjectAccess', 'canEdit', 'compare:assignee', 'compare:author']);
});

test('resource key: up to the first object id; placeholder styles group together', () => {
  const r = (p: string): Route => ({ method: 'GET', path: p, file: 'f', line: 1, framework: 'x', params: [], auth: { kind: 'none' } });
  assert.equal(resourceKey(r('/api/tasks/:id/links/:linkId')), '/api/tasks/:id');
  assert.equal(resourceKey(r('/api/tasks/{task_id}/move')), '/api/tasks/:id');
  assert.equal(resourceKey(r('/notes/<int:note_id>')), '/notes/:id');
  assert.equal(resourceKey(r('/api/attachments')), '/api/attachments');
});

test('two levels: route → service → helper', async () => {
  const files: Record<string, string> = {
    'server/src/app.js': "import projectRoutes from './routes/projects.js';\nimport specRoutes from './routes/spec.js';\napp.use('/api', requireUser);\napp.use('/api/projects', projectRoutes);\napp.use('/api', specRoutes);",
    'server/src/services/access.js': 'export async function assertProjectAccess(user, projectId) {\n  const p = await Project.findById(projectId);\n  if (!p.members.includes(user.id)) throw forbidden();\n  return p;\n}',
    'server/src/services/projects.js': [
      "import { assertProjectAccess } from './access.js';",
      'export async function getMembers(user, id) { await assertProjectAccess(user, id); return Member.find({ projectId: id }); }',
      'export async function getIssues(user, id) { await assertProjectAccess(user, id); return Issue.find({ projectId: id }); }',
      'export async function getPoints(user, id) { await assertProjectAccess(user, id); return Points.find({ projectId: id }); }'
    ].join('\n'),
    'server/src/services/spec.js': [
      "import { assertProjectAccess } from './access.js';",
      'export async function specRole(user, projectId) {',
      '  const project = await assertProjectAccess(user, projectId);',
      "  return project.leadId === user.id ? 'lead' : 'member';",
      '}',
      'export async function getProjectSpec(user, projectId) {',
      '  const role = await specRole(user, projectId);',
      '  return Spec.find({ projectId, visibleTo: role });',
      '}'
    ].join('\n'),
    'server/src/routes/projects.js': [
      "import { getMembers, getIssues, getPoints } from '../services/projects.js';",
      'const router = Router();',
      "router.get('/:id/members', async (req, res) => { res.json(await getMembers(req.user, req.params.id)); });",
      "router.get('/:id/issues', async (req, res) => { res.json(await getIssues(req.user, req.params.id)); });",
      "router.get('/:id/points', async (req, res) => { res.json(await getPoints(req.user, req.params.id)); });",
      'export default router;'
    ].join('\n'),
    'server/src/routes/spec.js': [
      "import { getProjectSpec } from '../services/spec.js';",
      'const router = Router();',
      "router.get('/projects/:id/spec', async (req, res) => { res.json(await getProjectSpec(req.user, req.params.id)); });",
      'export default router;'
    ].join('\n')
  };
  const rd = async (f: string) => { if (!(f in files)) throw new Error('nf'); return files[f]!; };
  const map = await mapRoutes({ files: Object.keys(files), read: rd });
  const routes = siblingCandidates(map.routes);
  // One level (the old behaviour): the spec read looks like it skips the membership check.
  const shallow = siblingGaps(await Promise.all(routes.map((r) => routeChecks(r, rd, 1))));
  assert.deepEqual(shallow.map((g) => `${g.route.path} -${g.missing}`), ['/api/projects/:id/spec -assertProjectAccess']);
  // Two levels (default): getProjectSpec → specRole → assertProjectAccess is seen; no gap.
  const deep = await Promise.all(routes.map((r) => routeChecks(r, rd)));
  assert.deepEqual(siblingGaps(deep), []);
  assert.deepEqual(deep.find((c) => c.route.path === '/api/projects/:id/spec')!.followed, ['getProjectSpec', 'specRole']);
});

test('following stops: recursion and import cycles end; unreadable files are skipped', async () => {
  const files: Record<string, string> = {
    'a.js': "import { b } from './b.js';\nexport function a(u, id) { return b(u, id); }\nrouter.get('/x/:id', async (req, res) => { res.json(a(req.user, req.params.id)); });",
    'b.js': "import { a } from './a.js';\nimport { gone } from './missing.js';\nexport function b(u, id) { assertOwner(u, id); gone(); return a(u, id); }"
  };
  const rd = async (f: string) => { if (!(f in files)) throw new Error('nf'); return files[f]!; };
  const route = (await mapRoutes({ files: ['a.js'], read: rd })).routes[0]!;
  const c = await routeChecks(route, rd, 5);
  assert.ok(c.tokens.includes('assertOwner'));
  assert.ok(c.followed.length <= 40);
});

test('nested calls are all seen: res.json(getTask(...)) and canEdit(load(...)) (a consumed "(" hid the inner call)', () => {
  assert.deepEqual(checkTokens('if (!canEdit(user, await loadOwned(id))) throw x;\nres.json(assertMember(u, p));'), ['assertMember', 'canEdit']);
});

test('checkCategory + buckets: access gaps are leads, role (requireAdmin) and logic (assertNotOwnTicket) are demoted', () => {
  assert.equal(checkCategory('assertProjectAccess'), 'access');
  assert.equal(checkCategory('compare:assignee'), 'access');
  assert.equal(checkCategory('isAssignee'), 'access');
  assert.equal(checkCategory('requireAuth'), 'logic', 'authn is not authorization — kept out of access so it never hides a logged-in IDOR');
  assert.equal(checkCategory('requireAdmin'), 'role');
  assert.equal(checkCategory('isAdmin'), 'role');
  assert.equal(checkCategory('assertNotOwnTicket'), 'logic');
  assert.equal(checkCategory('assertMilestoneInProject'), 'logic');
  const r = (method: string, p: string): Route => ({ method, path: p, file: 'f.js', line: 1, framework: 'Express-style', params: ['id'], auth: { kind: 'none' } });
  const c = (route: Route, tokens: string[]) => ({ route, tokens, located: true, followed: [] });
  // 3 sibling writes call all three checks; "open" has none, "convert" checks access but skips the rest.
  const gaps = siblingGaps([
    c(r('POST', '/i/:id/a'), ['assertProjectAccess', 'assertNotOwnTicket', 'requireAdmin']),
    c(r('POST', '/i/:id/b'), ['assertProjectAccess', 'assertNotOwnTicket', 'requireAdmin']),
    c(r('POST', '/i/:id/c'), ['assertProjectAccess', 'assertNotOwnTicket', 'requireAdmin']),
    c(r('POST', '/i/:id/open'), []),                          // no checks at all
    c(r('POST', '/i/:id/convert'), ['assertProjectAccess'])   // checks access, skips the logic rule and admin
  ]);
  const by = (p: string, m: string) => gaps.find((g) => g.route.path === p && g.missing === m)!;
  assert.equal(gapClass(by('/i/:id/open', 'assertProjectAccess')), 'access-lead', 'no access check at all → IDOR lead');
  assert.equal(gapClass(by('/i/:id/convert', 'assertNotOwnTicket')), 'other', 'logic gap on a route that already checks access → not a lead');
  assert.equal(gapClass(by('/i/:id/convert', 'requireAdmin')), 'other', 'role gap on a route that checks access → likely a user action');
  assert.equal(gapClass(by('/i/:id/open', 'requireAdmin')), 'role', 'missing admin AND no access check → role/priv-esc candidate');
  const out = formatSiblings([], gaps);
  assert.match(out, /No access check its siblings make.*IDOR \/ broken-access lead/);
  assert.match(out, /\/i\/:id\/open  — no assertProjectAccess/);
  assert.match(out, /Skips a business-logic check.*usually not a security gap/);
  assert.doesNotMatch(out, /\bsafe\b/i);
});
