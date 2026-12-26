import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mapRoutes } from '../src/engine/RouteMap';
import { authzCandidates, codeAuthzLeads, codeOnlyAuthz, formatCodeAuthz } from '../src/engine/AuthzReviewer';

// Two inline Express handlers: one checks access, one doesn't; a third route's handler is named in
// another file this scan does not follow (→ UNKNOWN).
const ROUTES = [
  "import { Router } from 'express';",
  "import { assertProjectAccess } from './access.js';",
  'const router = Router();',
  "router.get('/projects/:id', async (req, res) => {",                 // HAS_CHECK
  '  const project = await Project.findById(req.params.id);',
  '  await assertProjectAccess(req.user, project._id);',
  '  res.json({ project });',
  '});',
  "router.get('/invoices/:id', async (req, res) => {",                 // NO_CHECK — reads by id, no access check
  '  const invoice = await Invoice.findById(req.params.id);',
  '  res.json({ invoice });',
  '});',
  "router.delete('/tasks/:id', requireAdmin, deleteTaskHandler);",      // handler named in another file → UNKNOWN
  'export default router;'
].join('\n');

const FILES: Record<string, string> = { 'routes.js': ROUTES };
const read = async (p: string) => { if (p in FILES) return FILES[p]!; throw new Error('not found'); };

test('codeOnlyAuthz: handler with no access check is NO_CHECK; with one is HAS_CHECK; unlocatable is UNKNOWN', async () => {
  const map = await mapRoutes({ files: Object.keys(FILES), read });
  const cands = authzCandidates(map.routes, { all: true });
  const results = await codeOnlyAuthz(cands, read);
  const v = (p: string) => results.find((r) => r.route.path === p)!.verdict;
  assert.equal(v('/projects/:id'), 'HAS_CHECK');
  assert.equal(v('/invoices/:id'), 'NO_CHECK');
  assert.equal(v('/tasks/:id'), 'UNKNOWN', 'handler named in another file is not read → not judged, never a false NO_CHECK');
  const proj = results.find((r) => r.route.path === '/projects/:id')!;
  assert.ok(proj.checks.includes('assertProjectAccess'));
});

test('codeAuthzLeads: only NO_CHECK becomes a lead, keyed like model authz; UNKNOWN is not reviewed', async () => {
  const map = await mapRoutes({ files: Object.keys(FILES), read });
  const results = await codeOnlyAuthz(authzCandidates(map.routes, { all: true }), read);
  const { leads, reviewed } = codeAuthzLeads(results);
  assert.deepEqual(leads.map((l) => l.route!.path), ['/invoices/:id']);
  assert.equal(leads[0]!.origin, 'authz');
  assert.equal(leads[0]!.verdict, 'NO_OWNERSHIP_CHECK');
  assert.equal(leads[0]!.trusted, true);
  assert.match(leads[0]!.reason, /code-only — the handler calls no access-control check/);
  assert.match(leads[0]!.key, /^authz GET \/invoices\/:id$/, 'same key the model authz would use → one finding, not a duplicate');
  assert.ok(reviewed.some((k) => k.includes('/invoices/:id')) && reviewed.some((k) => k.includes('/projects/:id')));
  assert.ok(!reviewed.some((k) => k.includes('/tasks/:id')), 'UNKNOWN handler not counted as reviewed');
});

test('formatCodeAuthz: leads first, says load-keys for the full judgement, never "safe"', async () => {
  const map = await mapRoutes({ files: Object.keys(FILES), read });
  const out = formatCodeAuthz(await codeOnlyAuthz(authzCandidates(map.routes, { all: true }), read));
  assert.match(out, /No access-control check in the handler.*IDOR \/ broken-access candidate/);
  assert.match(out, /GET {4}\/invoices\/:id/);
  assert.match(out, /Has an access check.*model is needed/);
  assert.match(out, /Load model keys for the full CHECKED \/ NO_OWNERSHIP/);
  assert.doesNotMatch(out, /\bsafe\b/i);
});
