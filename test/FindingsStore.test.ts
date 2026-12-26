import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { clean, defaultFindingsDir, findingId, FindingsStore, formatFinding, formatList, formatSaveSummary, isLead } from '../src/engine/FindingsStore';
import type { FileReport, Flow, ReviewReport } from '../src/engine/FileReviewer';

const sandboxes: string[] = [];
after(async () => {
  for (const d of sandboxes) await fs.rm(d, { recursive: true, force: true });
});
async function sandbox(): Promise<string> {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-findings-'));
  sandboxes.push(d);
  return path.join(d, 'findings'); // not created yet: the store must create it
}

const ROOT = '/projects/media-router';
const flow = (over: Partial<Flow> = {}): Flow => ({
  line: 90, code: 'if (isInternalIp(addr)) throw', input: 'imageUrl', sink: 'fetch(url)', checks: ['isInternalIp'],
  status: 'GAP', reason: 'misses "0.0.0.0"', grounded: true, verification: 'confirmed', verifyNote: 'bypass: 0.0.0.0', ...over
});
const fileReport = (flows: Flow[], over: Partial<FileReport> = {}): FileReport =>
  ({ file: 'core/image.js', verdict: 'GAP', model: 'm1', trusted: true, flows, ...over });
const report = (files: FileReport[]): ReviewReport => ({ target: '.', files, truncated: false, complete: true });
let clock = 0;
const tick = () => new Date(Date.UTC(2026, 10, 15, 0, 0, clock++));

test('isLead: grounded GAPs and disputed GAPs; never HOLDS, plain UNCLEAR or ungrounded claims', () => {
  assert.equal(isLead(flow()), true);
  assert.equal(isLead(flow({ status: 'UNCLEAR', verification: 'disputed' })), true);
  assert.equal(isLead(flow({ status: 'UNCLEAR', verification: undefined })), false);
  assert.equal(isLead(flow({ status: 'HOLDS', verification: undefined })), false);
  assert.equal(isLead(flow({ grounded: false })), false);
});

test('findingId: stable across line shifts and whitespace; differs by project, file and code', () => {
  const id = findingId(ROOT, 'a.js', 'fetch( url )');
  assert.match(id, /^[a-f0-9]{12}$/);
  assert.equal(findingId(ROOT, 'a.js', '  fetch(  url )  '), id);
  assert.notEqual(findingId('/other', 'a.js', 'fetch( url )'), id);
  assert.notEqual(findingId(ROOT, 'b.js', 'fetch( url )'), id);
  assert.notEqual(findingId(ROOT, 'a.js', 'fetch(other)'), id);
});

test('saveReport: one file per lead, status lead, owner-only permissions; HOLDS and ungrounded are not saved', async () => {
  const dir = await sandbox();
  const store = new FindingsStore(dir, tick);
  const s = await store.saveReport(ROOT, report([
    fileReport([flow(), flow({ line: 10, code: 'x()', status: 'HOLDS', verification: undefined }), flow({ line: 20, code: 'y()', grounded: false })]),
    fileReport([], { file: 'clean.js', verdict: 'NO_FLOWS' })
  ]));
  assert.equal(s.created.length, 1);
  assert.equal(s.updated.length + s.failed.length, 0);
  const f = s.created[0]!;
  assert.equal(f.status, 'lead');
  assert.equal(f.seen, 1);
  assert.deepEqual(f.history.map((h) => [h.from, h.to]), [[null, 'lead']]);
  assert.deepEqual(await fs.readdir(dir), [`${f.id}.json`]); // no temp files left
  if (process.platform !== 'win32') {
    assert.equal((await fs.stat(path.join(dir, `${f.id}.json`))).mode & 0o777, 0o600);
    assert.equal((await fs.stat(dir)).mode & 0o777, 0o700);
  }
  assert.deepEqual(await store.get(f.id), f);
});

test('saveReport again: same finding updated (seen 2, new line), status and history kept, no duplicate', async () => {
  const dir = await sandbox();
  const store = new FindingsStore(dir, tick);
  const [first] = (await store.saveReport(ROOT, report([fileReport([flow()])]))).created;
  await store.setStatus(first!.id, 'triaged');
  const s = await store.saveReport(ROOT, report([fileReport([flow({ line: 93, reason: 'still misses 0.0.0.0', verification: undefined, verifyNote: undefined })])]));
  assert.equal(s.created.length, 0);
  const f = s.updated[0]!;
  assert.equal(f.id, first!.id);
  assert.equal(f.seen, 2);
  assert.equal(f.line, 93);
  assert.equal(f.reason, 'still misses 0.0.0.0');
  assert.equal(f.status, 'triaged');
  assert.equal(f.verification, undefined); // stale second-pass result is not carried over
  assert.equal(f.firstSeen, first!.firstSeen);
  assert.equal(f.history.length, 2);
  assert.equal((await fs.readdir(dir)).length, 1);
});

test('saveReport: the same line reported by two chunks is one finding; a fallback-model lead is marked untrusted', async () => {
  const store = new FindingsStore(await sandbox(), tick);
  const s = await store.saveReport(ROOT, report([fileReport([flow(), flow({ line: 91 })], { trusted: false })]));
  assert.equal(s.created.length, 1);
  assert.equal(s.created[0]!.trusted, false);
  assert.match(formatList(s.created, []), /fallback model/);
});

test('saveReport: a disk failure is reported per finding, never dropped silently', async () => {
  const base = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-findings-'));
  sandboxes.push(base);
  const blocker = path.join(base, 'findings');
  await fs.writeFile(blocker, 'a file where the folder should be');
  const s = await new FindingsStore(blocker, tick).saveReport(ROOT, report([fileReport([flow()])]));
  assert.equal(s.created.length, 0);
  assert.equal(s.failed.length, 1);
  assert.match(formatSaveSummary(s, blocker), /NOT SAVED core\/image\.js:90/);
});

test('setStatus: allowed path lead → triaged → confirmed → reported; confirm and reject need a note', async () => {
  const store = new FindingsStore(await sandbox(), tick);
  const id = (await store.saveReport(ROOT, report([fileReport([flow()])]))).created[0]!.id;
  await store.setStatus(id, 'triaged');
  await assert.rejects(store.setStatus(id, 'confirmed'), /needs a note/);
  await assert.rejects(store.setStatus(id, 'confirmed', '   '), /needs a note/);
  await store.setStatus(id, 'confirmed', 'PoC in VM reached ::1');
  const f = await store.setStatus(id, 'reported', 'GHSA-3333-4444-5555');
  assert.equal(f.status, 'reported');
  assert.deepEqual(f.history.map((h) => h.to), ['lead', 'triaged', 'confirmed', 'reported']);
  assert.equal(f.history[2]!.note, 'PoC in VM reached ::1');
});

test('setStatus: skipping steps, same status, unknown status and unknown id are refused', async () => {
  const store = new FindingsStore(await sandbox(), tick);
  const id = (await store.saveReport(ROOT, report([fileReport([flow()])]))).created[0]!.id;
  await assert.rejects(store.setStatus(id, 'confirmed', 'x'), /lead → confirmed is not allowed/);
  await assert.rejects(store.setStatus(id, 'reported', 'x'), /not allowed/);
  await assert.rejects(store.setStatus(id, 'lead'), /already lead/);
  await assert.rejects(store.setStatus(id, 'fixed' as any), /Unknown status/);
  await assert.rejects(store.setStatus('abcdef123456', 'triaged'), /No finding/);
  await store.setStatus(id, 'rejected', 'input is server config');
  assert.equal((await store.setStatus(id, 'lead')).status, 'lead'); // reopen
});

test('ids: a short unique prefix works; ambiguous, junk and traversal-shaped ids are refused', async () => {
  const dir = await sandbox();
  const store = new FindingsStore(dir, tick);
  const id = (await store.saveReport(ROOT, report([fileReport([flow()])]))).created[0]!.id;
  assert.equal(await store.resolve(id.slice(0, 5)), id);
  await assert.rejects(store.resolve('abc'), /Not a finding id/);
  await assert.rejects(store.resolve('../../etc/passwd'), /Not a finding id/);
  await assert.rejects(store.get('../x'), /Not a finding id/);
  await fs.writeFile(path.join(dir, `${id.slice(0, 4)}00000000.json`), '{}');
  await assert.rejects(store.resolve(id.slice(0, 4)), /Ambiguous/);
});

test('list: filters by status, newest first; a corrupt file is listed as unreadable, not hidden or treated as absent', async () => {
  const dir = await sandbox();
  const store = new FindingsStore(dir, tick);
  await store.saveReport(ROOT, report([fileReport([flow(), flow({ line: 5, code: 'other()' })])]));
  const all = (await store.list()).findings;
  assert.equal(all.length, 2);
  await store.setStatus(all[1]!.id, 'triaged');
  assert.equal((await store.list('triaged')).findings.length, 1);
  await fs.writeFile(path.join(dir, 'deadbeef0000.json'), 'not json');
  const { findings: list, unreadable } = await store.list();
  assert.equal(list.length, 2);
  assert.deepEqual(unreadable, ['deadbeef0000']);
  await assert.rejects(store.get('deadbeef0000'));
  assert.match(formatList(list, unreadable), /Unreadable finding files.*deadbeef0000/);
});

test('output: model/target text cannot inject terminal escapes; a lead never reads as proven', () => {
  assert.equal(clean('a\x1b[2Jb\nc\u009bd'), 'a [2Jb c d');
  assert.ok(clean('x'.repeat(500)).length <= 160);
  const f = { schema: 1, id: 'abcdef123456', status: 'lead', root: ROOT, file: 'a.js', line: 1, code: 'c', input: 'i', sink: 's',
    checks: [], reason: 'evil\x1b]0;title\x07', trusted: true, firstSeen: 't', lastSeen: 't', seen: 1, history: [] } as const;
  const out = formatFinding({ ...f, checks: [], history: [] });
  assert.doesNotMatch(out, /\x1b|\x07/);
  assert.match(out, /not a proven bug/);
});

test('defaultFindingsDir: HUNTERKIT_FINDINGS_DIR wins; otherwise HunterKit\'s own git-ignored findings/', async () => {
  assert.equal(defaultFindingsDir({ HUNTERKIT_FINDINGS_DIR: '/tmp/x' }), path.resolve('/tmp/x'));
  const d = defaultFindingsDir({});
  assert.equal(path.basename(d), 'findings');
  assert.equal(path.dirname(d), path.resolve(__dirname, '..'));
  assert.match(await fs.readFile(path.resolve(__dirname, '..', '.gitignore'), 'utf-8'), /^findings\/$/m);
});

test('saveReport with a tracer: reach is stored and shown; a tracer that throws becomes reach "unknown", never dropped', async () => {
  const store = new FindingsStore(await sandbox(), tick);
  const reach = { status: 'entry' as const, function: 'resolveHostIps', chains: [[{ file: 'src/server.js', line: 3, code: 'x', inFunction: null, entry: 'route registration' }]], truncated: false, scanned: 4, note: 'a call chain reaches entry-like code' };
  const s = await store.saveReport(ROOT, report([fileReport([flow(), flow({ line: 5, code: 'other()' })])]), {
    trace: async (_f, line) => { if (line === 5) throw new Error('boom'); return reach; }
  });
  const byLine = new Map(s.created.map((f) => [f.line, f]));
  assert.deepEqual(byLine.get(90)!.reach, reach);
  assert.equal(byLine.get(5)!.reach!.status, 'unknown');
  assert.match(byLine.get(5)!.reach!.note, /caller trace failed: boom/);
  assert.match(formatSaveSummary(s, 'd'), /image\.js:90  reach: entry ←/);
  assert.match(formatFinding(byLine.get(90)!), /reach   : entry \(from resolveHostIps\)[\s\S]*server\.js:3 \[route registration\]/);
  assert.match(formatList(s.created, []), /reach entry/);
});

test('saveReport: a re-audit refreshes reach; an audit without tracing keeps the old one; no tracer means "not traced"', async () => {
  const store = new FindingsStore(await sandbox(), tick);
  const r1 = { status: 'no-callers' as const, function: 'f', chains: [], truncated: false, scanned: 1, note: 'n' };
  const r2 = { ...r1, status: 'callers' as const };
  const [f] = (await store.saveReport(ROOT, report([fileReport([flow()])]))).created;
  assert.equal(f!.reach, undefined);
  assert.match(formatFinding(f!), /reach   : not traced/);
  await store.saveReport(ROOT, report([fileReport([flow()])]), { trace: async () => r1 });
  assert.equal((await store.get(f!.id))!.reach!.status, 'no-callers');
  await store.saveReport(ROOT, report([fileReport([flow()])]), { trace: async () => r2 });
  assert.equal((await store.get(f!.id))!.reach!.status, 'callers');
  await store.saveReport(ROOT, report([fileReport([flow()])]));
  assert.equal((await store.get(f!.id))!.reach!.status, 'callers');
});

test('saveReport with a sibling search: stored, flagged in summary and list, shown in detail; a failing search is recorded', async () => {
  const store = new FindingsStore(await sandbox(), tick);
  const sib = { topics: ['ssrf' as const], localGuards: ['isInternalIp'], note: 'the project has other ssrf check(s) this file does not use',
    siblings: [{ file: 'src/shared/utils/urlGuard.js', topics: ['ssrf' as const], guards: [{ name: 'requirePublicUrl', line: 162, exported: true, lines: 9 }], usedBy: 5, strength: 20 }] };
  const s = await store.saveReport(ROOT, report([fileReport([flow(), flow({ line: 5, code: 'other()' })])]), {
    siblings: async (_f, text) => { if (text.startsWith('other()')) throw new Error('nope'); assert.match(text, /isInternalIp/); return sib; }
  });
  const byLine = new Map(s.created.map((f) => [f.line, f]));
  assert.deepEqual(byLine.get(90)!.siblings, sib);
  assert.match(byLine.get(5)!.siblings!.note, /sibling-guard search failed: nope/);
  assert.match(formatSaveSummary(s, 'd'), /image\.js:90.*⚑ other check: src\/shared\/utils\/urlGuard\.js/);
  assert.match(formatList(s.created, []), /⚑ other check exists/);
  assert.match(formatFinding(byLine.get(90)!), /siblings: .*\n.*urlGuard\.js \[ssrf\] — requirePublicUrl\(\); used by 5/);
  const [plain] = (await new FindingsStore(await sandbox(), tick).saveReport(ROOT, report([fileReport([flow()])]))).created;
  assert.match(formatFinding(plain!), /siblings: not searched/);
});

test('siblingsOnHolds: a HOLDS flow becomes a lead only on a strong sibling signal, and says it came from the code check', async () => {
  const strong = { topics: ['ssrf' as const], localGuards: ['isInternalIp'], note: 'n',
    siblings: [{ file: 'src/shared/utils/urlGuard.js', topics: ['ssrf' as const], guards: [{ name: 'requirePublicUrl', line: 1, exported: true, lines: 9 }], usedBy: 5, strength: 20 }] };
  const weak = { ...strong, siblings: [{ ...strong.siblings[0]!, usedBy: 1 }] };
  const notExported = { ...strong, siblings: [{ ...strong.siblings[0]!, guards: [{ name: 'isBlocked', line: 1, exported: false, lines: 5 }] }] };
  const holds = (line: number, code: string) => flow({ line, code, status: 'HOLDS', verification: undefined, verifyNote: undefined });
  const store = new FindingsStore(await sandbox(), tick);
  const s = await store.saveReport(ROOT, report([fileReport([holds(98, 'fetch(imageUrl)'), holds(10, 'a()'), holds(20, 'b()'), flow({ line: 30, code: 'gap()' })])]), {
    siblingsOnHolds: true,
    siblings: async (_f, text) => (text.startsWith('fetch') ? strong : text.startsWith('a()') ? weak : text.startsWith('b()') ? notExported : strong)
  });
  assert.deepEqual(s.created.map((f) => [f.line, f.origin]).sort(), [[30, 'model'], [98, 'sibling-check']]);
  const raised = s.created.find((f) => f.line === 98)!;
  assert.match(raised.history[0]!.note!, /sibling check \(model said HOLDS\)/);
  assert.match(formatSaveSummary(s, 'd'), /image\.js:98  \[code check — model said HOLDS\]/);
  assert.match(formatList(s.created, []), /code check, model said HOLDS/);
  assert.match(formatFinding(raised), /origin  : sibling check — the model judged this flow HOLDS/);
  // Off by default: HOLDS flows are never saved without siblingsOnHolds.
  const off = await new FindingsStore(await sandbox(), tick).saveReport(ROOT, report([fileReport([holds(98, 'fetch(imageUrl)')])]), { siblings: async () => strong });
  assert.equal(off.created.length, 0);
});

test('the "not proven" warning shows while a finding is open, not after it is confirmed or reported', async () => {
  const store = new FindingsStore(await sandbox(), tick);
  const [f] = (await store.saveReport(ROOT, report([fileReport([flow()])]))).created;
  assert.match(formatFinding(f!), /not a proven bug/);
  await store.setStatus(f!.id, 'triaged');
  const done = await store.setStatus(f!.id, 'confirmed', 'PoC in VM');
  assert.doesNotMatch(formatFinding(done), /not a proven bug/);
});

test('setAdvisories: stored and shown, status untouched, kept when the finding is re-audited', async () => {
  const store = new FindingsStore(await sandbox(), tick);
  const [f] = (await store.saveReport(ROOT, report([fileReport([flow()])]))).created;
  assert.match(formatFinding(f!), /advisories: not checked — \/advisories/);
  const adv = { status: 'checked' as const, sources: ['npm package media-router'], total: 1, checkedAt: '2026-11-15T00:00:00.000Z', note: '1 advisory(ies) about this kind of bug in the same place',
    matches: [{ ghsa: 'GHSA-aaaa-bbbb-cccc', summary: 'SSRF', severity: 'high', url: 'u', label: 'possible-incomplete-fix' as const, why: ['same weakness (CWE-918)'] }] };
  const saved = await store.setAdvisories(f!.id.slice(0, 6), adv);
  assert.equal(saved.status, 'lead');
  assert.match(formatFinding(saved), /POSSIBLE INCOMPLETE FIX: GHSA-aaaa-bbbb-cccc/);
  assert.match(formatList([saved], []), /⚠ possible incomplete fix/);
  await store.saveReport(ROOT, report([fileReport([flow()])]));
  assert.deepEqual((await store.get(f!.id))!.advisories, adv);
});
