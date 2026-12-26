import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { fileState, formatCoverage, formatScan, nextFiles, parseScanCommand, SCAN_MAX_BYTES, scanProject, ScanStore } from '../src/engine/ProjectScan';

const dirs: string[] = [];
after(async () => { for (const d of dirs) await fs.rm(d, { recursive: true, force: true }); });
const tmp = async () => { const d = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-scan-')); dirs.push(d); return d; };

const APP: Record<string, string> = {
  'src/routes/invoices.js': "import { getInvoice } from '../services/invoices.js';\nrouter.get('/invoices/:id', async (req, res) => { res.json(await getInvoice(req.params.id)); });\n",
  'src/services/invoices.js': "import { execFile } from 'child_process';\nexport async function getInvoice(id) { execFile('pdf', [id]); return db.invoice.findUnique({ where: { id } }); }\n",
  'src/lib/lonely.js': "import { execFile } from 'child_process';\nexport function run(x) { execFile('ls', [x]); }\n",
  'src/util/format.js': 'export const pad = (s) => s.padStart(2);\n',
  'src/ui/Card.tsx': "'use client';\nexport function Card() { const [a] = useState(0); fetch('/api/x'); return null; }\n",
  'src/comment.js': "// eval(req.body.code)\nexport const a = 1;\n",
  'examples/demo.js': "app.get('/x/:id', (req, res) => { eval(req.query.code); });\n",
  'test/invoices.test.js': "eval(req.body);\n",
  'src/vendor.min.js': 'eval(req.body)',
  'src/big.go': 'package x\nfunc H(w http.ResponseWriter, r *http.Request) { exec.Command(r.FormValue("c")) }\n'
};
const scanApp = (files = APP) => scanProject({ files: Object.keys(files), read: async (f) => files[f]! });
const of = (s: Awaited<ReturnType<typeof scanApp>>, f: string) => s.files.find((x) => x.file === f)!;

test('ranking: input, ids and sinks go first; plain helpers, demos and browser code go last', async () => {
  const s = await scanApp();
  assert.ok(of(s, 'src/routes/invoices.js').score > of(s, 'src/util/format.js').score);
  assert.ok(of(s, 'src/services/invoices.js').score > of(s, 'src/lib/lonely.js').score, 'a sink one import from request input beats an unreachable one');
  assert.match(of(s, 'src/services/invoices.js').reasons.join('|'), /1 import away from request input/);
  assert.match(of(s, 'src/routes/invoices.js').reasons.join('|'), /takes request input/);
  assert.match(of(s, 'src/routes/invoices.js').reasons.join('|'), /1 takes an object id/);
  assert.equal(of(s, 'src/util/format.js').score, 0);
  assert.equal(of(s, 'src/comment.js').score, 0, 'comments carry no signal');
  assert.ok(of(s, 'examples/demo.js').score < of(s, 'src/routes/invoices.js').score);
  assert.ok(of(s, 'src/ui/Card.tsx').score < of(s, 'src/lib/lonely.js').score);
});

test('ranking: test and generated files are left out and counted; the order is the same every run', async () => {
  const s = await scanApp();
  assert.deepEqual([s.tests, s.generated], [1, 1]);
  assert.ok(!s.files.some((f) => /test|min/.test(f.file)));
  const reversed = Object.fromEntries(Object.entries(APP).reverse());
  assert.deepEqual((await scanApp(reversed)).files.map((f) => f.file), s.files.map((f) => f.file));
});

test('an unreadable file is counted, never silently dropped', async () => {
  const s = await scanProject({ files: ['a.js', 'b.js'], read: async (f) => { if (f === 'b.js') throw new Error('refused'); return 'eval(x)'; } });
  assert.equal(s.unreadable, 1);
  assert.match(formatScan(s, { root: '/x', files: {} }), /1 unreadable/);
});

test('files /audit cannot read are ranked but marked for reading by hand', async () => {
  const s = await scanApp({ ...APP, 'src/huge.js': 'eval(req.body);' + ' '.repeat(SCAN_MAX_BYTES) });
  const state = { root: '/x', files: {} };
  for (const f of ['src/big.go', 'src/huge.js']) {
    assert.ok(of(s, f).score > 0);
    assert.equal(fileState(of(s, f), state), 'by-hand');
    assert.ok(!nextFiles(s, state, 100).some((x) => x.file === f));
  }
});

test('progress: reviewed files leave the queue, a changed file comes back, a failed one never left', async () => {
  const store = new ScanStore(await tmp());
  const s = await scanApp();
  const [a, b, c] = nextFiles(s, await store.load('/app'), 3);
  await store.record('/app', [{ file: a!.file, sha: a!.sha, verdict: 'NO_FLOWS' }, { file: b!.file, sha: 'old', verdict: 'GAP' }, { file: c!.file, sha: c!.sha, verdict: 'ERROR' }]);
  const state = await store.load('/app');
  assert.equal(fileState(a!, state), 'reviewed');
  assert.equal(fileState(b!, state), 'changed');
  assert.equal(fileState(c!, state), 'pending', 'an error is not a review');
  assert.deepEqual(nextFiles(s, state, 2).map((f) => f.file), [b!.file, c!.file]);
  assert.deepEqual((await store.load('/other')).files, {}, 'projects do not share progress');
  await store.reset('/app');
  assert.deepEqual((await store.load('/app')).files, {});
});

test('progress file: owner-only; a damaged one is an error, not "nothing reviewed"', async () => {
  const d = await tmp();
  const store = new ScanStore(d);
  await store.record('/app', [{ file: 'a.js', sha: 'x', verdict: 'HOLDS' }]);
  const f = path.join(d, 'scans', (await fs.readdir(path.join(d, 'scans')))[0]!);
  if (process.platform !== 'win32') assert.equal((await fs.stat(f)).mode & 0o777, 0o600);
  await fs.writeFile(f, '{ nope');
  await assert.rejects(store.load('/app'), /damaged/);
});

test('report: says what is left and never calls anything safe', async () => {
  const s = await scanApp();
  const out = formatScan(s, { root: '/x', files: {} }, { top: 2 });
  assert.match(out, /Coverage: 0 of \d+ file\(s\) reviewed \(0%\), \d+ to do/);
  assert.match(out, /… \d+ more \(--top \d+\)/);
  assert.match(out, /not a verdict/);
  assert.match(formatCoverage(s, { root: '/x', files: {} }), /next: src\/routes\/invoices\.js/);
  assert.doesNotMatch(out, /\bsafe\b|no vulnerabilities/i);
});

test('/scan options: numbers are optional for --audit; typos and bad numbers are errors', () => {
  assert.deepEqual(parseScanCommand(''), { target: '.', top: 20, audit: 0, reset: false });
  assert.deepEqual(parseScanCommand('server --audit --top 5'), { target: 'server', top: 5, audit: 10, reset: false });
  assert.equal(parseScanCommand('--audit 25').audit, 25);
  assert.equal(parseScanCommand('--reset').reset, true);
  for (const bad of ['--top', '--top 0', '--audit 0', '--audit 999', '--audti', 'a b']) assert.throws(() => parseScanCommand(bad), /Usage: \/scan/, bad);
});
