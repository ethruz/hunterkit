import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'child_process';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { buildDraftInput, UNVERIFIED_MARKER } from '../src/engine/DraftExport';
import { Finding, FindingsStore } from '../src/engine/FindingsStore';

const ROOT = path.resolve(__dirname, '..');
const dirs: string[] = [];
after(async () => { for (const d of dirs) await fs.rm(d, { recursive: true, force: true }); });

const base: Finding = {
  schema: 1, id: 'f4c44e37273c', status: 'confirmed', root: '/p/media-router', file: 'core/media/image.js', line: 98,
  code: 'const response = await fetch(imageUrl, { dispatcher });', input: 'imageUrl from the request body', sink: 'fetch() destination',
  checks: ['isInternalIp on resolved records'], reason: 'isInternalIp misses "0.0.0.0"', verification: 'confirmed', model: 'deepseek', trusted: true,
  firstSeen: 't', lastSeen: 't', seen: 1,
  history: [
    { at: 't1', from: null, to: 'lead', note: 'reported by /audit' },
    { at: 't2', from: 'lead', to: 'triaged' },
    { at: 't3', from: 'triaged', to: 'confirmed', note: 'PoC in VM: connect to 0.0.0.0 reached a loopback listener' }
  ],
  reach: { status: 'entry', function: 'loadImageData', truncated: false, scanned: 10, note: 'n', chains: [
    [{ file: 'core/media/prefetch.js', line: 89, code: 'x', inFunction: 'prefetchRemoteImageSet' },
     { file: 'core/handlers/upload.js', line: 191, code: 'y', inFunction: 'handleUpload', entry: 'request-handler signature' }],
    [{ file: 'core/executors/github.js', line: 149, code: 'z', inFunction: 'execute', loose: true }]
  ] },
  siblings: { topics: ['ssrf'], localGuards: ['isInternalIp'], note: 'n', siblings: [
    { file: 'src/shared/utils/urlGuard.js', topics: ['ssrf'], guards: [{ name: 'requirePublicUrlResolved', line: 172, exported: true, lines: 20 }], usedBy: 5, strength: 30 }] },
  advisories: { status: 'checked', sources: ['npm package media-router'], total: 5, checkedAt: 't', note: 'n', matches: [
    { ghsa: 'GHSA-2222-3333-4444', cve: 'CVE-2026-00001', summary: 'Image prefetch follows private addresses, allowing SSRF', severity: 'high', url: 'u', label: 'possible-incomplete-fix', why: [], versionNote: 'patched 2.5.2' },
    { ghsa: 'GHSA-5555-6666-7777', summary: 'Cloud region SSRF', severity: 'medium', url: 'u', label: 'related', why: [] }] }
};

test('a lead or triaged finding cannot be drafted — a model judgment is not evidence', () => {
  for (const status of ['lead', 'triaged', 'rejected'] as const) {
    assert.throws(() => buildDraftInput({ ...base, status }), /only confirmed or reported findings can be drafted/);
  }
});

test('confirmed finding → drafter input: facts HunterKit has; no invented steps, traffic or impact', () => {
  const d = buildDraftInput(base, { repo: 'acme/media-router', program: 'GitHub private advisory' });
  assert.equal(d.asset, 'acme/media-router — core/media/image.js:98 (loadImageData)');
  assert.equal(d.vuln_type, 'SSRF (Server-Side Request Forgery)');
  assert.equal(d.program, 'GitHub private advisory');
  assert.deepEqual(d.steps, []);
  assert.equal((d as any).impact, undefined);
  assert.equal((d as any).http_request, undefined);
  // The model's explanation is not the hunter's summary: it sits in the notes, marked unverified.
  assert.doesNotMatch(d.summary!, /isInternalIp misses/);
  assert.match(d.notes!, /Tool analysis \(UNVERIFIED — the model's explanation; a lead to check, not evidence.*\): isInternalIp misses "0.0.0.0"/);
  assert.match(d.notes!, /confirmed: PoC in VM: connect to 0.0.0.0 reached/);
  assert.match(d.notes!, /image\.js:98 \(loadImageData\) <- .*prefetch\.js:89 prefetchRemoteImageSet\(\) <- .*upload\.js:191 handleUpload\(\)/);
  assert.doesNotMatch(d.notes!, /github\.js:149/, 'name-only call chains are not presented as facts');
  assert.match(d.notes!, /Possible fix: the project already has src\/shared\/utils\/urlGuard\.js \(requirePublicUrlResolved\(\)/);
  assert.match(d.notes!, /GHSA-2222-3333-4444 .*incomplete fix of it/);
  assert.doesNotMatch(d.notes!, /GHSA-5555/, '"related" advisories are not presented as the same bug');
});

test('gaps are said, not hidden: advisories not checked, fallback model, unknown bug type', () => {
  const { advisories: _a, siblings: _s, ...rest } = base;
  const d = buildDraftInput({ ...rest, trusted: false, sink: 'doThing()', code: 'doThing(x)', reason: 'unclear' } as Finding);
  assert.match(d.notes!, /advisories were not checked \(run \/advisories/);
  assert.match(d.notes!, /FALLBACK MODEL/);
  assert.match(d.vuln_type, /Unclassified/);
});

test('every exported field exists in the Python Finding model (src/models.py) — the drafter will accept it', () => {
  const py = execFileSync('python3', ['-c', 'import ast,sys\nt=ast.parse(open(sys.argv[1]).read())\nc=[n for n in t.body if isinstance(n,ast.ClassDef) and n.name=="Finding"][0]\nprint(" ".join(s.target.id for s in c.body if isinstance(s,ast.AnnAssign)))', path.join(ROOT, 'src', 'models.py')]).toString().trim().split(' ');
  for (const k of Object.keys(buildDraftInput(base, { repo: 'a/b', program: 'p' }))) assert.ok(py.includes(k), `${k} is not a Finding field`);
});

test('writeDraftInput: owner-only JSON next to the findings, never listed as a finding', async () => {
  const dir = path.join(await fs.mkdtemp(path.join(os.tmpdir(), 'hk-draft-')), 'findings');
  dirs.push(path.dirname(dir));
  const store = new FindingsStore(dir);
  await fs.mkdir(dir, { recursive: true });
  await fs.writeFile(path.join(dir, `${base.id}.json`), JSON.stringify(base));
  const out = await store.writeDraftInput(base.id.slice(0, 6), buildDraftInput(base));
  assert.equal(out, path.join(dir, `${base.id}.draft-input.json`));
  assert.equal(JSON.parse(await fs.readFile(out, 'utf-8')).vuln_type, 'SSRF (Server-Side Request Forgery)');
  if (process.platform !== 'win32') assert.equal((await fs.stat(out)).mode & 0o777, 0o600);
  const { findings, unreadable } = await store.list();
  assert.deepEqual([findings.length, unreadable.length], [1, 0]);
});

test('every Python file parses as Python 3.10 (the oldest supported version)', () => {
  const files = execFileSync('git', ['ls-files', '*.py'], { cwd: ROOT }).toString().trim().split('\n').filter(Boolean);
  assert.ok(files.includes('src/cli.py'));
  const check = 'import ast,sys\nbad=[]\nfor f in sys.argv[1:]:\n  try: ast.parse(open(f).read(), f, feature_version=(3,10))\n  except SyntaxError as e: bad.append(f"{f}:{e.lineno}: {e.msg}")\nprint("\\n".join(bad))';
  const out = execFileSync('python3', ['-c', check, ...files], { cwd: ROOT }).toString().trim();
  assert.equal(out, '', out);
});

test('CLI without any model keys: local commands work, /audit and prompts say why they cannot run', { timeout: 60_000 }, async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-nomodel-'));
  dirs.push(dir);
  const env = { ...process.env, NODE_NO_WARNINGS: '1', HUNTERKIT_FINDINGS_DIR: dir };
  for (const k of ['GEMINI_API_KEY', 'HUNTERKIT_BASE_URL', 'HUNTERKIT_API_KEY', 'HUNTERKIT_MODELS']) delete (env as any)[k];
  const out = await new Promise<string>((resolve, reject) => {
    const child = execFile(path.join(ROOT, 'node_modules', '.bin', 'tsx'), [path.join(ROOT, 'src', 'cli.ts')], { cwd: ROOT, env, timeout: 50_000 },
      (err, stdout) => (err && !stdout ? reject(err) : resolve(stdout)));
    child.stdin!.end('/findings\n/audit src\n/authz --mac 30\n/authz\nhello there\nexit\n');
  });
  assert.match(out, /No model: no model keys in this shell/);
  assert.match(out, /Ready without a model/);
  assert.match(out, /Works now: \/routes,/);
  assert.match(out, /No findings\./);
  assert.match(out, /\/audit needs a model/);
  assert.match(out, /Unknown option --mac/);
  assert.doesNotMatch(out, /\/authz needs a model/, 'without keys /authz now runs a code-only pass, not a refusal');
  assert.match(out, /code only, no model|Code-only authz|no .*routes|object id/i);
  assert.match(out, /Prompts need a model/);
  assert.match(out, /Session token usage/);
  assert.doesNotMatch(out, /Sending Request/);
});

test('bug type comes from the flagged code, not from words in a sibling guard file', () => {
  const withRedirectWords = { ...base, siblings: { ...base.siblings!, topics: ['ssrf', 'redirect'] as any } };
  assert.equal(buildDraftInput(withRedirectWords).vuln_type, 'SSRF (Server-Side Request Forgery)');
});

test('the unverified marker is the same string the Python check looks for', async () => {
  const py = await fs.readFile(path.join(ROOT, 'src', 'draft_check.py'), 'utf-8');
  assert.ok(py.includes(`UNVERIFIED_MARKER = "${UNVERIFIED_MARKER}"`));
});

test('Python unit tests (tests_py/, standard library only) pass', () => {
  const out = execFileSync('python3', ['-I', '-m', 'unittest', 'discover', '-s', 'tests_py', '-t', '.'], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  assert.ok(out !== undefined);
});
