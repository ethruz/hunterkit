import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { declaredFunction, enclosing, formatReach, traceCallers } from '../src/engine/CallerTrace';
import { ProjectFileReader } from '../src/tools/ProjectFileReader';

const sandboxes: string[] = [];
after(async () => {
  for (const d of sandboxes) await fs.rm(d, { recursive: true, force: true });
});

/** Writes a tiny project and returns a trace function over it (reads go through ProjectFileReader). */
async function project(files: Record<string, string>) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-trace-'));
  sandboxes.push(root);
  for (const [f, src] of Object.entries(files)) {
    await fs.mkdir(path.join(root, path.dirname(f)), { recursive: true });
    await fs.writeFile(path.join(root, f), src);
  }
  const reader = new ProjectFileReader(root);
  const read = (p: string) => reader.execute({ filePath: p });
  const lineOf = (f: string, needle: string) => files[f]!.split('\n').findIndex((l) => l.includes(needle)) + 1;
  return { root, read, lineOf, trace: (f: string, needle: string, extra: Partial<Parameters<typeof traceCallers>[2]> = {}) =>
    traceCallers(f, lineOf(f, needle), { files: Object.keys(files), read, ...extra }) };
}

// Fixture project: a guard in image.js, called from upload.js, called from a route.
const CHAIN_APP = {
  'core/media/image.js': [
    'function isInternalIp(ip) {',
    "  return ip === '::1' || ip.startsWith('fc');",
    '}',
    'async function resolveHostIps(host) {',
    '  const addrs = await lookup(host);',
    '  if (addrs.some(isInternalIp)) throw new Error("blocked");',
    '  return addrs;',
    '}',
    'export async function loadImageData(url) {',
    '  const ips = await resolveHostIps(new URL(url).hostname);',
    '  return fetchFrom(url, ips);',
    '}'
  ].join('\n'),
  'core/handlers/upload.js': [
    "import { loadImageData } from '../media/image.js';",
    'export async function handleUpload(body) {',
    '  for (const part of body.messages) {',
    '    if (part.image_url) {',
    '      part.data = await loadImageData(part.image_url.url);',
    '    }',
    '  }',
    '}'
  ].join('\n'),
  'src/server.js': [
    "const { handleUpload } = require('../core/handlers/upload.js');",
    "router.post('/v1/chat/completions', async (req, res) => {",
    '  res.json(await handleUpload(req.body));',
    '});'
  ].join('\n'),
  'src/unrelated.js': "export function loadImageData() {}\nloadImageData();\n"
};

test('flagged guard line → resolveHostIps → loadImageData → handleUpload → route', async () => {
  const p = await project(CHAIN_APP);
  const r = await p.trace('core/media/image.js', 'addrs.some(isInternalIp)');
  assert.equal(r.status, 'entry');
  assert.equal(r.function, 'resolveHostIps');
  const chain = r.chains[0]!;
  assert.deepEqual(chain.map((s) => [s.file, s.inFunction]), [
    ['core/media/image.js', 'loadImageData'],
    ['core/handlers/upload.js', 'handleUpload'],
    ['src/server.js', null]
  ]);
  assert.match(chain[2]!.entry!, /route registration|request data/);
  // A same-named function in a file that does not import image.js is not a caller.
  assert.ok(!r.chains.flat().some((s) => s.file === 'src/unrelated.js'));
  assert.match(formatReach(r).join('\n'), /handleUpload\(\).*server\.js:3/);
});

test('the flagged line inside a route callback is entry-like on its own', async () => {
  const p = await project({ 'app.js': "app.get('/r', (req, res) => {\n  res.redirect(req.query.next);\n});\n" });
  const r = await p.trace('app.js', 'res.redirect');
  assert.equal(r.status, 'entry');
  assert.equal(r.entry, 'route registration');
});

test('no callers: never "unreachable" — says what was not followed, and that exports may be called from outside', async () => {
  const p = await project({ 'lib.ts': 'export function run(cmd: string) {\n  exec(cmd);\n}\n', 'other.ts': 'export const x = 1;\n' });
  const r = await p.trace('lib.ts', 'exec(cmd)');
  assert.equal(r.status, 'no-callers');
  assert.equal(r.chains.length, 0);
  assert.equal(r.scanned, 2);
  assert.match(r.note, /exported/);
  assert.match(r.note, /Not proof it is unreachable/);
  assert.doesNotMatch(r.note, /\bsafe\b/i);
});

test('callers that never reach entry-like code: status callers, chain kept', async () => {
  const p = await project({
    'a.js': 'function inner(x) {\n  eval(x);\n}\nfunction outer() {\n  inner(CONFIG);\n}\nmodule.exports = { outer };\n'
  });
  const r = await p.trace('a.js', 'eval(x)');
  assert.equal(r.status, 'callers');
  assert.deepEqual(r.chains[0]!.map((s) => s.inFunction), ['outer']);
});

test('aliased ES import, CommonJS member call and default export are all followed', async () => {
  const p = await project({
    'sink.js': 'export default function doIt(v) {\n  exec(v);\n}\nexport function named(v) {\n  exec(v);\n}\n',
    'a.js': "import { named as n } from './sink.js';\nexport function h(req) {\n  n(req.body.x);\n}\n",
    'b.js': "const s = require('./sink');\nfunction g(req) {\n  s.named(req.query.y);\n}\n",
    'c.js': "import run from './sink.js';\nfunction k(req) {\n  run(req.params.z);\n}\n"
  });
  const named = await p.trace('sink.js', 'exec(v);'); // first exec: inside doIt (default)
  assert.equal(named.function, 'doIt');
  assert.deepEqual(named.chains.map((c) => c[0]!.file), ['c.js']);
  const r = await traceCallers('sink.js', 5, { files: ['sink.js', 'a.js', 'b.js', 'c.js'], read: p.read });
  assert.equal(r.function, 'named');
  assert.deepEqual(r.chains.map((c) => c[0]!.file).sort(), ['a.js', 'b.js']);
  assert.ok(r.chains.every((c) => c[0]!.entry === 'request data at the call'));
});

test('recursion and cycles end; the depth limit is reported as truncated', async () => {
  const p = await project({ 'r.js': 'function a(x) {\n  sink(x);\n  b(x);\n}\nfunction b(x) {\n  a(x);\n}\n' });
  const r = await p.trace('r.js', 'sink(x)');
  assert.equal(r.function, 'a');
  assert.ok(r.chains.length >= 1);
  const deep = await project({
    'd.js': ['function f0(x) {', '  sink(x);', '}', ...[1, 2, 3, 4, 5].flatMap((i) => [`function f${i}(x) {`, `  f${i - 1}(x);`, '}'])].join('\n')
  });
  const t = await deep.trace('d.js', 'sink(x)', { maxDepth: 3 });
  assert.equal(t.truncated, true);
  assert.equal(t.chains[0]!.length, 3);
});

test('method calls: this.m() is followed; obj.m() in another file is marked as a name match only', async () => {
  const p = await project({
    'svc.ts': 'export class Svc {\n  load(u: string) {\n    return fetch(u);\n  }\n  run(req) {\n    return this.load(req.body.u);\n  }\n}\n',
    'use.ts': "import { Svc } from './svc';\nexport function h(req) {\n  new Svc().load(req.query.u);\n}\n"
  });
  const r = await p.trace('svc.ts', 'fetch(u)');
  assert.equal(r.function, 'load');
  const sites = r.chains.map((c) => c[0]!);
  assert.ok(sites.some((s) => s.file === 'svc.ts' && s.inFunction === 'run' && !s.loose));
  assert.ok(sites.some((s) => s.file === 'use.ts' && s.loose));
});

test('reads go through the root-locked reader: a symlink to outside the project is never read', async () => {
  const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-outside-'));
  sandboxes.push(outside);
  await fs.writeFile(path.join(outside, 'evil.js'), "import { f } from './lib.js';\nf(req.body);\n");
  const p = await project({ 'lib.js': 'export function f(x) {\n  eval(x);\n}\n' });
  await fs.symlink(path.join(outside, 'evil.js'), path.join(p.root, 'evil.js'));
  const r = await traceCallers('lib.js', 2, { files: ['lib.js', 'evil.js'], read: p.read });
  assert.equal(r.status, 'no-callers');
  assert.equal(r.scanned, 1);
});

test('declaredFunction and enclosing: common declaration forms; module level is null', () => {
  assert.equal(declaredFunction('export async function go(a) {')?.name, 'go');
  assert.equal(declaredFunction('const go = async (a) => {')?.name, 'go');
  assert.equal(declaredFunction('const go = a => {')?.name, 'go');
  assert.equal(declaredFunction('exports.go = function (a) {')?.name, 'go');
  assert.equal(declaredFunction('  go: async (a) => {')?.name, 'go');
  assert.equal(declaredFunction('  async go(a: string): Promise<void> {')?.name, 'go');
  assert.equal(declaredFunction('  if (a) {'), null);
  assert.equal(declaredFunction('  for (const x of y) {'), null);
  const lines = ['const x = 1;', 'function f(a,', '  b) {', '  if (a) {', '    sink(b);', '  }', '}', 'sink(x);'];
  assert.equal(enclosing(lines, 5).name, 'f');
  assert.equal(enclosing(lines, 8).name, null);
});

test('non-JS/TS files are "unknown — not traced", never "no callers"', async () => {
  const p = await project({ 'a.py': 'def f(x):\n    os.system(x)\n' });
  const r = await p.trace('a.py', 'os.system');
  assert.equal(r.status, 'unknown');
  assert.match(r.note, /JS\/TS only/);
});

test('real-repo lessons: test files are counted not followed; it("…", () => {}) is not a function named "it"', async () => {
  assert.equal(declaredFunction("  it('blocks ::1', async () => {"), null);
  assert.equal(declaredFunction("describe('x', () => {"), null);
  const p = await project({
    'lib.js': 'export function f(x) {\n  eval(x);\n}\n',
    'tests/unit/lib.test.js': "import { f } from '../../lib.js';\nit('works', async () => {\n  f('a');\n});\n",
    'src/a.spec.ts': "import { f } from '../lib.js';\nf('b');\n",
    'route.js': "import { f } from './lib.js';\napp.post('/x', (req, res) => f(req.body.x));\n"
  });
  const r = await p.trace('lib.js', 'eval(x)');
  assert.equal(r.status, 'entry');
  assert.equal(r.testCalls, 2);
  assert.match(r.note, /2 call\(s\) from test files ignored/);
  assert.deepEqual(r.chains.map((c) => c[0]!.file), ['route.js']);
});

test('a name-only method match is shown but not followed (one shared method name must not flood the search)', async () => {
  const p = await project({
    'svc.ts': 'export class Svc {\n  execute(u: string) {\n    return fetch(u);\n  }\n}\n',
    'other.ts': "import { Svc } from './svc';\nexport class Other {\n  execute(x) {\n    return this.s.execute(x);\n  }\n}\n",
    'caller.ts': "import { Other } from './other';\nexport function go(req) {\n  return new Other().execute(req.body.u);\n}\n"
  });
  const r = await p.trace('svc.ts', 'fetch(u)');
  const loose = r.chains.filter((c) => c.some((s) => s.loose));
  assert.ok(loose.length >= 1);
  assert.ok(loose.every((c) => c[c.length - 1]!.loose), 'a chain never continues past a name-only match');
});

test('callers that import through the "@/" alias are followed (Next.js-style projects)', async () => {
  const p = await project({
    'src/lib/fetcher.js': 'export async function get(u) {\n  return fetch(u);\n}\n',
    'src/app/api/proxy/route.js': "import { get } from '@/lib/fetcher';\nexport async function GET(req) {\n  return get(new URL(req.url).searchParams.get('u'));\n}\n"
  });
  const r = await p.trace('src/lib/fetcher.js', 'fetch(u)');
  assert.equal(r.status, 'entry');
  assert.equal(r.chains[0]![0]!.file, 'src/app/api/proxy/route.js');
});
