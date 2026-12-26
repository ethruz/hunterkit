import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { findSiblingGuards, formatSiblings, sinkTopics } from '../src/engine/SiblingGuards';
import { candidatePaths, parseLocalImports } from '../src/engine/HelperContext';
import { ProjectFileReader } from '../src/tools/ProjectFileReader';

const sandboxes: string[] = [];
after(async () => {
  for (const d of sandboxes) await fs.rm(d, { recursive: true, force: true });
});
async function project(files: Record<string, string>) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-sib-'));
  sandboxes.push(root);
  for (const [f, src] of Object.entries(files)) {
    await fs.mkdir(path.join(root, path.dirname(f)), { recursive: true });
    await fs.writeFile(path.join(root, f), src);
  }
  const reader = new ProjectFileReader(root);
  return { root, run: (file: string, flowText: string, list = Object.keys(files)) =>
    findSiblingGuards(file, flowText, { files: list, read: (p) => reader.execute({ filePath: p }) }) };
}

// Fixture project: a weak local check, a shared guard module imported via the '@/' alias.
const GUARD = [
  'const BLOCKED = new Set(["localhost"]);',
  'function isBlockedIpv6(h) {',
  '  return h === "::" || h === "::1" || h.startsWith("fe80") || h.startsWith("fc");',
  '}',
  'function isBlockedHost(host) {',
  '  if (BLOCKED.has(host)) return true;',
  '  if (host.startsWith("127.") || host.startsWith("10.") || host.startsWith("192.168.") || host === "0.0.0.0") return true;',
  '  return isBlockedIpv6(host);',
  '}',
  'export function requirePublicUrl(raw) {',
  '  const u = new URL(raw);',
  '  if (isBlockedHost(u.hostname)) throw new Error("private address");',
  '}',
  'export async function requirePublicUrlResolved(raw) {',
  '  const { address } = await lookup(new URL(raw).hostname);',
  '  if (isBlockedHost(address)) throw new Error("private address");',
  '}'
].join('\n');
const GUARD_APP = {
  'core/concerns/image.js': [
    'function isInternalIp(ip) {',
    '  if (ip === "::1" || ip.startsWith("fc") || ip.startsWith("fe80")) return true;',
    '  return ip.startsWith("127.") || ip.startsWith("10.");',
    '}',
    'export async function fetchImage(url) {',
    '  const rec = await lookup(new URL(url).hostname);',
    '  if (isInternalIp(rec.address)) return null;',
    '  return fetch(url);',
    '}'
  ].join('\n'),
  'src/shared/utils/urlGuard.js': GUARD,
  'src/app/api/validate/route.js': "import { requirePublicUrl } from '@/shared/utils/urlGuard.js';\nexport async function POST(req) { requirePublicUrl((await req.json()).url); }\n",
  'src/sse/fetch.js': "import { requirePublicUrlResolved } from '@/shared/utils/urlGuard';\nexport const f = (u) => requirePublicUrlResolved(u);\n",
  'src/lib/tunnel/detect.js': 'export function isLoopbackUrl(u) {\n  return new URL(u).hostname === "localhost";\n}\n',
  'src/ui/format.js': 'export function isValidColor(c) {\n  return /^#[0-9a-f]{6}$/.test(c);\n}\n',
  'tests/unit/guard.test.js': "export function isPrivateHostForTest(h) {\n  return h === '127.0.0.1' || h === '::1' || h.startsWith('10.');\n}\n"
};

test('the shared SSRF guard (imported via @/) is found first, with its exports and real usage count', async () => {
  const p = await project(GUARD_APP);
  const r = await p.run('core/concerns/image.js', 'if (isInternalIp(rec.address)) return null;\nfetch(url)');
  assert.deepEqual(r.topics, ['ssrf']);
  assert.deepEqual(r.localGuards, ['isInternalIp']);
  const first = r.siblings[0]!;
  assert.equal(first.file, path.normalize('src/shared/utils/urlGuard.js'));
  assert.deepEqual(first.guards.map((g) => g.name), ['requirePublicUrl', 'requirePublicUrlResolved']);
  assert.equal(first.usedBy, 2); // both via the '@/' alias
  const files = r.siblings.map((s) => s.file);
  assert.ok(!files.includes(path.normalize('src/ui/format.js')), 'a guard for another kind of input is not a sibling');
  assert.ok(!files.some((f) => f.startsWith('tests')), 'test helpers are not siblings');
  const out = formatSiblings(r).join('\n');
  assert.match(out, /does not use/);
  assert.match(out, /Not a verdict on which is stronger/);
});

test('a guard module the flagged file already imports is not reported as unused', async () => {
  const p = await project({ ...GUARD_APP, 'core/concerns/image.js': "import { requirePublicUrl } from '../../src/shared/utils/urlGuard.js';\nexport async function f(u) {\n  requirePublicUrl(u);\n  return fetch(u);\n}\n" });
  const r = await p.run('core/concerns/image.js', 'fetch(u)');
  assert.ok(r.localGuards.includes('requirePublicUrl'));
  assert.ok(!r.siblings.some((s) => s.file.endsWith('urlGuard.js')));
});

test('nothing similar in the project: says so, never "safe"; unknown topic: not searched; non-JS: not searched', async () => {
  const p = await project({ 'a.js': 'export function go(u) {\n  return fetch(u);\n}\n', 'b.js': 'export const x = 1;\n' });
  const none = await p.run('a.js', 'fetch(u)');
  assert.equal(none.siblings.length, 0);
  assert.match(none.note, /no other ssrf checks found/);
  assert.doesNotMatch(none.note, /safe/i);
  const unknown = await p.run('a.js', 'doSomething(x)');
  assert.match(unknown.note, /could not tell what kind of check/);
  const py = await (await project({ 'a.py': 'x' })).run('a.py', 'requests.get(u)');
  assert.match(py.note, /JS\/TS only/);
});

test('sinkTopics: the sink text decides which checks are relevant', () => {
  assert.deepEqual(sinkTopics('await fetch(imageUrl)'), ['ssrf']);
  assert.deepEqual(sinkTopics('res.redirect(req.query.next)'), ['redirect']);
  assert.deepEqual(sinkTopics('fs.readFile(path.join(root, name))'), ['path']);
  assert.deepEqual(sinkTopics('execFile("git", args)'), ['command']);
  assert.deepEqual(sinkTopics('x + y'), []);
});

test('sinkTopics: an HTTP client redirect setting is not an open-redirect sink', () => {
  assert.deepEqual(sinkTopics('const response = await fetch(imageUrl, { signal: fetchSignal, redirect: "manual", dispatcher });'), ['ssrf']);
  assert.deepEqual(sinkTopics("axios.get(u, { maxRedirects: 0 })"), ['ssrf']);
  assert.deepEqual(sinkTopics("got(u, { followRedirect: false })"), ['ssrf']);
  assert.deepEqual(sinkTopics("requests.get(u, allow_redirects=False)"), ['ssrf']);
  // Real redirect sinks still count, also next to a fetch.
  assert.deepEqual(sinkTopics('res.redirect(await fetch(u).then((r) => r.url))'), ['ssrf', 'redirect']);
  assert.deepEqual(sinkTopics("res.setHeader('Location', next)"), ['redirect']);
  assert.deepEqual(sinkTopics('function isSafeRedirect(target) {'), ['redirect']);
  // The flagged code can include the comment above the line.
  assert.deepEqual(sinkTopics('// redirect:"manual" prevents a public URL redirecting to a private one (SSRF bypass).\nconst response = await fetch(imageUrl, { signal: fetchSignal, redirect: "manual", dispatcher });'), ['ssrf']);
  assert.deepEqual(sinkTopics('/* follows redirects */ fetch(u)\n# redirect note'), ['ssrf']);
  assert.deepEqual(sinkTopics("res.redirect('https://example.com/next')"), ['redirect'], 'a URL with // is not a comment');
});

test('alias imports: "@/x" and "~/x" are parsed and resolve to src/x then x; "@scope/pkg" and alias traversal are not', () => {
  const imps = parseLocalImports("import { a } from '@/lib/a.js';\nimport b from '~/b';\nimport { c } from '@scope/pkg';\nconst { d } = require('@/d');\n");
  assert.deepEqual(imps.map((i) => i.specifier), ['@/lib/a.js', '~/b', '@/d']);
  assert.deepEqual(candidatePaths('src/app/x.js', '@/lib/a.js').map(path.normalize).slice(0, 3),
    ['src/lib/a.js', 'src/lib/a.ts', 'src/lib/a.tsx'].map(path.normalize));
  assert.ok(candidatePaths('src/app/x.js', '@/lib/a.js').map(path.normalize).includes(path.normalize('lib/a.js')));
  assert.deepEqual(candidatePaths('x.js', '@/../etc/passwd'), []);
  assert.deepEqual(candidatePaths('x.js', '@/'), []);
  assert.ok(candidatePaths('x.js', '@/conf.json').every((c) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(c)), 'still only source files');
  assert.ok(!candidatePaths('x.js', '@/conf.json').map(path.normalize).includes(path.normalize('src/conf.json')));
});
