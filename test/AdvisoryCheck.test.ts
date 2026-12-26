import { test, after } from 'node:test';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { ProjectFileReader } from '../src/tools/ProjectFileReader';
import assert from 'node:assert/strict';
import { Advisory, areaWords, checkAdvisories, cmpVersion, fetchAdvisories, FindingLike, formatAdvisories, githubRepoFromRemote, inRange, matchAdvisories, projectPackage } from '../src/engine/AdvisoryCheck';

// Made-up project and advisories.
const FINDING: FindingLike = {
  file: 'core/media/image.js',
  code: 'const response = await fetch(imageUrl, { signal: fetchSignal, redirect: "manual", dispatcher });',
  sink: 'fetch() outgoing HTTP request',
  reason: 'isInternalIp misses "0.0.0.0"',
  fn: 'loadImageData',
  topics: ['ssrf']
};
const SSRF_ADV: Advisory = {
  ghsa: 'GHSA-aaaa-bbbb-cccc', summary: 'SSRF in image fetching', severity: 'high', cwes: ['CWE-918'],
  description: 'loadImageData in core/media/image.js fetched any URL, reaching internal services.',
  url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', vulnerableRange: '< 2.5.80', patched: '2.5.80'
};
const OTHER_SSRF: Advisory = { ...SSRF_ADV, ghsa: 'GHSA-dddd-eeee-ffff', summary: 'SSRF in webhook test button', description: 'The webhook tester fetched internal addresses.' };
const XSS: Advisory = { ...SSRF_ADV, ghsa: 'GHSA-xxxx-yyyy-zzzz', summary: 'XSS in dashboard', cwes: ['CWE-79'], description: 'Cross-site scripting in image.js preview.' };

test('same kind of bug, same place, version already patched → possible incomplete fix', () => {
  const [m] = matchAdvisories(FINDING, [SSRF_ADV], '2.5.116');
  assert.equal(m!.label, 'possible-incomplete-fix');
  assert.ok(m!.why.some((w) => /CWE-918/.test(w)));
  assert.ok(m!.why.some((w) => /image\.js|loadImageData/.test(w)));
  assert.match(m!.versionNote!, /2\.5\.116 is outside the affected range.*flagged again after the fix/);
});

test('version in the affected range → likely duplicate; unknown version → likely duplicate with "check by hand"', () => {
  assert.equal(matchAdvisories(FINDING, [SSRF_ADV], '2.5.70')[0]!.label, 'likely-duplicate');
  const unknown = matchAdvisories(FINDING, [SSRF_ADV])[0]!;
  assert.equal(unknown.label, 'likely-duplicate');
  assert.match(unknown.versionNote!, /check the affected range by hand/);
});

test('same bug kind elsewhere is "related"; a different bug kind is not listed; ordering puts duplicates first', () => {
  const ms = matchAdvisories(FINDING, [OTHER_SSRF, XSS, SSRF_ADV], '2.5.70');
  assert.deepEqual(ms.map((m) => [m.ghsa, m.label]), [['GHSA-aaaa-bbbb-cccc', 'likely-duplicate'], ['GHSA-dddd-eeee-ffff', 'related']]);
});

test('a description that says SSRF in words counts even without a CWE', () => {
  const noCwe = { ...OTHER_SSRF, cwes: [], summary: 'Server-side request forgery via proxy' };
  assert.equal(matchAdvisories(FINDING, [noCwe])[0]!.label, 'related');
});

test('versions: compare and GitHub range syntax; an unreadable range is "unknown", not a guess', () => {
  assert.equal(cmpVersion('2.5.116', '2.5.80'), 1);
  assert.equal(cmpVersion('v1.2.0', '1.2'), 0);
  assert.equal(inRange('2.5.70', '< 2.5.80'), true);
  assert.equal(inRange('2.5.116', '< 2.5.80'), false);
  assert.equal(inRange('1.5.0', '>= 1.0.0, < 1.6.0'), true);
  assert.equal(inRange('2.0.0', '>= 1.0.0, < 1.6.0'), false);
  assert.equal(inRange('1.0.0', '1.x || 2.x'), null);
});

test('git remote: only owner/repo survives — a token in the URL is dropped; non-GitHub is null', () => {
  assert.equal(githubRepoFromRemote('https://user:ghp_SECRET@github.com/acme/media-router.git\n'), 'acme/media-router');
  assert.equal(githubRepoFromRemote('git@github.com:acme/media-router.git'), 'acme/media-router');
  assert.equal(githubRepoFromRemote('https://gitlab.com/a/b.git'), null);
});

type Call = { url: string; headers: Record<string, string> };
function fakeFetch(responses: Record<string, { status?: number; body?: unknown; throws?: string }>, calls: Call[]) {
  return async (url: string, init?: { headers?: Record<string, string> }) => {
    calls.push({ url, headers: init?.headers ?? {} });
    const key = Object.keys(responses).find((k) => url.includes(k));
    const r = key ? responses[key]! : { status: 404, body: { message: 'Not Found' } };
    if (r.throws) throw new Error(r.throws);
    return { ok: (r.status ?? 200) < 400, status: r.status ?? 200, json: async () => r.body };
  };
}
const raw = (a: Advisory, extra: object = {}) => ({
  ghsa_id: a.ghsa, summary: a.summary, description: a.description, severity: a.severity, html_url: a.url,
  cwes: a.cwes.map((c) => ({ cwe_id: c })), vulnerabilities: [{ package: { name: 'media-router' }, vulnerable_version_range: a.vulnerableRange, patched_versions: a.patched }], ...extra
});

test('fetch: npm package + repo sources, de-duplicated, withdrawn dropped; token only in the Authorization header', async () => {
  const calls: Call[] = [];
  const got = await fetchAdvisories({
    pkg: 'media-router', repo: 'acme/media-router', token: 'ghp_TESTTOKEN',
    fetchFn: fakeFetch({
      'affects=media-router': { body: [raw(SSRF_ADV), raw(XSS, { withdrawn_at: '2026-01-01' })] },
      'repos/acme/media-router/security-advisories': { body: [raw(SSRF_ADV), raw(OTHER_SSRF)] }
    }, calls)
  });
  assert.equal(got.error, undefined);
  assert.deepEqual(got.advisories.map((a) => a.ghsa).sort(), ['GHSA-aaaa-bbbb-cccc', 'GHSA-dddd-eeee-ffff']);
  assert.equal(got.advisories.find((a) => a.ghsa === SSRF_ADV.ghsa)!.vulnerableRange, '< 2.5.80');
  assert.equal(calls.length, 2);
  for (const c of calls) {
    assert.ok(!c.url.includes('ghp_TESTTOKEN'));
    assert.equal(c.headers.Authorization, 'Bearer ghp_TESTTOKEN');
  }
});

test('any failed source makes the result "not checked" — never "no advisories"', async () => {
  for (const resp of [{ status: 403 }, { status: 500 }, { throws: 'ENOTFOUND' }, { body: { message: 'not a list' } }]) {
    const r = await checkAdvisories(FINDING, {
      pkg: 'media-router', repo: 'acme/media-router', now: () => new Date('2026-11-15T00:00:00Z'),
      fetchFn: fakeFetch({ 'affects=media-router': { body: [raw(SSRF_ADV)] }, 'security-advisories': resp as any }, [])
    });
    assert.equal(r.status, 'not-checked');
    assert.equal(r.matches.length, 0);
    assert.match(r.note, /NOT checked/);
  }
  const rl = await checkAdvisories(FINDING, { pkg: 'media-router', fetchFn: fakeFetch({ 'affects=': { status: 403 } }, []) });
  assert.match(rl.note, /set GITHUB_TOKEN/);
});

test('bad package or repo names are refused before any request; nothing to look up is said plainly', async () => {
  const calls: Call[] = [];
  const f = fakeFetch({}, calls);
  assert.match((await fetchAdvisories({ pkg: 'media-router&affects=x', fetchFn: f })).error!, /not an npm package name/);
  assert.match((await fetchAdvisories({ repo: '../../x', fetchFn: f })).error!, /not an owner\/repo/);
  assert.match((await fetchAdvisories({ fetchFn: f })).error!, /pass --pkg or --repo/);
  assert.equal(calls.length, 0);
});

test('checked with no advisories says what was searched and what that does not prove', async () => {
  const r = await checkAdvisories(FINDING, { pkg: 'media-router', fetchFn: fakeFetch({ 'affects=media-router': { body: [] } }, []) });
  assert.equal(r.status, 'checked');
  assert.match(r.note, /no published advisories in npm package media-router — that does not rule out private reports/);
  const shown = formatAdvisories(await checkAdvisories(FINDING, { pkg: 'media-router', version: '2.5.116', fetchFn: fakeFetch({ 'affects=media-router': { body: [raw(SSRF_ADV)] } }, []) })).join('\n');
  assert.match(shown, /POSSIBLE INCOMPLETE FIX: GHSA-aaaa-bbbb-cccc/);
});

test('advisory text: no file names in the text — the title names the area; 2.5.116 > patched → possible incomplete fix', () => {
  // Title, CWEs, ranges; the description names no file or function.
  const real: Advisory = {
    ghsa: 'GHSA-2222-3333-4444', summary: 'media-router: Image prefetch follows private addresses, allowing SSRF to internal services', severity: 'high',
    cwes: ['CWE-367', 'CWE-918'], url: 'https://github.com/advisories/GHSA-2222-3333-4444', vulnerableRange: '<= 2.4.80', patched: '2.5.2',
    description: 'media-router fetches image URLs without checking the resolved address, reaching internal services.'
  };
  const withChain = { ...FINDING, callers: ['prefetchRemoteImageSet', 'handleUpload', 'prefetchImages', 'execute'] };
  const [m] = matchAdvisories(withChain, [real], '2.5.116');
  assert.equal(m!.label, 'possible-incomplete-fix');
  assert.ok(m!.why.some((w) => /same area \(title mentions .*image/.test(w)), m!.why.join(' | '));
  // Without any area overlap it stays "related" — a title naming another feature is not "same place".
  const other = { ...real, summary: 'media-router: webhook tester allows SSRF' };
  assert.equal(matchAdvisories(withChain, [other], '2.5.116')[0]!.label, 'related');
});

test('areaWords: file, function and callers split into feature words; generic words dropped', () => {
  assert.deepEqual(areaWords({ file: 'core/media/image.js', fn: 'loadImageData', callers: ['prefetchRemoteImageSet', 'handleUpload'] }).sort(),
    ['image', 'prefetch', 'remote', 'upload'].sort());
  assert.deepEqual(areaWords({ file: 'src/utils/index.ts', fn: 'handle', callers: ['execute'] }), []);
});

test('only the image-prefetch advisory is "possible incomplete fix", and it comes first', () => {
  const chain = { ...FINDING, callers: ['prefetchRemoteImageSet', 'handleUpload', 'prefetchImages', 'execute'] };
  const prefetchAdv: Advisory = { ghsa: 'GHSA-2222-3333-4444', summary: 'media-router: Image prefetch follows private addresses, allowing SSRF to internal services', severity: 'high',
    cwes: ['CWE-367', 'CWE-918'], url: 'u1', vulnerableRange: '<= 2.4.80', patched: '2.5.2',
    description: 'media-router fetches image URLs without checking the resolved address.' };
  // The description mentions an undici dispatcher.
  const cloudAdv: Advisory = { ghsa: 'GHSA-5555-6666-7777', summary: 'media-router: Cloud region injection allows authenticated SSRF with header forwarding', severity: 'medium',
    cwes: ['CWE-918'], url: 'u2', vulnerableRange: '<= 2.5.2', description: 'The region value is used to build the upstream URL and the request goes through the shared dispatcher.' };
  // Fixture: a non-SSRF advisory (its own CWE) whose text happens to say "internal services".
  const rce: Advisory = { ghsa: 'GHSA-8888-9999-2222', summary: 'Remote code execution via plugin arguments', severity: 'critical',
    cwes: ['CWE-78'], url: 'u3', vulnerableRange: '2.4.59', description: 'A spoofed Host header reaches internal services and plugin arguments run as commands.' };
  const ms = matchAdvisories(chain, [rce, cloudAdv, prefetchAdv], '2.5.116');
  assert.deepEqual(ms.map((m) => [m.ghsa, m.label]), [['GHSA-2222-3333-4444', 'possible-incomplete-fix'], ['GHSA-5555-6666-7777', 'related']]);
  assert.ok(ms[1]!.why.some((w) => /dispatcher \(weak\)/.test(w)), 'a variable name is shown as weak evidence, not as "same place"');
});

test('caller words alone need two matches: "remote" from a caller does not make a title the same feature', () => {
  const chain = { ...FINDING, file: 'src/a.js', fn: 'go', callers: ['prefetchRemoteImageSet'] };
  const one: Advisory = { ...SSRF_ADV, ghsa: 'GHSA-1111-1111-1111', summary: 'SSRF via remote MCP server URL', description: 'x' };
  const two: Advisory = { ...SSRF_ADV, ghsa: 'GHSA-2222-2222-2222', summary: 'SSRF in remote image prefetch', description: 'x' };
  const ms = matchAdvisories(chain, [one, two], '2.5.116');
  assert.equal(ms.find((m) => m.ghsa === one.ghsa)!.label, 'related');
  assert.equal(ms.find((m) => m.ghsa === two.ghsa)!.label, 'possible-incomplete-fix');
});

const pkgDirs: string[] = [];
after(async () => { for (const d of pkgDirs) await fs.rm(d, { recursive: true, force: true }); });
const fakeRead = (files: Record<string, string>) => async (p: string) => {
  if (!(p in files)) throw new Error('not available');
  return files[p]!;
};

test('package.json nearest the flagged file (some apps keep it in server/: /advisories said "nothing to look up")', async () => {
  // Real shape, through the root-locked reader.
  const d = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-pkg-'));
  pkgDirs.push(d);
  await fs.mkdir(path.join(d, 'server/src/routes'), { recursive: true });
  await fs.writeFile(path.join(d, 'server/package.json'), JSON.stringify({ name: 'acme-tasks-server', version: '1.4.0' }));
  const reader = new ProjectFileReader(d);
  assert.deepEqual(await projectPackage('server/src/routes/issues.js', (p) => reader.execute({ filePath: p })),
    { at: 'server/package.json', name: 'acme-tasks-server', version: '1.4.0' });
  // Monorepo: the package's own file wins over the root one.
  const mono = fakeRead({ 'package.json': '{"name":"root","private":true}', 'packages/api/package.json': '{"name":"@acme/api","version":"2.0.1"}' });
  assert.equal((await projectPackage('packages/api/src/x.ts', mono))!.at, 'packages/api/package.json');
  assert.equal((await projectPackage('packages/web/src/y.ts', mono))!.name, 'root');
});

test('package.json: private is still looked up (private app, advisories filed under npm media-router-app); broken files skipped', async () => {
  const priv = fakeRead({ 'package.json': JSON.stringify({ name: 'media-router-app', version: '2.5.116', private: true }) });
  assert.deepEqual(await projectPackage('core/media/image.js', priv), { at: 'package.json', name: 'media-router-app', version: '2.5.116' });
  const broken = fakeRead({ 'package.json': '{"name":"top","version":"1.0.0"}', 'server/package.json': '{ not json', 'node_modules/x/package.json': '{"name":"x"}' });
  assert.equal((await projectPackage('server/a.js', broken))!.name, 'top');
  assert.equal((await projectPackage('node_modules/x/lib/a.js', broken))!.name, 'top', 'a dependency is never the project');
  assert.equal(await projectPackage('a.py', fakeRead({})), null);
});
