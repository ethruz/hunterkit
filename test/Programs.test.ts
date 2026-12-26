import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { classifyHost, formatProgram, formatProgramList, parseProgramAdd, parseRate, ProgramStore, tokenize } from '../src/engine/Programs';
import { parseHarCommand } from '../src/engine/HarMap';

const dirs: string[] = [];
after(async () => { for (const d of dirs) await fs.rm(d, { recursive: true, force: true }); });
async function store() {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-prog-'));
  dirs.push(d);
  return new ProgramStore(d, () => new Date('2026-11-22T00:00:00Z'));
}

test('classifyHost: out-of-scope wins over scope; wildcards; unlisted is the fail-closed default', () => {
  const p = { scope: ['*.initech.com', 'app.uma.money'], outOfScope: ['support.initech.com'] };
  assert.equal(classifyHost('api.initech.com', p), 'in');
  assert.equal(classifyHost('app.uma.money', p), 'in');
  assert.equal(classifyHost('support.initech.com', p), 'out', 'denylist beats the *.initech.com allow');
  assert.equal(classifyHost('evil.com', p), 'unlisted');
  assert.equal(classifyHost('initech.com', p), 'unlisted', '*.initech.com does not match the apex');
  assert.equal(classifyHost('', p), 'unlisted');
});

test('parseRate: requests/seconds and unit words; 45/min and 5/sec; junk throws', () => {
  assert.deepEqual(parseRate('45/60'), { requests: 45, perSeconds: 60 });
  assert.deepEqual(parseRate('45/min'), { requests: 45, perSeconds: 60 });
  assert.deepEqual(parseRate('5/sec'), { requests: 5, perSeconds: 1 });
  assert.deepEqual(parseRate('100/hour'), { requests: 100, perSeconds: 3600 });
  for (const bad of ['', 'fast', '45', '0/60', '45/', '/60']) assert.throws(() => parseRate(bad), /rate/i);
});

test('ProgramStore: the three real programs round-trip; merge updates; bad names and hosts refused', async () => {
  const s = await store();
  assert.deepEqual(await s.list(), []);
  // Acme — bug bounty platform, 45/min, required username header.
  const op = await s.save('acme', { scope: ['*.acme.com', 'events.acme.com'], outOfScope: ['support.acme.com', '*.acme-legacy.com'], rateLimit: { requests: 45, perSeconds: 60 }, headers: { 'X-Bounty-Username': 'hunter1', 'User-Agent': 'Mozilla/5.0 Bounty-Researcher/hunter1' } });
  assert.equal(op.name, 'acme');
  assert.equal(op.createdAt, '2026-11-22T00:00:00.000Z');
  assert.equal(classifyHost('my.acme.com', op), 'in');
  assert.equal(classifyHost('support.acme.com', op), 'out');
  // Lightspark — explicit in-scope only.
  await s.save('initech', { scope: ['app.initech.com', 'api.initech.com', 'app.uma.money', 'sandbox.striga.com'] });
  // Coca-Cola — open-ish, 5/sec, UA header.
  await s.save('globex', { scope: ['*.globex-drinks.com', '*.globex-milk.com'], rateLimit: { requests: 5, perSeconds: 1 }, headers: { 'UA-Bounty': 'hunter1' } });
  assert.deepEqual((await s.list()).map((p) => p.name), ['acme', 'globex', 'initech']);

  // Merge: updating scope keeps the headers and createdAt, bumps updatedAt.
  const s2 = new ProgramStore((s as any).dir, () => new Date('2026-11-23T00:00:00Z'));
  const up = await s2.save('acme', { scope: ['*.acme.com'] });
  assert.deepEqual(up.scope, ['*.acme.com']);
  assert.deepEqual(up.headers, op.headers, 'headers kept when only scope changes');
  assert.equal(up.createdAt, '2026-11-22T00:00:00.000Z');
  assert.equal(up.updatedAt, '2026-11-23T00:00:00.000Z');

  assert.equal(await s.delete('globex'), true);
  assert.equal(await s.delete('globex'), false);
  assert.equal(await s.get('nope'), null);
  for (const bad of ['../etc', 'a/b', 'a b', '']) await assert.rejects(s.save(bad, { scope: [] }), /program name/i);
  await assert.rejects(s.save('x', { scope: ['https://a.com/p'] }), /is not a host/);
});

test('ProgramStore: files are owner-only and the store is not confused by a stray file', async () => {
  const s = await store();
  await s.save('acme', { scope: ['a.com'] });
  const st = await fs.stat(path.join((s as any).dir, 'acme.json'));
  assert.equal(st.mode & 0o077, 0, 'no group/other permissions');
  await fs.writeFile(path.join((s as any).dir, 'notes.txt'), 'ignore me');
  assert.deepEqual((await s.list()).map((p) => p.name), ['acme']);
});

test('parseProgramAdd: scope/out/rate/header/note; repeated --header accumulates; errors are explicit', () => {
  const { name, patch } = parseProgramAdd(['acme', '--scope', '*.acme.com,events.acme.com', '--out', 'support.acme.com', '--rate', '45/min', '--header', 'X-Bounty-Username: hunter1', '--header', 'User-Agent: Mozilla/5.0', '--note', 'hard crypto program']);
  assert.equal(name, 'acme');
  assert.deepEqual(patch.scope, ['*.acme.com', 'events.acme.com']);
  assert.deepEqual(patch.outOfScope, ['support.acme.com']);
  assert.deepEqual(patch.rateLimit, { requests: 45, perSeconds: 60 });
  assert.deepEqual(patch.headers, { 'X-Bounty-Username': 'hunter1', 'User-Agent': 'Mozilla/5.0' });
  assert.equal(patch.notes, 'hard crypto program');
  assert.throws(() => parseProgramAdd([]), /Usage/);
  assert.throws(() => parseProgramAdd(['a', '--rate', 'fast']), /rate/i);
  assert.throws(() => parseProgramAdd(['a', '--header', 'novalue']), /Name: value/);
  assert.throws(() => parseProgramAdd(['a', '--bogus', 'x']), /Unknown option/);
  assert.throws(() => parseProgramAdd(['../x', '--scope', 'a.com']), /valid program name/);
});

test('format: shows scope/rate/headers, says nothing is sent, never "safe"; terminal escapes stripped', () => {
  const p = { name: 'acme', scope: ['*.acme.com'], outOfScope: ['blog.acme.com'], rateLimit: { requests: 45, perSeconds: 60 }, headers: { 'X-User': 'hunter1\u001b[31m' }, createdAt: 'x', updatedAt: 'y' };
  const out = formatProgram(p);
  assert.match(out, /scope\s+: \*\.acme\.com/);
  assert.match(out, /out of scope: blog\.acme\.com/);
  assert.match(out, /rate limit\s+: 45\/60s \(~0\.75\/s\)/);
  assert.match(out, /nothing is sent/);
  assert.doesNotMatch(out, /\bsafe\b/i);
  assert.ok(!out.includes('\u001b'), 'terminal escapes cleaned from stored header values');
  assert.match(formatProgramList([p]), /acme\s+1 in-scope, 1 out, 45\/60s/);
  assert.match(formatProgramList([]), /No programs yet/);
});

test('/har --program is parsed and is mutually usable with --scope', () => {
  assert.equal(parseHarCommand('x.har --program initech --js').program, 'initech');
  assert.equal(parseHarCommand('x.har --scope a.com').program, undefined);
  assert.throws(() => parseHarCommand('x.har --program'), /--program needs a name/);
});

test('tokenize: a quoted header value with spaces stays one word (User-Agent) — the REPL path', () => {
  assert.deepEqual(tokenize('add op --header "User-Agent: Mozilla/5.0 Bounty-Researcher/hunter1" --rate 45/min'),
    ['add', 'op', '--header', 'User-Agent: Mozilla/5.0 Bounty-Researcher/hunter1', '--rate', '45/min']);
  const { patch } = parseProgramAdd(tokenize('op --scope *.acme.com --header "User-Agent: Mozilla/5.0 Bounty-Researcher/hunter1"'));
  assert.deepEqual(patch.headers, { 'User-Agent': 'Mozilla/5.0 Bounty-Researcher/hunter1' });
  assert.deepEqual(tokenize('  '), []);
});
