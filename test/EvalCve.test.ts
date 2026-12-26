import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import path from 'path';
import { classify, evaluateModel, filterPairs, hitDailyLimit, loadExpected, pairKey, parseArgs, scorePairs, summarizeRuns, tally, Expected, FileResult } from '../scripts/eval-reviewer-lib';
import { FileReport, Flow } from '../src/engine/FileReviewer';
import { collectHelpers } from '../src/engine/HelperContext';
import { ProjectFileReader } from '../src/tools/ProjectFileReader';
import { missingEvals } from './evalFiles';

const NO_CVE = missingEvals('cve');

// Real npm advisories: each GHSA contributes the file before its fix (GAP) and after (HOLDS).
const DIR = path.resolve(__dirname, '..', 'evals', 'cve');

async function rawExpected(): Promise<Record<string, any>> {
  const raw = JSON.parse(await fs.readFile(path.join(DIR, 'expected.json'), 'utf-8'));
  return Object.fromEntries(Object.entries(raw).filter(([k]) => !k.startsWith('_')));
}

/** True if the source has a // or /* comment outside string and template literals. */
function hasComment(src: string): boolean {
  let quote: string | null = null;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '\\') i++; // escaped char outside a string, e.g. \/\/ in a regex literal
    else if (c === '"' || c === "'" || c === '`') quote = c;
    else if (c === '/' && (src[i + 1] === '/' || src[i + 1] === '*')) return true;
  }
  return false;
}

/** Every source file under the set, relative, with '/' separators. */
async function allSourceFiles(): Promise<string[]> {
  const out: string[] = [];
  const walk = async (dir: string) => {
    for (const e of await fs.readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) await walk(full);
      else if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(e.name)) out.push(path.relative(DIR, full).split(path.sep).join('/'));
    }
  };
  await walk(DIR);
  return out.sort();
}

test('cve set: layout — one reviewed file per fixture folder, at its real repo path; every other file is a listed helper', { skip: NO_CVE }, async () => {
  const raw = await rawExpected();
  const keys = Object.keys(raw).sort();
  const helpers = Object.values(raw).flatMap((e: any) => e.helpers ?? []).sort();
  assert.deepEqual(await allSourceFiles(), [...keys, ...helpers].sort(), 'no stray or missing files');
  const folders = keys.map((k) => k.split('/')[0]);
  assert.equal(new Set(folders).size, keys.length, 'one reviewed file per folder');
  for (const [k, e] of Object.entries(raw)) {
    for (const h of (e as any).helpers ?? []) assert.ok(h.startsWith(k.split('/')[0] + '/'), `${h} belongs to ${k}`);
  }
  // Top level: only the answers and where the files come from.
  const top = (await fs.readdir(DIR, { withFileTypes: true })).filter((e) => e.isFile()).map((e) => e.name);
  assert.deepEqual(top.sort(), ['expected.json', 'sources.json']);
});

test('cve set: a fixed file sees the helper that does its check (isLoginRedirectAllowed for the SAML relay state)', { skip: NO_CVE }, async () => {
  const key = Object.keys(await rawExpected()).find((k) => k.startsWith('saml-router-') && k.endsWith('saml.ts'))!;
  const src = await fs.readFile(path.join(DIR, key), 'utf-8');
  const reader = new ProjectFileReader(DIR);
  const h = await collectHelpers(key, src, src.split('\n'), 1, (p) => reader.execute({ filePath: p }));
  const shown = h.snippets.find((s) => s.name === 'isLoginRedirectAllowed');
  assert.ok(shown, `isLoginRedirectAllowed should be shown; missing: ${h.missing.join(', ')}`);
  assert.match(shown!.text, /export function isLoginRedirectAllowed\(/);
});

test('cve set: line numbers point at the anchor (the sink the fix protects)', { skip: NO_CVE }, async () => {
  const expected = await loadExpected(DIR);
  for (const [file, e] of Object.entries(expected)) {
    const lines = (await fs.readFile(path.join(DIR, file), 'utf-8')).split('\n');
    assert.ok(lines[e.line - 1]?.includes(e.anchor), `${file}:${e.line} should contain ${JSON.stringify(e.anchor)}`);
  }
});

test('cve set: each advisory is a pair — one GAP (before fix) and one HOLDS (after), same class and prefix', async () => {
  const raw = await rawExpected();
  const byGhsa = new Map<string, [string, any][]>();
  for (const entry of Object.entries(raw)) {
    const id = entry[1].ghsa;
    byGhsa.set(id, [...(byGhsa.get(id) ?? []), entry]);
  }
  assert.ok(byGhsa.size >= 8, `at least 8 advisories, got ${byGhsa.size}`);
  for (const [id, entries] of byGhsa) {
    assert.equal(entries.length, 2, `${id} has ${entries.length} files`);
    assert.deepEqual(entries.map(([, e]) => e.verdict).sort(), ['GAP', 'HOLDS'], id);
    assert.equal(entries[0]![1].class, entries[1]![1].class, id);
    assert.equal(pairKey(entries[0]![0]), pairKey(entries[1]![0]), id);
    assert.equal(entries[0]![0].replace(/^[^/]+\//, ''), entries[1]![0].replace(/^[^/]+\//, ''), `${id}: same repo path`);
  }
});

test('cve set: provenance recorded for every file (advisory id, package, fix commit)', async () => {
  for (const [file, e] of Object.entries(await rawExpected())) {
    assert.match(e.ghsa, /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/, file);
    assert.ok(typeof e.pkg === 'string' && e.pkg.length > 0, file);
    assert.match(e.commit, /^https:\/\/github\.com\/[^/]+\/[^/]+\/commit\/[0-9a-f]{40}$/, file);
  }
});

test('cve set: names and code give nothing away (neutral names, no comments — helpers included)', { skip: NO_CVE }, async () => {
  for (const file of Object.keys(await rawExpected())) {
    assert.doesNotMatch(file, /vuln|fix|safe|bug|secure|bad|good|cve|ghsa|patch/i, `file name ${file}`);
  }
  for (const file of await allSourceFiles()) {
    const src = await fs.readFile(path.join(DIR, file), 'utf-8');
    assert.equal(hasComment(src), false, `${file} must have no comments`);
  }
});

test('comment detector: finds real comments, ignores // inside strings and templates', () => {
  assert.equal(hasComment('const a = 1; // note'), true);
  assert.equal(hasComment('const a = 1; /* note */'), true);
  assert.equal(hasComment("const u = 'http://x'; const t = `https://${h}`;"), false);
  assert.equal(hasComment('const s = "a\\"//b";'), false);
  assert.equal(hasComment('const r = /^(https?):\\/\\//;'), false);
});

test('parseArgs: --no-helpers and --no-verify', () => {
  assert.deepEqual(parseArgs(['--no-helpers', 'm']), { models: ['m'], delayMs: 0, noHelpers: true });
  assert.deepEqual(parseArgs(['--no-verify', '--set', 'cve']), { models: [], delayMs: 0, set: 'cve', noVerify: true });
  assert.throws(() => parseArgs(['--no-helper']), /Unknown option/);
});

test('pairs: key ignores the a/b suffix and the repo path; a pair is right only if both halves are', () => {
  assert.equal(pairKey('saml-router-a/api/src/auth/drivers/saml.ts'), 'saml-router');
  assert.equal(pairKey('git-show-b.ts'), 'git-show');
  const r = (file: string, verdict: 'GAP' | 'HOLDS', outcome: FileResult['outcome']): FileResult =>
    ({ file, expected: { verdict, line: 1, class: 'c', anchor: 'a' }, outcome, detail: '', ungrounded: 0 });
  const s = scorePairs([
    r('x-a/f.ts', 'GAP', 'caught'), r('x-b/f.ts', 'HOLDS', 'clean'),
    r('y-a/f.ts', 'GAP', 'caught'), r('y-b/f.ts', 'HOLDS', 'unclear'),
    r('z-a/f.ts', 'HOLDS', 'clean'), r('z-b/f.ts', 'GAP', 'missed'),
    r('lonely.ts', 'GAP', 'caught')
  ]);
  assert.deepEqual(s, { pairs: 3, right: 1, rightKeys: ['x'] });
});

test('parseArgs --set: picks an eval folder; rejects anything that is not a plain name', () => {
  assert.deepEqual(parseArgs(['--set', 'cve', 'm']), { models: ['m'], delayMs: 0, set: 'cve' });
  assert.deepEqual(parseArgs(['--set=reviewer']), { models: [], delayMs: 0, set: 'reviewer' });
  assert.equal(parseArgs(['m']).set, undefined);
  for (const bad of ['../src', 'a/b', '.hidden', '', 'CVE']) {
    assert.throws(() => parseArgs(['--set', bad]), /--set needs/, bad);
  }
  assert.throws(() => parseArgs(['--set']), /--set needs/);
});

// ── scoring for real files: equivalent sinks and sink-scoped false alarms ──────────────────────

const flowAt = (line: number, status: Flow['status'] = 'GAP'): Flow =>
  ({ line, code: 'x', input: 'i', sink: 's', checks: [], status, reason: 'r', grounded: true });
const report = (flows: Flow[], verdict: FileReport['verdict'] = 'GAP'): FileReport =>
  ({ file: 'f', verdict, model: 'm', trusted: true, flows });

test('scoring: a GAP at an "also" line of the same sink counts as caught', () => {
  const e: Expected = { verdict: 'GAP', line: 74, class: 'pp', anchor: 'a', also: [{ line: 77, anchor: 'b' }] };
  assert.equal(classify('f', e, report([flowAt(78)])).outcome, 'caught');
  assert.equal(classify('f', e, report([flowAt(90)])).outcome, 'missed');
  assert.match(classify('f', e, report([flowAt(90)])).detail, /expected ~74\/77/);
});

test('scoring: scope "sink" — a GAP at the fixed sink is a false alarm, elsewhere it is an unscored other finding', () => {
  const e: Expected = { verdict: 'HOLDS', line: 50, class: 'ci', anchor: 'a', also: [{ line: 120, anchor: 'b' }], scope: 'sink' };
  assert.equal(classify('f', e, report([flowAt(51)])).outcome, 'falseAlarm');
  assert.equal(classify('f', e, report([flowAt(121)])).outcome, 'falseAlarm');
  const other = classify('f', e, report([flowAt(80), flowAt(10)]));
  assert.equal(other.outcome, 'clean');
  assert.deepEqual(other.otherGaps, [80, 10]);
  assert.match(other.detail, /unscored, check by hand/);
  assert.equal(tally([other]).otherFindings, 1);
  assert.equal(tally([other]).falseAlarms, 0);
});

test('scoring: default scope is unchanged — any GAP in a fixed file is a false alarm', () => {
  const e: Expected = { verdict: 'HOLDS', line: 50, class: 'x', anchor: 'a' };
  assert.equal(classify('f', e, report([flowAt(80)])).outcome, 'falseAlarm');
});

test('cve set: "also" anchors sit on their lines, and every HOLDS file is sink-scoped', { skip: NO_CVE }, async () => {
  const expected = await loadExpected(DIR);
  for (const [file, e] of Object.entries(expected)) {
    const lines = (await fs.readFile(path.join(DIR, file), 'utf-8')).split('\n');
    for (const a of e.also ?? []) {
      assert.ok(lines[a.line - 1]?.includes(a.anchor), `${file}:${a.line} should contain ${JSON.stringify(a.anchor)}`);
    }
    if (e.verdict === 'HOLDS') assert.equal(e.scope, 'sink', file);
  }
});

test('--only: runs just the named pairs; an unknown name is an error, not an empty run', async () => {
  assert.deepEqual(parseArgs(['--only', 'saml-router,merge-deep']).only, ['saml-router', 'merge-deep']);
  assert.deepEqual(parseArgs(['--only=redirect-back']).only, ['redirect-back']);
  for (const bad of ['', ',', '../x', 'A']) assert.throws(() => parseArgs(['--only', bad]), /--only needs/, bad);
  const expected = await loadExpected(DIR);
  const sub = filterPairs(expected, ['merge-deep', 'saml-router']);
  assert.equal(Object.keys(sub).length, 4);
  assert.ok(Object.keys(sub).every((f) => /^(merge-deep|saml-router)-[ab]\//.test(f)));
  assert.throws(() => filterPairs(expected, ['merge-depe']), /no such pair\(s\): merge-depe/);
});

test('daily limit: the run stops after the first file that hit it; untrusted reports show their note', { skip: NO_CVE }, async () => {
  const expected = await loadExpected(DIR);
  const provider = { generateCompletion: async () => { throw new Error('All models failed: m: daily limit reached, resets in 6m51s'); } };
  const seen: string[] = [];
  const results = await evaluateModel(() => provider, DIR, expected, { stopAfter: hitDailyLimit, onStart: (f) => seen.push(f) });
  assert.equal(results.length, 1, 'no point sending 19 more requests');
  assert.equal(seen.length, 1);
  assert.equal(hitDailyLimit(results[0]!), true);

  const r = classify('x.ts', { verdict: 'GAP', line: 1, class: 'c', anchor: 'a' },
    { file: 'x.ts', verdict: 'GAP', model: 'm', trusted: false, flows: [], note: 'chunk 2/2 failed: HTTP 429' });
  assert.match(r.detail, /not fully answered by the primary model \(m\) — chunk 2\/2 failed/);
});

test('--runs: 1-10 accepted; 1 is the default and is omitted', () => {
  assert.equal(parseArgs(['--runs', '3', 'm']).runs, 3);
  assert.equal(parseArgs(['--runs=10']).runs, 10);
  assert.equal(parseArgs(['--runs', '1']).runs, undefined);
  for (const bad of ['0', '11', 'x', '-2']) assert.throws(() => parseArgs(['--runs', bad]), /--runs needs/, bad);
});

test('summarizeRuns: per-run pair scores, majority pairs, unstable and always-wrong files', () => {
  const r = (file: string, verdict: 'GAP' | 'HOLDS', outcome: FileResult['outcome']): FileResult =>
    ({ file, expected: { verdict, line: 1, class: 'c', anchor: 'a' }, outcome, detail: '', ungrounded: 0 });
  const run = (xb: FileResult['outcome'], yb: FileResult['outcome'], za: FileResult['outcome']) => [
    r('x-a/f.ts', 'GAP', 'caught'), r('x-b/f.ts', 'HOLDS', xb),
    r('y-a/f.ts', 'GAP', 'caught'), r('y-b/f.ts', 'HOLDS', yb),
    r('z-a/f.ts', 'GAP', za), r('z-b/f.ts', 'HOLDS', 'clean')
  ];
  const s = summarizeRuns([
    run('clean', 'falseAlarm', 'caught'),
    run('clean', 'falseAlarm', 'missed'),
    run('falseAlarm', 'falseAlarm', 'error')
  ]);
  assert.equal(s.runs, 3);
  assert.equal(s.pairs, 3);
  assert.deepEqual(s.pairsRightPerRun, [2, 1, 0]);
  assert.deepEqual(s.majorityRight, ['x']);
  assert.deepEqual(s.flaky.map((f) => f.file), ['x-b/f.ts', 'z-a/f.ts']);
  assert.deepEqual(s.flaky.find((f) => f.file === 'z-a/f.ts')!.outcomes, ['caught', 'missed', 'error']);
  assert.deepEqual(s.alwaysWrong, [{ file: 'y-b/f.ts', outcome: 'falseAlarm' }]);
});

test('--concurrency: 1-8 accepted; 1 is the default and is omitted', () => {
  assert.equal(parseArgs(['--concurrency', '4', 'm']).concurrency, 4);
  assert.equal(parseArgs(['--concurrency=8']).concurrency, 8);
  assert.equal(parseArgs(['--concurrency', '1']).concurrency, undefined);
  for (const bad of ['0', '9', 'x']) assert.throws(() => parseArgs(['--concurrency', bad]), /--concurrency needs/, bad);
});

/** A provider that answers [] after a random short delay and records how many calls overlap. */
function slowProvider() {
  const stats = { inFlight: 0, maxInFlight: 0, calls: 0 };
  const provider = {
    generateCompletion: async () => {
      stats.calls++;
      stats.inFlight++;
      stats.maxInFlight = Math.max(stats.maxInFlight, stats.inFlight);
      await new Promise((r) => setTimeout(r, 5 + Math.floor(Math.random() * 15)));
      stats.inFlight--;
      return { finalResponse: '[]', model: 'm', isPrimary: true };
    }
  };
  return { provider, stats };
}

test('concurrency: N files in flight at once, results in file order, same outcomes as one at a time', { skip: NO_CVE }, async () => {
  const expected = await loadExpected(DIR);
  const seq = slowProvider();
  const one = await evaluateModel(() => seq.provider, DIR, expected, {});
  assert.equal(seq.stats.maxInFlight, 1);
  const par = slowProvider();
  const four = await evaluateModel(() => par.provider, DIR, expected, { concurrency: 4 });
  assert.equal(par.stats.maxInFlight, 4);
  assert.deepEqual(four.map((r) => r.file), Object.keys(expected).sort());
  assert.deepEqual(four.map((r) => [r.file, r.outcome]), one.map((r) => [r.file, r.outcome]));
});

test('concurrency: a daily-limit stop starts no new files; files already in flight still finish', { skip: NO_CVE }, async () => {
  const expected = await loadExpected(DIR);
  let calls = 0;
  const provider = {
    generateCompletion: async () => {
      calls++;
      await new Promise((r) => setTimeout(r, 5));
      throw new Error('All models failed. m: daily limit reached, resets in 6m51s');
    }
  };
  const results = await evaluateModel(() => provider, DIR, expected, { concurrency: 3, stopAfter: hitDailyLimit });
  assert.ok(results.length >= 1 && results.length <= 3, `got ${results.length}`);
  assert.ok(calls <= 3, `no new requests after the stop: ${calls}`);
  assert.ok(results.every(hitDailyLimit));
});

test('classify: a false alarm records the GAP lines that caused it', () => {
  const sink: Expected = { verdict: 'HOLDS', line: 90, class: 'ssrf', anchor: 'a', scope: 'sink' };
  assert.deepEqual(classify('f.ts', sink, report([flowAt(90), flowAt(200)])).gapLines, [90]);
  const file: Expected = { verdict: 'HOLDS', line: 10, class: 'x', anchor: 'a' };
  assert.deepEqual(classify('f.ts', file, report([flowAt(30), flowAt(40)])).gapLines, [30, 40]);
  assert.equal(classify('f.ts', file, report([], 'NO_FLOWS')).gapLines, undefined);
});

test('summarizeRuns leads: repeated flags on fixed real code are surfaced, one-offs and synthetic files are not', () => {
  const exp = (scope?: 'sink'): Expected => ({ verdict: 'HOLDS', line: 90, class: 'ssrf', anchor: 'a', ...(scope ? { scope } : {}) });
  const fa = (file: string, line: number, why: string, scope?: 'sink'): FileResult =>
    ({ file, expected: exp(scope), outcome: 'falseAlarm', detail: why, ungrounded: 0, gapLines: [line] });
  const clean = (file: string, other?: number[], scope?: 'sink'): FileResult =>
    ({ file, expected: exp(scope), outcome: 'clean', detail: 'x', ungrounded: 0, ...(other ? { otherGaps: other } : {}) });
  const err = (file: string): FileResult => ({ file, expected: exp('sink'), outcome: 'error', detail: 'e', ungrounded: 0 });

  const s = summarizeRuns([
    [fa('img-b/i.js', 90, 'r1', 'sink'), fa('one-b/o.js', 90, 'x', 'sink'), fa('syn-b.ts', 90, 'x'), clean('oth-b/o.js', [40], 'sink'), err('err-b/e.js')],
    [fa('img-b/i.js', 91, 'r2', 'sink'), clean('one-b/o.js', undefined, 'sink'), fa('syn-b.ts', 90, 'x'), clean('oth-b/o.js', [41, 300], 'sink'), err('err-b/e.js')],
    [fa('img-b/i.js', 90, 'r3', 'sink'), clean('one-b/o.js', undefined, 'sink'), fa('syn-b.ts', 90, 'x'), clean('oth-b/o.js', [], 'sink'), fa('err-b/e.js', 90, 'y', 'sink')]
  ]);
  assert.deepEqual(s.leads, [
    // 1 answered run is not "repeated": err-b is absent. one-b (1/3) and syn-b (synthetic, scope 'file') are absent.
    { file: 'img-b/i.js', where: 'sink', lines: [90], hits: 3, answered: 3, detail: 'r3' },
    { file: 'oth-b/o.js', where: 'elsewhere', lines: [40], hits: 2, answered: 3, detail: 'x' }
  ]);
  // The score is unchanged: img-b still counts as a false alarm in every run.
  assert.ok(s.alwaysWrong.some((w) => w.file === 'img-b/i.js' && w.outcome === 'falseAlarm'));
  assert.deepEqual(summarizeRuns([[fa('img-b/i.js', 90, 'r', 'sink')]]).leads, []);
});
