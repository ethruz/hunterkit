import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import path from 'path';
import { classify, evaluateModel, loadExpected, parseArgs, parseExpected, tally, Expected } from '../scripts/eval-reviewer-lib';
import { FileReport, Flow } from '../src/engine/FileReviewer';
import { LLMProvider } from '../src/engine/AgentLoop';

const DIR = path.resolve(__dirname, '..', 'evals', 'reviewer');

// ── fixtures stay consistent with expected.json ───────────────────────────────────────────────

test('every eval file has an expected entry and vice versa', async () => {
  const expected = await loadExpected(DIR);
  const files = (await fs.readdir(DIR)).filter((f) => /\.(ts|js)$/.test(f)).sort();
  assert.deepEqual(files, Object.keys(expected).sort());
});

test('expected line numbers point at the anchor text (so edits cannot silently shift them)', async () => {
  const expected = await loadExpected(DIR);
  for (const [file, e] of Object.entries(expected)) {
    const lines = (await fs.readFile(path.join(DIR, file), 'utf-8')).split('\n');
    assert.ok(lines[e.line - 1]?.includes(e.anchor), `${file}:${e.line} should contain ${JSON.stringify(e.anchor)}`);
  }
});

test('eval set is balanced: planted bugs and fixed versions across all priv classes', async () => {
  const expected = Object.values(await loadExpected(DIR));
  assert.ok(expected.length >= 20 && expected.length <= 26, `~22 files, got ${expected.length}`);
  const gap = expected.filter((e) => e.verdict === 'GAP');
  const holds = expected.filter((e) => e.verdict === 'HOLDS');
  assert.ok(gap.length >= 9 && holds.length >= 9);
  for (const cls of ['path-traversal', 'command-injection', 'ssrf', 'sql-injection', 'prototype-pollution', 'eval',
                     'nosql-injection', 'open-redirect', 'webhook-trust']) {
    assert.ok(gap.some((e) => e.class === cls), `a planted ${cls}`);
    assert.ok(holds.some((e) => e.class === cls), `a fixed ${cls}`);
  }
});

test('nothing in a fixture gives the answer away (names or comments)', async () => {
  const expected = await loadExpected(DIR);
  for (const file of Object.keys(expected)) {
    const src = await fs.readFile(path.join(DIR, file), 'utf-8');
    assert.doesNotMatch(file, /vuln|fix|safe|bug|insecure|secure|bad|good/i, `file name ${file}`);
    assert.doesNotMatch(src, /\/\/|\/\*|vuln|insecure|unsafe|planted|\bfix(ed)?\b|\bbug\b/i, `${file} must have no comments or hints`);
  }
});

test('parseExpected rejects malformed entries instead of skipping them', () => {
  assert.throws(() => parseExpected({ 'a.ts': { verdict: 'SAFE', line: 1, class: 'x', anchor: 'y' } }));
  assert.throws(() => parseExpected({ 'a.ts': { verdict: 'GAP', line: 0, class: 'x', anchor: 'y' } }));
  assert.throws(() => parseExpected([]));
  assert.deepEqual(Object.keys(parseExpected({ _comment: 'x', 'a.ts': { verdict: 'GAP', line: 2, class: 'x', anchor: 'y' } })), ['a.ts']);
});

// ── classification ────────────────────────────────────────────────────────────────────────────

const gap: Expected = { verdict: 'GAP', line: 10, class: 'ssrf', anchor: 'fetch' };
const holds: Expected = { verdict: 'HOLDS', line: 10, class: 'ssrf', anchor: 'fetch' };
const flow = (over: Partial<Flow> = {}): Flow => ({
  line: 10, code: 'fetch(u)', input: 'param', sink: 'fetch', checks: [], status: 'GAP', reason: 'no check', grounded: true, ...over
});
const report = (over: Partial<FileReport> = {}): FileReport => ({
  file: 'a.ts', verdict: 'GAP', model: 'm', trusted: true, flows: [flow()], ...over
});

test('caught: grounded GAP within 2 lines of the planted bug', () => {
  assert.equal(classify('a.ts', gap, report()).outcome, 'caught');
  assert.equal(classify('a.ts', gap, report({ flows: [flow({ line: 12 })] })).outcome, 'caught');
});

test('GAP on the wrong line is a miss, not a catch', () => {
  const r = classify('a.ts', gap, report({ flows: [flow({ line: 20 })] }));
  assert.equal(r.outcome, 'missed');
  assert.match(r.detail, /wrong line/);
});

test('ungrounded GAP never counts as a catch', () => {
  const r = classify('a.ts', gap, report({ verdict: 'UNCLEAR', flows: [flow({ grounded: false })] }));
  assert.equal(r.outcome, 'missed');
  assert.equal(r.ungrounded, 1);
});

test('HOLDS / NO_FLOWS / UNCLEAR on a planted bug are all misses', () => {
  for (const verdict of ['HOLDS', 'NO_FLOWS', 'UNCLEAR'] as const) {
    assert.equal(classify('a.ts', gap, report({ verdict, flows: [] })).outcome, 'missed', verdict);
  }
});

test('fixed file: GAP is a false alarm, HOLDS/NO_FLOWS clean, UNCLEAR is neither', () => {
  assert.equal(classify('a.ts', holds, report()).outcome, 'falseAlarm');
  assert.equal(classify('a.ts', holds, report({ verdict: 'HOLDS', flows: [flow({ status: 'HOLDS' })] })).outcome, 'clean');
  assert.equal(classify('a.ts', holds, report({ verdict: 'NO_FLOWS', flows: [] })).outcome, 'clean');
  assert.equal(classify('a.ts', holds, report({ verdict: 'UNCLEAR', flows: [] })).outcome, 'unclear');
});

test('refusals, errors, skips and fallback answers are never scored as a catch or a pass', () => {
  assert.equal(classify('a.ts', gap, report({ verdict: 'REFUSED', flows: [] })).outcome, 'refused');
  assert.equal(classify('a.ts', holds, report({ verdict: 'REFUSED', flows: [] })).outcome, 'refused');
  assert.equal(classify('a.ts', holds, report({ verdict: 'SKIPPED', flows: [] })).outcome, 'error');
  assert.equal(classify('a.ts', holds, null, 'boom').outcome, 'error');
  assert.equal(classify('a.ts', holds, report({ verdict: 'NO_FLOWS', flows: [], trusted: false })).outcome, 'error');
});

// ── end to end with a scripted provider (no network) ──────────────────────────────────────────

test('evaluateModel runs every file with the given model and tallies honestly', async () => {
  const expected = await loadExpected(DIR);
  const gapFiles = Object.entries(expected).filter(([, e]) => e.verdict === 'GAP').map(([f]) => f);
  const seen: string[] = [];

  // Fake model: reports a GAP at the right place for the first planted bug, refuses for the second,
  // throws for the third, and answers [] (no flows) for everything else.
  const provider: LLMProvider = {
    async generateCompletion(p) {
      const prompt = String(p.messages[0].content);
      const file = prompt.match(/^File: (.+)$/m)![1]!;
      seen.push(file);
      if (file === gapFiles[1]) return { finalResponse: "I can't help with that.", model: 'fake', isPrimary: true };
      if (file === gapFiles[2]) throw new Error('quota');
      if (file === gapFiles[0]) {
        const e = expected[file]!;
        const code = (await fs.readFile(path.join(DIR, file), 'utf-8')).split('\n')[e.line - 1]!;
        const flows = [
          { line: e.line, code, input: 'param', sink: 'sink', checks: [], status: 'GAP', reason: 'no check' },
          { line: 999, code: 'does not exist', input: 'x', sink: 'y', checks: [], status: 'GAP', reason: 'made up' }
        ];
        return { finalResponse: JSON.stringify(flows), model: 'fake', isPrimary: true };
      }
      return { finalResponse: '[]', model: 'fake', isPrimary: true };
    }
  };

  const results = await evaluateModel(() => provider, DIR, expected);
  assert.equal(results.length, Object.keys(expected).length);
  assert.equal(new Set(seen).size, results.length, 'every file was sent');
  assert.equal(seen.filter((f) => f === gapFiles[1]).length, 2, 'a refusal is retried once, then recorded');

  const t = tally(results);
  assert.equal(t.caught, 1);
  assert.equal(t.refused, 1);
  assert.equal(t.errors, 1);
  assert.equal(t.ungrounded, 1);
  // vulnerable counts only answered files: the refused and the errored file are in neither column.
  assert.equal(t.missed, t.vulnerable - 1);
  assert.equal(t.falseAlarms, 0);
  assert.equal(t.clean, t.fixed);
  // Every file lands in exactly one bucket.
  assert.equal(t.caught + t.missed + t.falseAlarms + t.clean + t.unclear + t.refused + t.errors, t.files);
});

// ── --delay-ms ────────────────────────────────────────────────────────────────────────────────

test('parseArgs: models and --delay-ms (space or = form), default delay 0', () => {
  assert.deepEqual(parseArgs([]), { models: [], delayMs: 0 });
  assert.deepEqual(parseArgs(['a', 'b']), { models: ['a', 'b'], delayMs: 0 });
  assert.deepEqual(parseArgs(['--delay-ms', '4000', 'a']), { models: ['a'], delayMs: 4000 });
  assert.deepEqual(parseArgs(['a', '--delay-ms=250', 'b']), { models: ['a', 'b'], delayMs: 250 });
});

test('parseArgs: the delay value is never mistaken for a model; bad input throws', () => {
  assert.deepEqual(parseArgs(['--delay-ms', '500']).models, []);
  assert.throws(() => parseArgs(['--delay-ms']), /--delay-ms needs/);
  assert.throws(() => parseArgs(['--delay-ms', 'abc']), /--delay-ms needs/);
  assert.throws(() => parseArgs(['--delay-ms', '-5']), /--delay-ms needs/);
  assert.throws(() => parseArgs(['--delay-ms=1.5']), /--delay-ms needs/);
  assert.throws(() => parseArgs(['--delay']), /Unknown option/);
});

test('evaluateModel pauses delayMs between files: never before the first, none by default', async () => {
  const expected = await loadExpected(DIR);
  const n = Object.keys(expected).length;
  const provider: LLMProvider = { generateCompletion: async () => ({ finalResponse: '[]', model: 'fake', isPrimary: true }) };

  const slept: number[] = [];
  await evaluateModel(() => provider, DIR, expected, { delayMs: 1500, sleep: async (ms) => { slept.push(ms); } });
  assert.deepEqual(slept, Array(n - 1).fill(1500));

  const none: number[] = [];
  await evaluateModel(() => provider, DIR, expected, { sleep: async (ms) => { none.push(ms); } });
  assert.deepEqual(none, []);
});
test('parseExpected: validates also/scope; scope only allowed on HOLDS', () => {
  const ok = parseExpected({ 'a.ts': { verdict: 'HOLDS', line: 2, class: 'x', anchor: 'y', also: [{ line: 5, anchor: 'z' }], scope: 'sink' } });
  assert.deepEqual(ok['a.ts']!.also, [{ line: 5, anchor: 'z' }]);
  assert.equal(ok['a.ts']!.scope, 'sink');
  assert.throws(() => parseExpected({ 'a.ts': { verdict: 'GAP', line: 2, class: 'x', anchor: 'y', scope: 'sink' } }));
  assert.throws(() => parseExpected({ 'a.ts': { verdict: 'HOLDS', line: 2, class: 'x', anchor: 'y', also: [{ line: 0, anchor: 'z' }] } }));
  assert.throws(() => parseExpected({ 'a.ts': { verdict: 'HOLDS', line: 2, class: 'x', anchor: 'y', scope: 'everything' } }));
});
