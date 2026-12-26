import { test } from 'node:test';
import assert from 'node:assert/strict';
import { duration, Progress } from '../src/ui/progress';
import { fileLine, formatCompact, groupGaps, savedLine, shortError } from '../src/ui/results';
import { stripControl, Theme } from '../src/ui/theme';
import { FileReport, FileReviewer, Flow, isFileSpecificError, ReviewReport } from '../src/engine/FileReviewer';
import { OpenAICompatProvider } from '../src/engine/OpenAICompatProvider';
import { declaredFunction, traceCallers } from '../src/engine/CallerTrace';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';

const flow = (o: Partial<Flow>): Flow => ({ line: 1, code: 'eval(req.body.a)', input: 'req.body.a', sink: 'eval', checks: [], status: 'GAP', reason: 'r', grounded: true, ...o });
const file = (f: string, flows: Flow[], o: Partial<FileReport> = {}): FileReport => ({ file: f, verdict: flows.some((x) => x.status === 'GAP') ? 'GAP' : 'NO_FLOWS', model: 'm', trusted: true, flows, ...o });
const report = (files: FileReport[]): ReviewReport => ({ target: '.', files, truncated: false, complete: true });

test('compact results: the same gap on three lines is one entry; unclear and ungrounded claims are folded but counted', () => {
  const r = report([file('a.js', [flow({ line: 34, verification: 'confirmed' }), flow({ line: 32, verification: 'confirmed' }), flow({ line: 33 }),
    flow({ line: 50, status: 'UNCLEAR', sink: 'res.render' }), flow({ line: 51, status: 'UNCLEAR', sink: 'res.render' }), flow({ line: 99, grounded: false })])]);
  assert.deepEqual(groupGaps(r.files).map((g) => g.lines), [[32, 33, 34]]);
  const out = formatCompact(r);
  assert.match(out, /a\.js:32 {2}\(also line 33, 34\)/);
  assert.match(out, /folded: 2 unclear flows, 1 claim about code that isn't there — \/details/);
  assert.match(out, /agreed on 2 of 3 \(still not proof\)/);
  assert.doesNotMatch(out, /res\.render/);
});

test('compact results: gaps with different sinks or checks stay apart; other files stay apart', () => {
  const r = report([file('a.js', [flow({}), flow({ line: 2, sink: 'redirect' }), flow({ line: 3, checks: ['typeof'] })]), file('b.js', [flow({})])]);
  assert.equal(groupGaps(r.files).length, 4);
});

test('compact results: an empty result never sounds like a clean bill of health', () => {
  const out = formatCompact(report([file('a.js', [])]));
  assert.match(out, /Nothing flagged\. That is not proof/);
  assert.doesNotMatch(out, /\bsafe\b|secure|no vulnerabilities/i);
});

test('file lines: failures say why in words, and never look like "nothing flagged"', () => {
  assert.match(fileLine(file('a.js', [flow({}), flow({ line: 2 })])), /● a\.js {2}2 possible gaps/);
  assert.match(fileLine(file('a.js', [])), /○ a\.js {2}nothing flagged$/);
  for (const [note, want] of [
    ['All models failed. m#1: HTTP 429 | m#2: HTTP 429', /still rate limited/], ['m: daily limit reached, resets in 6m51s', /daily limit is used up \(resets in 6m51s\)/],
    ['API key rejected (HTTP 401): no', /key was rejected/], ['All models failed. m: empty content', /empty reply/], ['request too large', /too big/]] as const) {
    const l = fileLine(file('a.js', [], { verdict: 'ERROR', trusted: false, note }));
    assert.match(l, /✖ a\.js {2}not reviewed/);
    assert.match(shortError(note), want, note);
  }
  assert.match(savedLine({ created: [], updated: [], failed: [{ file: 'a', line: 1, error: 'disk full' }] } as any), /NOT SAVED: disk full/);
});

function fakeOut(columns = 60) { let s = ''; return { stream: { columns, write: (x: string) => { s += x; } }, read: () => s }; }

test('spinner: counts down a wait, fits the terminal width, and restores the cursor', () => {
  let t = 1000;
  const o = fakeOut(40);
  const p = new Progress(new Theme('plain', false), o.stream, true, () => t);
  p.start('Reviewing src/a/very/long/path/that/would/wrap/the/line.js  3/5');
  p.wait(28_000, 'waiting for the rate limit');
  t += 8000;
  assert.match(p.line(), /waiting for the rate limit, 20s left · 8s$/);
  p.note('kept');
  assert.equal(p.stop(), 8000);
  for (const l of o.read().split(/\r|\n/)) assert.ok(stripControl(l).length <= 40, l);
  assert.match(o.read(), /kept\n/);
  assert.ok(o.read().trimEnd().endsWith('\x1b[?25h'), 'cursor is visible again');
  assert.equal(duration(80_000), '1m 20s');
});

test('spinner: silent when output is not a terminal — notes only, no escape codes', () => {
  const o = fakeOut();
  const p = new Progress(new Theme('ocean', false), o.stream, false);
  p.start('x'); p.set('y'); p.wait(5000, 'z'); p.note('line'); p.stop();
  assert.equal(o.read(), 'line\n');
});

test('rate limits: a patient one-model provider waits as told and gets the answer; an empty reply is asked again', async () => {
  const replies = [[429, 'try again in 5s'], [429, 'try again in 28s'], [429, 'try again in 13s'], [200, ''], [200, '[]']] as [number, string][];
  const waits: number[] = [];
  const seen: string[] = [];
  const p = new OpenAICompatProvider({
    baseUrl: 'https://x.test/v1', apiKey: 'k', models: ['big'], retriesPerModel: 8, rateLimitCooldownMs: 0, log: () => {},
    onStatus: (s) => seen.push(s.kind === 'wait' ? `wait ${s.ms}` : 'request'), sleep: async (ms) => { waits.push(ms); },
    fetchImpl: (async () => { const [status, text] = replies.shift()!; return new Response(JSON.stringify(status === 200 ? { choices: [{ message: { content: text } }] } : { error: { message: text } }), { status }); }) as any
  });
  const r = await p.generateCompletion({ systemPrompt: '', messages: [], tools: [] });
  assert.equal(r.finalResponse, '[]');
  assert.equal(r.isPrimary, true);
  assert.deepEqual(waits, [5000, 28000, 13000]);
  assert.deepEqual(seen.slice(0, 3), ['request', 'wait 5000', 'request']);
});

test('one bad reply does not end a run, a refusing endpoint does', async () => {
  assert.equal(isFileSpecificError('All models failed. m: empty content | m: empty content'), true);
  assert.equal(isFileSpecificError('All models failed. m#1: HTTP 429 | m: empty content'), false);
  assert.equal(isFileSpecificError('All models failed. m: daily limit reached'), false);
  const d = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-quiet-'));
  try {
    for (const f of ['a.js', 'b.js', 'c.js']) await fs.writeFile(path.join(d, f), 'x();\n');
    let n = 0;
    const done: string[] = [];
    const rv = new FileReviewer({ generateCompletion: async () => { if (n++ === 0) throw new Error('All models failed. m: empty content'); return { finalResponse: '[]', model: 'm', isPrimary: true }; } }, { rootDir: d, log: () => {} });
    const r = await rv.reviewFiles('x', ['a.js', 'b.js', 'c.js'], false, { onDone: (f) => done.push(`${f.file} ${f.verdict}`), shouldStop: () => done.length >= 2 });
    assert.deepEqual(done, ['a.js ERROR', 'b.js NO_FLOWS'], 'each finished file is reported once');
    assert.equal(r.files[2]!.note, 'stopped by you');
    assert.equal(r.complete, false);
  } finally { await fs.rm(d, { recursive: true, force: true }); }
});

test('reach: handlers assigned to this or a prototype are request handlers', async () => {
  assert.deepEqual(declaredFunction('    this.save = (req, res, next) => {'), { name: 'save', method: true });
  assert.deepEqual(declaredFunction('Handler.prototype.save = function (req, res) {'), { name: 'save', method: true });
  assert.equal(declaredFunction('    this.total = (a + b);'), null);
  const files: Record<string, string> = { 'h.js': 'function H(db) {\n  this.save = (req, res, next) => {\n    const x = eval(req.body.x);\n  };\n}\n' };
  const r = await traceCallers('h.js', 3, { files: Object.keys(files), read: async (f) => files[f]! });
  assert.equal(r.status, 'entry');
});
