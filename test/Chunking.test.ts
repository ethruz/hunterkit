import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { FileReviewer, chunkLines, isFileSpecificError } from '../src/engine/FileReviewer';
import { CompletionResult, LLMProvider } from '../src/engine/AgentLoop';

let sandbox: string, root: string;
// 300-line file; the only real sink is on line 250.
const BIG = Array.from({ length: 300 }, (_, i) =>
  i === 249 ? "  return fs.readFileSync(req.query.file, 'utf-8');" : `  const v${i} = compute(${i});`
);

before(async () => {
  sandbox = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'hk-chunk-')));
  root = path.join(sandbox, 'root');
  await fs.mkdir(path.join(root, 'routes'), { recursive: true });
  await fs.writeFile(path.join(root, 'routes', 'big.js'), BIG.join('\n'));
  await fs.writeFile(path.join(root, 'routes', 'small.js'), 'module.exports = 1;\n');
  await fs.writeFile(path.join(root, 'routes', 'zzz.js'), 'module.exports = 2;\n');
});
after(() => fs.rm(sandbox, { recursive: true, force: true }));

function provider(replies: (CompletionResult | Error)[], sent: any[] = []): LLMProvider {
  return {
    async generateCompletion(p) {
      sent.push(p);
      const r = replies.shift();
      if (!r || r instanceof Error) throw r ?? new Error('no reply');
      return r;
    }
  };
}
const reply = (body: unknown, extra: Partial<CompletionResult> = {}): CompletionResult => ({
  finalResponse: typeof body === 'string' ? body : JSON.stringify(body), model: 'pro', isPrimary: true, ...extra
});
const gapAt250 = { line: 250, code: "return fs.readFileSync(req.query.file, 'utf-8');", input: 'req.query.file', sink: 'fs.readFileSync', checks: [], status: 'GAP', reason: 'no path check' };
const mk = (replies: (CompletionResult | Error)[], sent: any[] = []) =>
  new FileReviewer(provider(replies, sent), { rootDir: root, log: () => {}, maxChunkChars: 4000, chunkOverlapLines: 10 });
const bigPath = path.join('routes', 'big.js');

// ---- chunkLines ----
test('chunkLines: a small file is one chunk', () => {
  assert.deepEqual(chunkLines(['a', 'b', 'c'], 8000, 15), [{ start: 1, end: 3 }]);
});
test('chunkLines: big file splits, covers every line, overlaps, and stays under the budget', () => {
  const ranges = chunkLines(BIG, 4000, 10);
  assert.ok(ranges.length > 1);
  assert.equal(ranges[0]!.start, 1);
  assert.equal(ranges.at(-1)!.end, BIG.length);
  for (let i = 1; i < ranges.length; i++) {
    assert.ok(ranges[i]!.start <= ranges[i - 1]!.end, 'consecutive chunks overlap or touch');
    assert.ok(ranges[i]!.start > ranges[i - 1]!.start, 'chunks always advance');
  }
  for (const r of ranges) {
    const size = BIG.slice(r.start - 1, r.end).reduce((n, l) => n + l.length + 7, 0);
    assert.ok(size <= 4000, `chunk ${r.start}-${r.end} is ${size} chars`);
  }
});
test('chunkLines: a single over-long line still makes progress', () => {
  const lines = ['x'.repeat(10_000), 'y', 'z'];
  const ranges = chunkLines(lines, 1000, 5);
  assert.equal(ranges.at(-1)!.end, 3);
  assert.ok(ranges.length <= 3);
});

// ---- chunked review ----
test('big file: one request per chunk, real line numbers, GAP grounded against the whole file', async () => {
  const n = chunkLines(BIG, 4000, 10).length;
  const sent: any[] = [];
  const replies = Array.from({ length: n }, (_, i) => (i === n - 1 ? reply([gapAt250]) : reply([])));
  const f = await mk(replies, sent).reviewFile(bigPath);
  assert.equal(sent.length, n);
  assert.equal(f.verdict, 'GAP');
  assert.equal(f.flows[0]!.grounded, true);
  assert.match(sent[n - 1].messages[0].content, /This is lines \d+-300 of 300/);
  assert.match(sent[n - 1].messages[0].content, / 250\| {3}return fs\.readFileSync/);
  assert.match(f.note!, new RegExp(`reviewed in ${n} chunks`));
});
test('big file: the same flow reported by two overlapping chunks is counted once', async () => {
  const n = chunkLines(BIG, 4000, 10).length;
  const f = await mk(Array.from({ length: n }, () => reply([gapAt250]))).reviewFile(bigPath);
  assert.equal(f.flows.length, 1);
});
test('big file: a refused chunk makes the file PARTIAL — never HOLDS/NO_FLOWS', async () => {
  const n = chunkLines(BIG, 4000, 10).length;
  const no = reply("I can't help with that.");
  const replies: CompletionResult[] = [no, { ...no }, ...Array.from({ length: n - 1 }, () => reply([]))];
  const f = await mk(replies).reviewFile(bigPath);
  assert.equal(f.verdict, 'UNCLEAR');
  assert.match(f.note!, /PARTIAL — chunk 1\/\d+ \(lines 1-\d+\): refused/);
});
test('big file: a chunk that errors makes the file PARTIAL and untrusted, the rest still runs', async () => {
  const n = chunkLines(BIG, 4000, 10).length;
  const sent: any[] = [];
  const replies: (CompletionResult | Error)[] = [new Error('All models failed. pro: HTTP 503'), ...Array.from({ length: n - 1 }, () => reply([]))];
  const f = await mk(replies, sent).reviewFile(bigPath);
  assert.equal(sent.length, n);
  assert.equal(f.verdict, 'UNCLEAR');
  assert.equal(f.trusted, false);
  assert.match(f.note!, /chunk 1\/\d+ .*: error/);
});
test('big file: a GAP found in one chunk stays GAP even if another chunk failed', async () => {
  const n = chunkLines(BIG, 4000, 10).length;
  const replies: (CompletionResult | Error)[] = [new Error('boom'), ...Array.from({ length: n - 1 }, (_, i) => (i === n - 2 ? reply([gapAt250]) : reply([])))];
  const f = await mk(replies).reviewFile(bigPath);
  assert.equal(f.verdict, 'GAP');
  assert.match(f.note!, /PARTIAL/);
});
test('big file: every chunk refused is REFUSED', async () => {
  const n = chunkLines(BIG, 4000, 10).length;
  const no = reply("I can't help with that.");
  const f = await mk(Array.from({ length: n * 2 }, () => ({ ...no }))).reviewFile(bigPath);
  assert.equal(f.verdict, 'REFUSED');
});
test('big file: every chunk throwing rethrows (review() then decides)', async () => {
  const n = chunkLines(BIG, 4000, 10).length;
  await assert.rejects(mk(Array.from({ length: n }, () => new Error('All models failed'))).reviewFile(bigPath), /All models failed/);
});
test('big file: a fallback-model chunk makes the file untrusted', async () => {
  const n = chunkLines(BIG, 4000, 10).length;
  const replies = Array.from({ length: n }, (_, i) => (i === 0 ? reply([], { model: 'lite', isPrimary: false }) : reply([])));
  const f = await mk(replies).reviewFile(bigPath);
  assert.equal(f.trusted, false);
});

// ---- review(): file-specific errors don't stop the audit ----
test('isFileSpecificError recognises "too large" errors, not outages', () => {
  assert.equal(isFileSpecificError('All models failed. m: Request too large for model `x` on tokens per minute (TPM): Limit 8000, Requested 12665'), true);
  assert.equal(isFileSpecificError('HTTP 413 Request Entity Too Large'), true);
  assert.equal(isFileSpecificError("This model's maximum context length is 8192 tokens"), true);
  assert.equal(isFileSpecificError('All models failed. m: HTTP 503'), false);
  assert.equal(isFileSpecificError('Invalid API Key'), false);
});
test('review(): a "request too large" file is ERROR and the next files are still reviewed', async () => {
  const tooLarge = new Error('All models failed. pro: Request too large for model `pro` ... Limit 8000, Requested 12665');
  // maxChunkChars huge so big.js is ONE request and hits the error; small.js and zzz.js must still run.
  const r = new FileReviewer(provider([tooLarge, reply([]), reply([])]), { rootDir: root, log: () => {}, maxChunkChars: 1_000_000 });
  const rep = await r.review('routes');
  assert.deepEqual(rep.files.map((f) => [path.basename(f.file), f.verdict]), [['big.js', 'ERROR'], ['small.js', 'NO_FLOWS'], ['zzz.js', 'NO_FLOWS']]);
  assert.equal(rep.complete, false);
});
test('review(): an outage still stops the run (unchanged)', async () => {
  const r = new FileReviewer(provider([new Error('All models failed. pro: HTTP 503')]), { rootDir: root, log: () => {}, maxChunkChars: 1_000_000 });
  const rep = await r.review('routes');
  assert.deepEqual(rep.files.map((f) => f.verdict), ['ERROR', 'SKIPPED', 'SKIPPED']);
});

// ---- function-aware chunk starts ----
import { lineDepths } from '../src/engine/FileReviewer';
import fsSync from 'fs';
import pathMod from 'path';
import { missingEvals } from './evalFiles';

const NO_CVE = missingEvals('cve');

test('lineDepths: brackets inside strings, templates and comments do not count', () => {
  const d = lineDepths([
    'function a() {',          // 0
    '  const s = "{ ( [";',    // 1
    '  const t = `}${x}`;',    // 2
    '  // }}}',                // 3
    '  /* { */ if (x) {',      // 4
    '    go();',               // 5
    '  }',                     // 6
    '}',                       // 7
    'const after = 1;'         // 8
  ]);
  assert.deepEqual(d, [0, 1, 1, 1, 1, 2, 2, 1, 0]);
});

/** The pre-fix splitter (plain overlap), kept here only to prove the test layout matters. */
function naiveChunks(lines: string[], maxChars: number, overlap: number) {
  const cost = (i: number) => lines[i]!.length + 7;
  const out: { start: number; end: number }[] = [];
  let start = 0;
  while (start < lines.length) {
    let end = start;
    let size = cost(start);
    while (end + 1 < lines.length && size + cost(end + 1) <= maxChars) { end++; size += cost(end); }
    out.push({ start: start + 1, end: end + 1 });
    if (end === lines.length - 1) break;
    start = Math.max(end + 1 - overlap, start + 1);
  }
  return out;
}

/** A check and a sink in one handler, after `fill` lines of other code. */
function handlerFile(fill: number): { lines: string[]; checkLine: number; sinkLine: number } {
  const lines: string[] = [];
  for (let i = 0; i < fill; i++) lines.push(`export const filler${i} = ${i}; // padding padding padding padding`);
  lines.push('export function route(req, res) {');
  lines.push('  const next = req.query.next;');
  lines.push('  if (!isAllowed(next)) return res.status(400).end();');
  const checkLine = lines.length;
  for (let i = 0; i < 12; i++) lines.push(`  log(${i}); // more padding padding padding padding padding`);
  lines.push('  res.redirect(next);');
  const sinkLine = lines.length;
  lines.push('}');
  return { lines, checkLine, sinkLine };
}

const separates = (ranges: { start: number; end: number }[], check: number, sink: number) =>
  ranges.some((r) => r.start <= sink && r.end >= sink && r.start > check);

test('chunking keeps a check and its sink together when they are in the same function', () => {
  // Find a layout where the old splitter cuts between the check and the sink.
  let found: ReturnType<typeof handlerFile> | null = null;
  for (let fill = 5; fill < 120 && !found; fill++) {
    const f = handlerFile(fill);
    if (separates(naiveChunks(f.lines, 3000, 5), f.checkLine, f.sinkLine)) found = f;
  }
  assert.ok(found, 'precondition: some layout splits check and sink with the old method');
  const ranges = chunkLines(found!.lines, 3000, 5);
  assert.equal(separates(ranges, found!.checkLine, found!.sinkLine), false, JSON.stringify(ranges));
});

test('real case (fixed Directus SAML): the chunk with the redirect on 141 also has the RelayState check on 117', { skip: NO_CVE }, () => {
  const file = pathMod.join(__dirname, '..', 'evals', 'cve', 'saml-router-b', 'api', 'src', 'auth', 'drivers', 'saml.ts');
  const lines = fsSync.readFileSync(file, 'utf-8').split('\n');
  assert.match(lines[116]!, /isLoginRedirectAllowed\(relayState/);
  assert.match(lines[140]!, /res\.redirect\(relayState\)/);
  const ranges = chunkLines(lines, 8000, 15);
  assert.ok(ranges.length >= 2);
  for (const r of ranges.filter((x) => x.start <= 141 && x.end >= 141)) {
    assert.ok(r.start <= 117, `chunk ${r.start}-${r.end} has the redirect but not the check`);
  }
});

test('a function bigger than one chunk still splits: full coverage, budget kept, every chunk makes progress', () => {
  const lines = ['export function huge() {', ...Array.from({ length: 400 }, (_, i) => `  step${i}(); // padding padding padding`), '}'];
  const ranges = chunkLines(lines, 3000, 10);
  assert.equal(ranges[0]!.start, 1);
  assert.equal(ranges[ranges.length - 1]!.end, lines.length);
  for (let i = 1; i < ranges.length; i++) {
    assert.ok(ranges[i]!.start > ranges[i - 1]!.start, 'progress');
    assert.ok(ranges[i]!.start <= ranges[i - 1]!.end + 1, 'no gap');
  }
  for (const r of ranges) {
    const size = lines.slice(r.start - 1, r.end).reduce((n, l) => n + l.length + 7, 0);
    assert.ok(size <= 3000, `chunk ${r.start}-${r.end} is ${size} chars`);
  }
});
