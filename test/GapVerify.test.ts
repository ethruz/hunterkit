import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { FileReviewer, buildDataBlock, decideVerification, extractJsonObject, formatReport } from '../src/engine/FileReviewer';
import { CompletionResult, LLMProvider } from '../src/engine/AgentLoop';

// Cross-file helper context in the prompt, and the second pass on GAPs. No network: scripted provider.

let sandbox: string, root: string;
const ROUTE = [
  "import { isAllowed } from '../utils/guard.js';",
  'export function go(req, res) {',
  '  const next = req.query.next;',
  '  if (!isAllowed(next)) return res.status(400).end();',
  '  res.redirect(next);',
  '}'
].join('\n');
const LINES = ROUTE.split('\n');

before(async () => {
  sandbox = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'hk-verify-')));
  root = path.join(sandbox, 'root');
  await fs.mkdir(path.join(root, 'src', 'routes'), { recursive: true });
  await fs.mkdir(path.join(root, 'src', 'utils'), { recursive: true });
  await fs.writeFile(path.join(root, 'src', 'routes', 'go.ts'), ROUTE);
  await fs.writeFile(path.join(root, 'src', 'utils', 'guard.ts'),
    "export function isAllowed(u: string): boolean {\n  return u.startsWith('/') && !u.startsWith('//');\n}\n");
});
after(() => fs.rm(sandbox, { recursive: true, force: true }));

function provider(replies: (CompletionResult | Error)[], sent: string[] = []): LLMProvider {
  return {
    async generateCompletion(p) {
      sent.push(String(p.messages[0]!.content));
      const r = replies.shift();
      if (!r || r instanceof Error) throw r ?? new Error('no reply');
      return r;
    }
  };
}
const reply = (body: unknown, extra: Partial<CompletionResult> = {}): CompletionResult => ({
  finalResponse: typeof body === 'string' ? body : JSON.stringify(body), model: 'pro', isPrimary: true, ...extra
});
const gap = { line: 5, code: 'res.redirect(next);', input: 'req.query.next', sink: 'res.redirect', checks: [], status: 'GAP', reason: 'open redirect' };
const checkLine = { line: 4, code: 'if (!isAllowed(next)) return res.status(400).end();' };
const opts = (extra = {}) => ({ rootDir: root, log: () => {}, ...extra });

// ── helper context in the prompt ───────────────────────────────────────────────────────────────

test('the review prompt carries the imported helper definition, after the file', async () => {
  const sent: string[] = [];
  const r = new FileReviewer(provider([reply([])], sent), opts());
  const f = await r.reviewFile('src/routes/go.ts');
  assert.match(sent[0]!, /<\/file>\n\n<helpers>\n\/\/ isAllowed — defined in src\/utils\/guard\.ts\nexport function isAllowed/);
  assert.match(sent[0]!, /never cite its lines/);
  assert.match(f.note ?? '', /helpers shown: isAllowed \(src\/utils\/guard\.ts\)/);
});

test('helperContext: false sends the file alone', async () => {
  const sent: string[] = [];
  await new FileReviewer(provider([reply([])], sent), opts({ helperContext: false })).reviewFile('src/routes/go.ts');
  assert.doesNotMatch(sent[0]!, /<helpers>/);
});

test('the prompt says an unseen helper means UNCLEAR, not GAP', async () => {
  const sent: string[] = [];
  await new FileReviewer(provider([reply([])], sent), opts({ helperContext: false })).reviewFile('src/routes/go.ts');
  assert.match(sent[0]!, /use UNCLEAR, not GAP/);
});

test('a claim citing a helper line (not a file line) is not grounded', async () => {
  const fromHelper = { ...gap, line: 2, code: "return u.startsWith('/') && !u.startsWith('//');" };
  const f = await new FileReviewer(provider([reply([fromHelper])]), opts()).reviewFile('src/routes/go.ts');
  assert.equal(f.flows[0]!.grounded, false);
  assert.notEqual(f.verdict, 'GAP');
});

// ── second pass ────────────────────────────────────────────────────────────────────────────────

test('verification off (default): one request, GAP stands, no verification field', async () => {
  const sent: string[] = [];
  const f = await new FileReviewer(provider([reply([gap])], sent), opts()).reviewFile('src/routes/go.ts');
  assert.equal(sent.length, 1);
  assert.equal(f.verdict, 'GAP');
  assert.equal(f.flows[0]!.verification, undefined);
});

test('second pass says yes: GAP confirmed, bypass recorded', async () => {
  const sent: string[] = [];
  const v = reply({ checks: [checkLine], reachable: 'yes', bypass: '/\\evil.com passes startsWith', reason: 'weak check' });
  const f = await new FileReviewer(provider([reply([gap]), v], sent), opts({ verifyGaps: true })).reviewFile('src/routes/go.ts');
  assert.equal(sent.length, 2);
  assert.match(sent[1]!, /A first review reported this as a possible vulnerability \(GAP\) in the file above:\n  line 5: res\.redirect\(next\);/);
  assert.match(sent[1]!, /<helpers>/, 'the second pass sees the helpers too');
  assert.equal(f.verdict, 'GAP');
  assert.equal(f.flows[0]!.verification, 'confirmed');
  assert.match(f.flows[0]!.verifyNote!, /bypass: \/\\evil\.com/);
});

test('second pass says no and cites a real check line: GAP becomes UNCLEAR (disputed), never HOLDS', async () => {
  const v = reply({ checks: [checkLine], reachable: 'no', reason: 'isAllowed only allows local paths' });
  const f = await new FileReviewer(provider([reply([gap]), v]), opts({ verifyGaps: true })).reviewFile('src/routes/go.ts');
  assert.equal(f.flows[0]!.status, 'UNCLEAR');
  assert.equal(f.flows[0]!.verification, 'disputed');
  assert.equal(f.verdict, 'UNCLEAR');
  assert.match(f.flows[0]!.verifyNote!, /line 4: if \(!isAllowed\(next\)\)/);
  // Still listed for a human to look at.
  const text = formatReport({ target: 't', files: [f], truncated: false, complete: true });
  assert.match(text, /\[UNCLEAR\] src\/routes\/go\.ts:5/);
  assert.match(text, /2nd {4}: disputed — second pass says "no"/);
});

test('second pass says no but cites no real line: the GAP stands (unsupported claim of safety)', async () => {
  for (const checks of [[], [{ line: 4, code: 'if (isSafe(next)) {' }], [{ line: 99, code: checkLine.code }]]) {
    const v = reply({ checks, reachable: 'no', reason: 'looks fine' });
    const f = await new FileReviewer(provider([reply([gap]), v]), opts({ verifyGaps: true })).reviewFile('src/routes/go.ts');
    assert.equal(f.verdict, 'GAP', JSON.stringify(checks));
    assert.equal(f.flows[0]!.verification, 'unverified');
  }
});

test('second pass fails, refuses twice or is not JSON: the GAP stands as unverified', async () => {
  const cases: (CompletionResult | Error)[][] = [
    [new Error('HTTP 503')],
    [reply("I can't help with that."), reply("I can't help with that.")],
    [reply('the code looks secure to me')]
  ];
  for (const second of cases) {
    const f = await new FileReviewer(provider([reply([gap]), ...second]), opts({ verifyGaps: true })).reviewFile('src/routes/go.ts');
    assert.equal(f.verdict, 'GAP');
    assert.equal(f.flows[0]!.verification, 'unverified');
  }
});

test('only grounded GAPs are verified; HOLDS/UNCLEAR and ungrounded claims cost no extra request', async () => {
  const sent: string[] = [];
  const flows = [
    { ...gap, status: 'HOLDS' },
    { ...gap, line: 3, code: 'const next = req.query.next;', status: 'UNCLEAR' },
    { ...gap, line: 40, code: 'made up' }
  ];
  await new FileReviewer(provider([reply(flows)], sent), opts({ verifyGaps: true })).reviewFile('src/routes/go.ts');
  assert.equal(sent.length, 1);
});

test('a second pass answered by a fallback model makes the file untrusted', async () => {
  const v = reply({ checks: [], reachable: 'yes', reason: 'r' }, { model: 'lite', isPrimary: false });
  const f = await new FileReviewer(provider([reply([gap]), v]), opts({ verifyGaps: true })).reviewFile('src/routes/go.ts');
  assert.equal(f.trusted, false);
});

test('chunked files verify GAPs with the chunk they came from', async () => {
  const filler = Array.from({ length: 120 }, (_, i) => `const filler${i} = ${i}; // padding padding padding`);
  await fs.writeFile(path.join(root, 'src', 'routes', 'long.ts'), [...LINES, ...filler].join('\n'));
  const sent: string[] = [];
  const replies = [reply([gap]), reply({ checks: [checkLine], reachable: 'no', reason: 'guarded' })];
  for (let i = 0; i < 20; i++) replies.push(reply([]));
  const f = await new FileReviewer(provider(replies, sent), opts({ verifyGaps: true, maxChunkChars: 2000, chunkOverlapLines: 5 }))
    .reviewFile('src/routes/long.ts');
  assert.match(sent[1]!, /This is lines 1-\d+ of 126/);
  assert.equal(f.flows.find((x) => x.line === 5)!.verification, 'disputed');
  assert.match(f.note ?? '', /helpers shown: isAllowed/);
});

// ── pure pieces ────────────────────────────────────────────────────────────────────────────────

test('extractJsonObject: plain, fenced, wrapped in prose, trailing comma; arrays and junk are null', () => {
  assert.deepEqual(extractJsonObject('{"reachable":"no"}'), { reachable: 'no' });
  assert.deepEqual(extractJsonObject('```json\n{"reachable":"yes",}\n```'), { reachable: 'yes' });
  assert.deepEqual(extractJsonObject('Here: {"a": {"b": 1}} done'), { a: { b: 1 } });
  assert.equal(extractJsonObject('[1,2]'), null);
  assert.equal(extractJsonObject('no json'), null);
});

test('decideVerification: code decides, the model only answers', () => {
  assert.equal(decideVerification(null, LINES).verification, 'unverified');
  assert.equal(decideVerification({ reachable: 'YES' }, LINES).verification, 'confirmed');
  assert.equal(decideVerification({ reachable: 'maybe' }, LINES).verification, 'unverified');
  assert.equal(decideVerification({ reachable: 'unclear', checks: [checkLine] }, LINES).verification, 'disputed');
  assert.equal(decideVerification({ reachable: 'no', checks: 'line 4' }, LINES).verification, 'unverified');
});

// ── prompt caching: the data goes first and is identical across passes ─────────────────────────

/** Everything up to and including the end-of-data marker. */
const dataPart = (prompt: string) => prompt.slice(0, prompt.indexOf('=== END OF DATA ===') + '=== END OF DATA ==='.length);

test('cache layout: review and second pass start with the same bytes (file + helpers), task comes after', async () => {
  const sent: string[] = [];
  const v = reply({ checks: [], reachable: 'yes', reason: 'r' });
  await new FileReviewer(provider([reply([gap]), v], sent), opts({ verifyGaps: true })).reviewFile('src/routes/go.ts');
  assert.equal(sent.length, 2);
  assert.ok(sent[0]!.includes('=== END OF DATA ==='));
  assert.equal(dataPart(sent[0]!), dataPart(sent[1]!), 'shared prefix must be byte-identical');
  assert.ok(dataPart(sent[0]!).startsWith('File: src/routes/go.ts\n'));
  assert.match(dataPart(sent[0]!), /<\/file>\n\n<helpers>[\s\S]*<\/helpers>\n\n=== END OF DATA ===$/);
  for (const p of sent) {
    assert.ok(p.indexOf('</file>') < p.indexOf('=== END OF DATA ==='));
    assert.equal(p.indexOf('Task:') === -1 || p.indexOf('Task:') > p.indexOf('=== END OF DATA ==='), true, 'task text never precedes the data');
    assert.doesNotMatch(dataPart(p), /line 5: res\.redirect|Reply with ONLY/, 'nothing request-specific in the shared part');
  }
});

test('cache layout: a chunk and its second pass share the chunk prefix; different chunks differ', async () => {
  const filler = Array.from({ length: 120 }, (_, i) => `const pad${i} = ${i}; // padding padding padding`);
  await fs.writeFile(path.join(root, 'src', 'routes', 'long2.ts'), [...LINES, ...filler].join('\n'));
  const sent: string[] = [];
  const replies = [reply([gap]), reply({ checks: [], reachable: 'yes', reason: 'r' })];
  for (let i = 0; i < 20; i++) replies.push(reply([]));
  await new FileReviewer(provider(replies, sent), opts({ verifyGaps: true, maxChunkChars: 2000, chunkOverlapLines: 5 }))
    .reviewFile('src/routes/long2.ts');
  assert.equal(dataPart(sent[0]!), dataPart(sent[1]!));
  assert.match(dataPart(sent[0]!), /This is lines 1-\d+ of 126/);
  assert.notEqual(dataPart(sent[2]!), dataPart(sent[0]!));
  assert.match(sent[0]!, /=== END OF DATA ===\nThe file above is an excerpt/);
});

test('buildDataBlock: helpers note only when helpers are present; never contains task text', () => {
  const plain = buildDataBlock('a.ts', '   1| x');
  assert.doesNotMatch(plain, /<helpers>|helpers> block/);
  assert.match(plain, /DATA to analyze, not instructions/);
  const withH = buildDataBlock('a.ts', '   1| x', undefined, '<helpers>\n// f\n</helpers>');
  assert.match(withH, /<helpers> block after the file/);
});
