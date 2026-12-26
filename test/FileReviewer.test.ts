import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { FileReviewer, extractJsonArray, isGrounded, verdictFor, formatReport, replyExcerpt } from '../src/engine/FileReviewer';
import { CompletionResult, LLMProvider } from '../src/engine/AgentLoop';

let sandbox: string, root: string;

before(async () => {
  sandbox = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'hk-review-')));
  root = path.join(sandbox, 'root');
  await fs.mkdir(path.join(root, 'src', 'tools'), { recursive: true });
  await fs.mkdir(path.join(root, 'node_modules', 'pkg'), { recursive: true });
  await fs.writeFile(path.join(root, 'src', 'tools', 'a.ts'),
    "import fs from 'fs';\nexport function read(p: string) {\n  return fs.readFileSync(p, 'utf-8');\n}\n");
  await fs.writeFile(path.join(root, 'src', 'tools', 'b.ts'), 'export const x = 1;\n');
  await fs.writeFile(path.join(root, 'src', 'tools', 'notes.md'), '# not code');
  await fs.writeFile(path.join(root, 'src', 'tools', 'types.d.ts'), 'declare const y: number;');
  await fs.writeFile(path.join(root, 'node_modules', 'pkg', 'index.js'), 'evil()');
  await fs.mkdir(path.join(root, 'evals', 'reviewer'), { recursive: true });
  await fs.writeFile(path.join(root, 'evals', 'reviewer', 'planted.ts'), 'eval(process.argv[2]);\n');
  await fs.writeFile(path.join(sandbox, 'outside.ts'), 'secret()');
  await fs.symlink(path.join(sandbox, 'outside.ts'), path.join(root, 'src', 'tools', 'link.ts'));
});
after(() => fs.rm(sandbox, { recursive: true, force: true }));

// Scripted provider: one reply per call, records what it was sent.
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
const gapFlow = { line: 3, code: "return fs.readFileSync(p, 'utf-8');", input: 'param p', sink: 'fs.readFileSync', checks: [], status: 'GAP', reason: 'no path check' };

test('lists only source files: no symlinks, node_modules, .d.ts or non-code', async () => {
  const r = new FileReviewer(provider([]), { rootDir: root, log: () => {} });
  const { files } = await r.listFiles('src');
  assert.deepEqual(files, [path.join('src', 'tools', 'a.ts'), path.join('src', 'tools', 'b.ts')]);
});
test('refuses a target outside the root', async () => {
  const r = new FileReviewer(provider([]), { rootDir: root, log: () => {} });
  await assert.rejects(r.listFiles('../'), /outside the project root/);
});
test('sends no tools and gives the model line-numbered code', async () => {
  const sent: any[] = [];
  const r = new FileReviewer(provider([reply([])], sent), { rootDir: root, log: () => {} });
  await r.reviewFile(path.join('src', 'tools', 'a.ts'));
  assert.deepEqual(sent[0].tools, []);
  assert.match(sent[0].messages[0].content, /\n {3}3\| {3}return fs\.readFileSync/);
});
test('a grounded GAP makes the file verdict GAP', async () => {
  const r = new FileReviewer(provider([reply([gapFlow])]), { rootDir: root, log: () => {} });
  const f = await r.reviewFile(path.join('src', 'tools', 'a.ts'));
  assert.equal(f.verdict, 'GAP');
  assert.equal(f.flows[0].grounded, true);
});
test('a claim citing a line that does not exist is ignored', async () => {
  const fake = { ...gapFlow, line: 40, code: 'child_process.exec(userInput)' };
  const r = new FileReviewer(provider([reply([fake])]), { rootDir: root, log: () => {} });
  const f = await r.reviewFile(path.join('src', 'tools', 'a.ts'));
  assert.equal(f.flows[0].grounded, false);
  assert.equal(f.verdict, 'UNCLEAR');
  assert.match(f.note!, /don't match the file/);
});
test('a quote that does not match the cited line is ignored', async () => {
  const fake = { ...gapFlow, line: 3, code: 'eval(req.body.code)' };
  const r = new FileReviewer(provider([reply([fake])]), { rootDir: root, log: () => {} });
  const f = await r.reviewFile(path.join('src', 'tools', 'a.ts'));
  assert.equal(f.flows[0].grounded, false);
});
test('empty array is NO_FLOWS, never "safe"', async () => {
  const r = new FileReviewer(provider([reply([])]), { rootDir: root, log: () => {} });
  const f = await r.reviewFile(path.join('src', 'tools', 'b.ts'));
  assert.equal(f.verdict, 'NO_FLOWS');
});
test('prose instead of JSON is UNCLEAR', async () => {
  const r = new FileReviewer(provider([reply('Looks secure to me!')]), { rootDir: root, log: () => {} });
  const f = await r.reviewFile(path.join('src', 'tools', 'b.ts'));
  assert.equal(f.verdict, 'UNCLEAR');
});
test('JSON inside markdown fences still parses', () => {
  assert.deepEqual(extractJsonArray('Here you go:\n```json\n[{"line":1}]\n```'), [{ line: 1 }]);
});
test('per-file refusal is REFUSED and the review is PARTIAL', async () => {
  const no = reply("Sorry, I can't help with that.");
  const r = new FileReviewer(provider([reply([gapFlow]), no, { ...no }]), { rootDir: root, log: () => {} });
  const rep = await r.review('src/tools');
  assert.deepEqual(rep.files.map((f) => f.verdict), ['GAP', 'REFUSED']);
  assert.equal(rep.complete, false);
  assert.match(formatReport(rep), /Status: PARTIAL/);
});
test('fallback-model results are marked untrusted and the review is PARTIAL', async () => {
  const r = new FileReviewer(provider([reply([]), reply([], { model: 'lite', isPrimary: false })]), { rootDir: root, log: () => {} });
  const rep = await r.review('src/tools');
  assert.equal(rep.files[1].trusted, false);
  assert.equal(rep.complete, false);
  assert.match(formatReport(rep), /UNVERIFIED: fallback model/);
});
test('provider failure stops the run and marks the rest SKIPPED', async () => {
  const r = new FileReviewer(provider([new Error('All models failed')]), { rootDir: root, log: () => {} });
  const rep = await r.review('src/tools');
  assert.deepEqual(rep.files.map((f) => f.verdict), ['ERROR', 'SKIPPED']);
  assert.equal(rep.complete, false);
});
test('all primary, no refusals: COMPLETE, and the report never says "safe"', async () => {
  const r = new FileReviewer(provider([reply([gapFlow]), reply([])]), { rootDir: root, log: () => {} });
  const rep = await r.review('src/tools');
  assert.equal(rep.complete, true);
  const text = formatReport(rep);
  assert.match(text, /Status: COMPLETE/);
  assert.match(text, /\[GAP\] src.tools.a\.ts:3/);
  assert.doesNotMatch(text, /is safe|are safe|no vulnerabilit/i);
});
test('unknown status from the model is treated as UNCLEAR', () => {
  assert.equal(verdictFor([{ line: 1, code: 'x', input: '', sink: '', checks: [], status: 'UNCLEAR', reason: '', grounded: true }]).verdict, 'UNCLEAR');
});
test('grounding tolerates a ±2 line offset but not more', () => {
  const lines = ['a', 'b', "  fs.readFileSync(p, 'utf-8');", 'd', 'e', 'f', 'g'];
  assert.equal(isGrounded(lines, 5, "fs.readFileSync(p, 'utf-8');"), true);
  assert.equal(isGrounded(lines, 6, "fs.readFileSync(p, 'utf-8');"), false);
});
test('a single refusal is retried and the second answer is used', async () => {
  const sent: any[] = [];
  const r = new FileReviewer(provider([reply("I can't help with that."), reply([gapFlow])], sent), { rootDir: root, log: () => {} });
  const f = await r.reviewFile(path.join('src', 'tools', 'a.ts'));
  assert.equal(sent.length, 2);
  assert.equal(f.verdict, 'GAP');
});
test('errors and skips are not labelled as fallback-model results', async () => {
  const r = new FileReviewer(provider([new Error('Missing GEMINI_API_KEY.')]), { rootDir: root, log: () => {} });
  const text = formatReport(await r.review('src/tools'));
  assert.doesNotMatch(text, /UNVERIFIED: fallback model/);
  assert.match(text, /ERROR/);
});

test('non-JSON reply: UNCLEAR, and the note carries the first 160 chars of what the model said', async () => {
  const prose = 'Looks secure to me! ' + 'x'.repeat(300);
  const r = new FileReviewer(provider([reply(prose)]), { rootDir: root, log: () => {} });
  const f = await r.reviewFile(path.join('src', 'tools', 'b.ts'));
  assert.equal(f.verdict, 'UNCLEAR');
  assert.equal(f.note, `model reply was not a JSON array: ${prose.slice(0, 160)}…`);
  assert.ok(!f.note!.includes(prose.slice(0, 161)), 'nothing past 160 chars');
});
test('a short non-JSON reply is quoted whole, without an ellipsis', async () => {
  const r = new FileReviewer(provider([reply('Looks secure to me!')]), { rootDir: root, log: () => {} });
  const f = await r.reviewFile(path.join('src', 'tools', 'b.ts'));
  assert.equal(f.note, 'model reply was not a JSON array: Looks secure to me!');
});
test('reply excerpt strips terminal control characters from untrusted model text', () => {
  const out = replyExcerpt('\u001b[2Jhello\nworld\u0007');
  assert.equal(out, ' [2Jhello world ');
  assert.doesNotMatch(out, /[\u0000-\u001f\u007f-\u009f]/);
  assert.equal(replyExcerpt('  \n'), '(empty reply)');
});
test('auditing the project root skips evals/ (deliberately vulnerable fixtures), but an explicit evals target still works', async () => {
  const r = new FileReviewer(provider([]), { rootDir: root, log: () => {} });
  const { files } = await r.listFiles('.');
  assert.deepEqual(files, [path.join('src', 'tools', 'a.ts'), path.join('src', 'tools', 'b.ts')]);
  const direct = await r.listFiles(path.join('evals', 'reviewer'));
  assert.deepEqual(direct.files, [path.join('evals', 'reviewer', 'planted.ts')]);
});

// ---- JSON extraction robustness (real failure: gpt-oss-120b on settings-merge.js) ----
const flowObj = { line: 7, code: 'target[key] = source[key];', status: 'GAP' };
test('extractor: brackets inside JSON strings do not break parsing', () => {
  assert.deepEqual(extractJsonArray(JSON.stringify([flowObj])), [flowObj]);
});
test('extractor: prose with brackets AFTER the array is ignored', () => {
  const reply = `${JSON.stringify([flowObj])}\n\nNote: see line [7] and target[key] above.`;
  assert.deepEqual(extractJsonArray(reply), [flowObj]);
});
test('extractor: an echoed "[]" in prose does not hide the real findings', () => {
  const reply = `If there were none I would reply []. Findings:\n${JSON.stringify([flowObj])}`;
  assert.deepEqual(extractJsonArray(reply), [flowObj]);
});
test('extractor: trailing commas are tolerated', () => {
  const reply = '[\n  {"line": 7, "code": "target[key] = source[key];", "checks": [], "status": "GAP",},\n]';
  assert.deepEqual(extractJsonArray(reply), [{ line: 7, code: 'target[key] = source[key];', checks: [], status: 'GAP' }]);
});
test('extractor: a genuine empty reply is still []', () => {
  assert.deepEqual(extractJsonArray('[]'), []);
  assert.deepEqual(extractJsonArray('No flows found: []'), []);
});
test('extractor: prose with no array, or an array of non-objects, is null', () => {
  assert.equal(extractJsonArray('Looks fine to me.'), null);
  assert.equal(extractJsonArray('Lines [3, 7] look risky.'), null);
});
test('prompt: JSON.parse is not treated as a sink; unsafe deserializers and prototype pollution are', async () => {
  const sent: any[] = [];
  const r = new FileReviewer(provider([reply([])], sent), { rootDir: root, log: () => {} });
  await r.reviewFile(path.join('src', 'tools', 'b.ts'));
  const prompt = sent[0].messages[0].content as string;
  assert.match(prompt, /JSON\.parse is NOT a sink/);
  assert.match(prompt, /unsafe deserialization/);
  assert.match(prompt, /prototype pollution/);
});
test('prompt v2: NoSQL and redirect sinks; destination-only SSRF; config is not a source; signatures count as checks', async () => {
  const sent: any[] = [];
  const r = new FileReviewer(provider([reply([])], sent), { rootDir: root, log: () => {} });
  await r.reviewFile(path.join('src', 'tools', 'b.ts'));
  const prompt = sent[0].messages[0].content as string;
  assert.match(prompt, /NoSQL\/MongoDB queries/);
  assert.match(prompt, /\{"\$ne": null\}/);
  assert.match(prompt, /redirects \(res\.redirect/);
  assert.match(prompt, /controls the DESTINATION/);
  assert.match(prompt, /fixed or configured URL is NOT a sink/);
  assert.match(prompt, /Configuration \(environment variables, constants\)[^.]*not a source/);
  assert.match(prompt, /webhook signature verified/);
  assert.doesNotMatch(prompt, /an environment variable, a CLI argument/);
});
