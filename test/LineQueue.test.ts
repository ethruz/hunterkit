import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'events';
import { execFile } from 'child_process';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { LineQueue } from '../src/engine/LineQueue';

test('lines pasted while a command runs are queued and come out in order — none dropped', async () => {
  const src = new EventEmitter();
  const q = new LineQueue(src);
  const first = q.next();
  src.emit('line', '/finding f4c4 triaged');
  src.emit('line', '/finding f4c4 confirmed PoC in VM');   // arrives while the first one "runs"
  src.emit('line', '/finding f4c4 reported GHSA-x');
  assert.equal(await first, '/finding f4c4 triaged');
  assert.equal(q.pending, 2);
  assert.equal(await q.next(), '/finding f4c4 confirmed PoC in VM');
  assert.equal(await q.next(), '/finding f4c4 reported GHSA-x');
  assert.equal(q.pending, 0);
});

test('approvals: a queued "yes" never answers; only a line typed after the question does, and queued lines stay queued', async () => {
  const src = new EventEmitter();
  const q = new LineQueue(src);
  src.emit('line', 'yes');           // pasted before the approval question existed
  src.emit('line', '/findings');
  const answer = q.nextFresh();
  src.emit('line', 'no');
  assert.equal(await answer, 'no');
  assert.equal(await q.next(), 'yes'); // still there, as a command line (an unknown prompt, not consent)
  assert.equal(await q.next(), '/findings');
});

test('closed input: next() and a pending approval both get null (approval null = deny); late lines are ignored', async () => {
  const src = new EventEmitter();
  const q = new LineQueue(src);
  const approval = q.nextFresh();
  src.emit('close');
  assert.equal(await approval, null);
  assert.equal(await q.next(), null);
  src.emit('line', 'yes');
  assert.equal(q.pending, 0);
});

test('two concurrent next() calls are a bug and say so instead of losing a line', async () => {
  const q = new LineQueue(new EventEmitter());
  void q.next();
  await assert.rejects(q.next(), /already waiting/);
});

// End to end: the real CLI, three commands piped in at once (what a paste does). No network:
// only local commands run, against a throwaway findings folder.
const tmp: string[] = [];
after(async () => { for (const d of tmp) await fs.rm(d, { recursive: true, force: true }); });

test('CLI end to end: every pasted command runs, in order', { timeout: 60_000 }, async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-cli-'));
  tmp.push(dir);
  const root = path.resolve(__dirname, '..');
  const out = await new Promise<string>((resolve, reject) => {
    const child = execFile(path.join(root, 'node_modules', '.bin', 'tsx'), [path.join(root, 'src', 'cli.ts')], {
      cwd: root,
      timeout: 50_000,
      env: { ...process.env, NODE_NO_WARNINGS: '1', HUNTERKIT_BASE_URL: 'http://127.0.0.1:9/v1', HUNTERKIT_API_KEY: 'test-key', HUNTERKIT_MODELS: 'fake-model', HUNTERKIT_FINDINGS_DIR: dir }
    }, (err, stdout) => (err && !stdout ? reject(err) : resolve(stdout)));
    child.stdin!.end('/findings\n/finding abcd triaged\n/findings bogus\nexit\n');
  });
  const iNone = out.indexOf('No findings.');
  const iMissing = out.indexOf('No finding abcd');
  const iBogus = out.indexOf('Unknown status "bogus"');
  const iExit = out.indexOf('Session token usage');
  assert.ok(iNone > 0 && iMissing > iNone && iBogus > iMissing && iExit > iBogus, `all four ran, in order:\n${out.slice(-1500)}`);
  assert.ok(!out.includes('test-key'), 'the API key is never printed');
});
