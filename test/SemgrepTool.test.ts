import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { SemgrepTool, ExecFileFn } from '../src/tools/SemgrepTool';

let sandbox: string, root: string;

before(async () => {
  sandbox = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'hk-sg-')));
  root = path.join(sandbox, 'root');
  await fs.mkdir(path.join(root, 'src'), { recursive: true });
  await fs.writeFile(path.join(root, 'src', 'a.ts'), 'x');
  await fs.symlink(sandbox, path.join(root, 'out'), 'dir');
});
after(() => fs.rm(sandbox, { recursive: true, force: true }));

function fakeExec(behaviour: (file: string, args: string[]) => { stdout?: string; err?: any }, calls: any[] = []): ExecFileFn {
  return async (file, args, opts) => {
    calls.push({ file, args, opts });
    const b = behaviour(file, args);
    if (b.err) throw b.err;
    return { stdout: b.stdout ?? '', stderr: '' };
  };
}
const results = (n: number) => JSON.stringify({
  results: Array.from({ length: n }, (_, i) => ({
    check_id: 'rules.path-traversal', path: path.join(root, 'src', 'a.ts'), start: { line: i + 1 },
    extra: { severity: 'WARNING', message: 'user input reaches fs call' }
  })),
  errors: []
});
const mk = (exec: ExecFileFn) => new SemgrepTool({ rootDir: root, config: 'p/default', exec });

test('runs semgrep with an argument array, metrics off, inside the root', async () => {
  const calls: any[] = [];
  const r: any = await mk(fakeExec(() => ({ stdout: results(1) }), calls)).execute({ targetPath: 'src' });
  assert.equal(r.status, 'success');
  assert.equal(calls[0].file, 'semgrep');
  assert.ok(calls[0].args.includes('--metrics=off'));
  assert.equal(calls[0].args.at(-1), path.join(root, 'src'));
  assert.equal(calls[0].opts.cwd, root);
});
test('parses matches into relative file + line', async () => {
  const r: any = await mk(fakeExec(() => ({ stdout: results(2) }))).execute({ targetPath: 'src' });
  assert.deepEqual(r.matches.map((m: any) => [m.file, m.line]), [[path.join('src', 'a.ts'), 1], [path.join('src', 'a.ts'), 2]]);
});
test('shell metacharacters in the target never reach a shell', async () => {
  const calls: any[] = [];
  const r: any = await mk(fakeExec(() => ({ stdout: results(0) }), calls)).execute({ targetPath: 'src; rm -rf ~' });
  assert.equal(r.status, 'error');
  assert.equal(calls.length, 0, 'semgrep must not even be invoked for a nonexistent target');
});
test('blocks ../ traversal before running anything', async () => {
  const calls: any[] = [];
  const r: any = await mk(fakeExec(() => ({ stdout: results(0) }), calls)).execute({ targetPath: '..' });
  assert.match(r.message, /Not found or outside the project root/);
  assert.equal(calls.length, 0);
});
test('blocks symlink escape before running anything', async () => {
  const calls: any[] = [];
  const r: any = await mk(fakeExec(() => ({ stdout: results(0) }), calls)).execute({ targetPath: 'out' });
  assert.match(r.message, /Not found or outside the project root/);
  assert.equal(calls.length, 0);
});
test('semgrep not installed is "unavailable" and says it is NOT a clean result', async () => {
  const r: any = await mk(fakeExec(() => ({ err: Object.assign(new Error('spawn semgrep ENOENT'), { code: 'ENOENT' }) }))).execute({ targetPath: 'src' });
  assert.equal(r.status, 'unavailable');
  assert.match(r.message, /NOT a clean result/);
  assert.equal(r.matches, undefined);
});
test('timeout is an error, not an empty result', async () => {
  const r: any = await mk(fakeExec(() => ({ err: Object.assign(new Error('killed'), { killed: true, signal: 'SIGTERM' }) }))).execute({ targetPath: 'src' });
  assert.equal(r.status, 'error');
  assert.match(r.message, /timed out/);
});
test('non-zero exit with valid JSON still returns the matches', async () => {
  const r: any = await mk(fakeExec(() => ({ err: Object.assign(new Error('exit 2'), { code: 2, stdout: results(1) }) }))).execute({ targetPath: 'src' });
  assert.equal(r.status, 'success');
  assert.equal(r.total, 1);
});
test('garbage output is an error, never "success with 0 matches"', async () => {
  const r: any = await mk(fakeExec(() => ({ stdout: 'Traceback (most recent call last)...' }))).execute({ targetPath: 'src' });
  assert.equal(r.status, 'error');
});
test('caps matches at 50 and says so', async () => {
  const r: any = await mk(fakeExec(() => ({ stdout: results(60) }))).execute({ targetPath: 'src' });
  assert.equal(r.matches.length, 50);
  assert.equal(r.total, 60);
  assert.equal(r.truncated, true);
});
