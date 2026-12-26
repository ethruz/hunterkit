import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { execFileSync } from 'child_process';
import { ProjectFileReader } from '../src/tools/ProjectFileReader';

const isWin = process.platform === 'win32';

let sandbox: string;
let root: string;
let outside: string;
let tool: ProjectFileReader;

before(async () => {
  sandbox = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'hk-fileread-')));
  root = path.join(sandbox, 'root');
  await fs.mkdir(path.join(root, 'sub'), { recursive: true });

  outside = path.join(sandbox, 'secret.txt');
  await fs.writeFile(outside, 'TOP SECRET');

  await fs.writeFile(path.join(root, 'ok.txt'), 'hello');
  await fs.writeFile(path.join(root, 'sub', 'nested.txt'), 'nested');

  await fs.mkdir(path.join(sandbox, 'root-evil'));
  await fs.writeFile(path.join(sandbox, 'root-evil', 'x.txt'), 'evil');

  await fs.symlink(outside, path.join(root, 'link-to-secret'));
  await fs.symlink(sandbox, path.join(root, 'link-dir-out'), 'dir');
  await fs.symlink(path.join(root, 'ok.txt'), path.join(root, 'link-inside'));

  await fs.writeFile(path.join(root, 'big.txt'), Buffer.alloc(5 * 1024 * 1024 + 1, 0x61));
  await fs.writeFile(path.join(root, 'bin.dat'), Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x00, 0x01]));

  if (!isWin) execFileSync('mkfifo', [path.join(root, 'pipe')]);

  tool = new ProjectFileReader(root);
});

after(async () => {
  await fs.rm(sandbox, { recursive: true, force: true });
});

const denied = (filePath: string, re: RegExp) =>
  assert.rejects(() => tool.execute({ filePath }), re);

test('reads a normal file', async () => {
  assert.equal(await tool.execute({ filePath: 'ok.txt' }), 'hello');
});

test('reads a nested file via ./ path', async () => {
  assert.equal(await tool.execute({ filePath: './sub/nested.txt' }), 'nested');
});

test('reads through a symlink that stays inside root', async () => {
  assert.equal(await tool.execute({ filePath: 'link-inside' }), 'hello');
});

test('allows ../ that normalizes back inside root', async () => {
  assert.equal(await tool.execute({ filePath: 'sub/../ok.txt' }), 'hello');
});

test('blocks ../ traversal', () => denied('../secret.txt', /Not found or outside the project root/));

test('blocks absolute path outside root', () => denied(outside, /Not found or outside the project root/));

test('blocks prefix-collision sibling dir', () => denied('../root-evil/x.txt', /Not found or outside the project root/));

test('blocks file symlink escape', () => denied('link-to-secret', /Not found or outside the project root/));

test('blocks directory symlink escape', () => denied('link-dir-out/secret.txt', /Not found or outside the project root/));

test('rejects files over 5MB', () => denied('big.txt', /exceeds maximum/));

test('rejects binary files', () => denied('bin.dat', /binary/));

test('rejects directories', () => denied('sub', /not a regular file/));

test('rejects FIFO without hanging', { skip: isWin, timeout: 2000 }, () =>
  denied('pipe', /not a regular file/));

test('rejects null byte', () => denied('ok.txt\0../secret.txt', /null byte/));

test('rejects empty / non-string input', async () => {
  await denied('', /Invalid or missing/);
  await denied('    ', /Invalid or missing/);
  await assert.rejects(() => tool.execute({ filePath: 42 as any }), /Invalid or missing/);
});

test('missing file gives not-found, not a crash', () => denied('nope.txt', /Not found or outside the project root/));

test('advertises a filePath parameter schema to the model', () => {
  const t = new ProjectFileReader();
  assert.deepEqual((t as any).parameters.required, ['filePath']);
  assert.equal((t as any).parameters.properties.filePath.type, 'string');
});
