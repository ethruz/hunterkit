import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { PatchTool } from '../src/tools/PatchTool';

let sandbox: string, root: string, outside: string, tool: PatchTool;

before(async () => {
  sandbox = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'hk-patch-')));
  root = path.join(sandbox, 'root');
  await fs.mkdir(path.join(root, 'src'), { recursive: true });
  await fs.mkdir(path.join(root, '.git'));
  await fs.mkdir(path.join(root, 'node_modules'));
  outside = path.join(sandbox, 'victim.txt');
  await fs.writeFile(outside, 'ORIGINAL');
  await fs.writeFile(path.join(root, 'src', 'app.ts'), 'old');
  await fs.mkdir(path.join(sandbox, 'root-evil'));
  await fs.symlink(outside, path.join(root, 'link-file'));
  await fs.symlink(sandbox, path.join(root, 'link-dir'), 'dir');
  await fs.link(outside, path.join(root, 'hardlink.txt'));
  tool = new PatchTool(root);
});
after(() => fs.rm(sandbox, { recursive: true, force: true }));

const ok = async (filePath: string, content = 'x') => {
  const r = await tool.execute({ filePath, content });
  assert.equal(r.status, 'success', r.message);
};
const denied = async (filePath: string, re: RegExp, content = 'PWNED') => {
  const r = await tool.execute({ filePath, content });
  assert.equal(r.status, 'error');
  assert.match(r.message, re);
  assert.equal(await fs.readFile(outside, 'utf-8'), 'ORIGINAL', 'outside file must be untouched');
};

test('patches an existing file', async () => {
  await ok('src/app.ts', 'new');
  assert.equal(await fs.readFile(path.join(root, 'src', 'app.ts'), 'utf-8'), 'new');
});
test('creates a new file', async () => {
  await ok('src/new.ts', 'hi');
  assert.equal(await fs.readFile(path.join(root, 'src', 'new.ts'), 'utf-8'), 'hi');
});
test('leaves no temp files behind', async () => {
  const left = (await fs.readdir(path.join(root, 'src'))).filter((f) => f.includes('.hk-'));
  assert.deepEqual(left, []);
});
test('blocks ../ traversal', () => denied('../victim.txt', /Not found or outside the project root/));
test('blocks absolute path', () => denied(outside, /Not found or outside the project root/));
test('blocks prefix-collision sibling', () => denied('../root-evil/x.txt', /Not found or outside the project root/));
test('blocks writing through a file symlink', () => denied('link-file', /symlink/));
test('blocks writing through a directory symlink', () => denied('link-dir/victim.txt', /Not found or outside the project root/));
test('blocks hard-linked target', () => denied('hardlink.txt', /hard-linked/));
test('blocks .git', () => denied('.git/config', /protected/));
test('blocks node_modules', () => denied('node_modules/x.js', /protected/));
test('blocks .env variants', async () => { await denied('.env', /protected/); await denied('.env.local', /protected/); });
test('blocks writing the root itself', () => denied('.', /Not found or outside the project root/));
test('rejects missing parent dir', () => denied('nope/dir/x.ts', /Not found or outside the project root/));
test('rejects null byte', () => denied('a.ts\0', /null byte/));
test('rejects oversized patch', () => denied('src/big.ts', /maximum size/, 'a'.repeat(2 * 1024 * 1024 + 1)));
test('rejects bad args', async () => {
  assert.equal((await tool.execute({ filePath: '', content: 'x' })).status, 'error');
  assert.equal((await tool.execute({ filePath: 'a.ts', content: 5 as any })).status, 'error');
});
