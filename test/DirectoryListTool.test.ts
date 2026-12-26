import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { DirectoryListTool } from '../src/tools/DirectoryListTool';

let sandbox: string, root: string, tool: DirectoryListTool;

before(async () => {
  sandbox = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'hk-ls-')));
  root = path.join(sandbox, 'root');
  await fs.mkdir(path.join(root, 'src', 'deep'), { recursive: true });
  await fs.writeFile(path.join(root, 'src', 'b.ts'), '');
  await fs.writeFile(path.join(root, 'src', 'a.ts'), '');
  await fs.mkdir(path.join(sandbox, 'secret-dir'));
  await fs.writeFile(path.join(sandbox, 'secret-dir', 'id_rsa'), 'KEY');
  await fs.mkdir(path.join(sandbox, 'root-evil'));
  await fs.symlink(path.join(sandbox, 'secret-dir'), path.join(root, 'src', 'link-out'), 'dir');
  await fs.mkdir(path.join(root, 'many'));
  await Promise.all(Array.from({ length: 501 }, (_, i) => fs.writeFile(path.join(root, 'many', `f${String(i).padStart(3, '0')}`), '')));
  tool = new DirectoryListTool(root);
});
after(() => fs.rm(sandbox, { recursive: true, force: true }));

const ok = async (dirPath: string) => {
  const r: any = await tool.execute({ dirPath });
  assert.equal(r.status, 'success', r.message);
  return r;
};
const denied = async (dirPath: string, re: RegExp) => {
  const r: any = await tool.execute({ dirPath });
  assert.equal(r.status, 'error');
  assert.match(r.message, re);
  assert.ok(!JSON.stringify(r).includes('id_rsa'), 'must not leak outside listing');
};

test('lists the root', async () => {
  const r = await ok('.');
  assert.equal(r.dirPath, '.');
  assert.ok(r.items.some((i: any) => i.name === 'src' && i.type === 'directory'));
});
test('lists a subdir, sorted, and shows symlinks without following them', async () => {
  const r = await ok('src');
  assert.deepEqual(r.items.map((i: any) => [i.name, i.type]), [
    ['a.ts', 'file'], ['b.ts', 'file'], ['deep', 'directory'], ['link-out', 'symlink']
  ]);
});
test('blocks ../.. (listed folders outside the project)', () => denied('../..', /Not found or outside the project root/));
test('blocks absolute path outside root', () => denied(path.join(sandbox, 'secret-dir'), /Not found or outside the project root/));
test('blocks listing through a directory symlink', () => denied('src/link-out', /Not found or outside the project root/));
test('blocks prefix-collision sibling', () => denied('../root-evil', /Not found or outside the project root/));
test('rejects a file target', () => denied('src/a.ts', /Not a directory/));
test('missing directory is an error, not a crash', () => denied('nope', /Not found or outside the project root/));
test('caps entries and says so', async () => {
  const r = await ok('many');
  assert.equal(r.items.length, 500);
  assert.equal(r.total, 501);
  assert.equal(r.truncated, true);
});
test('rejects bad input', async () => {
  for (const v of ['', '   ', 'a\0b', 5 as any]) {
    assert.equal(((await tool.execute({ dirPath: v })) as any).status, 'error');
  }
});
