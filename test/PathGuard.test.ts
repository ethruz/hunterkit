import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { secretReason } from '../src/tools/pathGuard';
import { ProjectFileReader } from '../src/tools/ProjectFileReader';
import { DirectoryListTool } from '../src/tools/DirectoryListTool';
import { PatchTool } from '../src/tools/PatchTool';
import { SemgrepTool } from '../src/tools/SemgrepTool';

// Credential files are never read; "missing" and "outside the root" give the same error.

let sandbox: string, root: string;
before(async () => {
  sandbox = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'hk-guard-')));
  root = path.join(sandbox, 'root');
  await fs.mkdir(path.join(root, '.ssh'), { recursive: true });
  await fs.mkdir(path.join(root, '.git'), { recursive: true });
  await fs.mkdir(path.join(root, 'src'), { recursive: true });
  const files: Record<string, string> = {
    '.env': 'API_KEY=live-secret',
    '.env.local': 'API_KEY=live-secret',
    '.env.example': 'API_KEY=',
    '.ssh/config': 'Host x',
    '.git/config': '[remote "origin"]\n url = https://user:token@github.com/x/y',
    'server.key': '-----BEGIN PRIVATE KEY-----',
    'id_ed25519': 'key',
    '.npmrc': '//registry.npmjs.org/:_authToken=npm_secret',
    'src/app.ts': 'export const ok = 1;\n'
  };
  for (const [f, c] of Object.entries(files)) await fs.writeFile(path.join(root, f), c);
  await fs.symlink(path.join(root, '.env'), path.join(root, 'src', 'innocent.ts'));
  await fs.mkdir(path.join(sandbox, 'outside-dir'));
  await fs.writeFile(path.join(sandbox, 'outside.txt'), 'outside');
});
after(() => fs.rm(sandbox, { recursive: true, force: true }));

const readErr = async (p: string) => {
  try { await new ProjectFileReader(root).execute({ filePath: p }); return 'READ'; } catch (e: any) { return String(e.message); }
};

test('secretReason: credentials yes, ordinary and example files no', () => {
  const yes = ['.env', '.env.production', '.ssh/known_hosts', 'deep/.aws/credentials', '.git/config', 'certs/server.key', 'a.pem', '.npmrc', 'id_rsa'];
  const no = ['src/app.ts', '.env.example', '.env.sample', 'environment.ts', 'keys.ts', 'docs/ssh.md', '.git/HEAD'];
  for (const p of yes) assert.ok(secretReason(p.split('/').join(path.sep)), `should refuse ${p}`);
  for (const p of no) assert.equal(secretReason(p.split('/').join(path.sep)), null, `should allow ${p}`);
});

test('ProjectFileReader never returns credential contents, even through a symlink with an innocent name', async () => {
  for (const p of ['.env', '.env.local', '.ssh/config', '.git/config', 'server.key', 'id_ed25519', '.npmrc', 'src/innocent.ts']) {
    const msg = await readErr(p);
    assert.match(msg, /^Refused: .* looks like a credential file/, p);
    assert.doesNotMatch(msg, /live-secret|token|PRIVATE|npm_secret/, `${p}: no content in the error`);
  }
  assert.equal(await readErr('.env.example'), 'READ');
  assert.equal(await readErr('src/app.ts'), 'READ');
});

test('ProjectFileReader: missing file and outside-root file give the same message (no existence oracle)', async () => {
  const missing = await readErr('nope.txt');
  const outside = await readErr('../outside.txt');
  const outsideMissing = await readErr('../does-not-exist.txt');
  const strip = (m: string) => m.replace(/: .*$/, '');
  assert.equal(strip(missing), 'Not found or outside the project root');
  assert.equal(strip(outside), strip(missing));
  assert.equal(strip(outsideMissing), strip(missing));
});

test('DirectoryListTool and SemgrepTool: same message for missing and outside', async () => {
  const list = new DirectoryListTool(root);
  const a = (await list.execute({ dirPath: 'nope' })) as any;
  const b = (await list.execute({ dirPath: '../outside-dir' })) as any;
  assert.equal(a.message.replace(/: .*$/, ''), b.message.replace(/: .*$/, ''));
  const sg = new SemgrepTool({ rootDir: root, exec: async () => { throw new Error('must not run'); } });
  const c = (await sg.execute({ targetPath: 'nope' })) as any;
  const d = (await sg.execute({ targetPath: '../outside-dir' })) as any;
  assert.equal(c.message.replace(/: .*$/, ''), d.message.replace(/: .*$/, ''));
  const e = (await sg.execute({ targetPath: '.env' })) as any;
  assert.match(e.message, /credential file/, 'semgrep is never pointed at a credential file');
});

test('PatchTool refuses key files too', async () => {
  const r = (await new PatchTool(root).execute({ filePath: 'certs.pem', content: 'x' })) as any;
  assert.equal(r.status, 'error');
  assert.match(r.message, /protected file \(key or certificate file\)/);
});
