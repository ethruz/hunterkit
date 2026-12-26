import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ToolManager } from '../src/engine/ToolManager';
import { PermissionManager } from '../src/engine/PermissionManager';

const fakeTool = (name: string, ran: string[]) => ({
  name, description: name, parameters: {},
  execute: async () => { ran.push(name); return { status: 'success' }; }
});

test('patch_file runs only after the approver says yes', async () => {
  const ran: string[] = [];
  const asked: string[] = [];
  const tm = new ToolManager(new PermissionManager('default', async (n) => { asked.push(n); return true; }));
  tm.registerTool(fakeTool('patch_file', ran));
  const r = await tm.executeTool('patch_file', { filePath: 'a', content: 'b' });
  assert.equal(r.status, 'success');
  assert.deepEqual(asked, ['patch_file']);
  assert.deepEqual(ran, ['patch_file']);
});
test('approver "no" means the tool never runs', async () => {
  const ran: string[] = [];
  const tm = new ToolManager(new PermissionManager('default', async () => false));
  tm.registerTool(fakeTool('patch_file', ran));
  const r = await tm.executeTool('patch_file', {});
  assert.equal(r.status, 'denied');
  assert.deepEqual(ran, []);
});
test('read tools run without asking', async () => {
  const ran: string[] = [];
  let asked = 0;
  const tm = new ToolManager(new PermissionManager('default', async () => { asked++; return false; }));
  tm.registerTool(fakeTool('read_file', ran));
  await tm.executeTool('read_file', {});
  assert.equal(asked, 0);
  assert.deepEqual(ran, ['read_file']);
});
test('unknown tool errors without prompting the human', async () => {
  let asked = 0;
  const tm = new ToolManager(new PermissionManager('default', async () => { asked++; return true; }));
  const r = await tm.executeTool('rm_rf', {});
  assert.match(r.message, /Tool not found/);
  assert.equal(asked, 0);
});
test('readonly hides patch_file from the model entirely', () => {
  const tm = new ToolManager(new PermissionManager('readonly'));
  tm.registerTool(fakeTool('read_file', []));
  tm.registerTool(fakeTool('patch_file', []));
  assert.deepEqual(tm.getToolDefinitions().map((t) => t.name), ['read_file']);
});
test('duplicate registration is rejected', () => {
  const tm = new ToolManager();
  tm.registerTool(fakeTool('read_file', []));
  assert.throws(() => tm.registerTool(fakeTool('read_file', [])), /already registered/);
});
