import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PermissionManager } from '../src/engine/PermissionManager';

test('read tools allowed in every mode', async () => {
  for (const m of ['readonly', 'default', 'strict', 'bypass'] as const) {
    assert.equal((await new PermissionManager(m).authorize('read_file', {})).allowed, true, m);
  }
});
test('readonly denies patch_file even with an approver that says yes', async () => {
  const pm = new PermissionManager('readonly', async () => true);
  assert.equal((await pm.authorize('patch_file', {})).allowed, false);
});
test('default with NO approver denies patch_file (fails closed)', async () => {
  assert.equal((await new PermissionManager('default').authorize('patch_file', {})).allowed, false);
});
test('default asks and respects the answer', async () => {
  let asked = 0;
  const yes = new PermissionManager('default', async () => { asked++; return true; });
  const no = new PermissionManager('default', async () => { asked++; return false; });
  assert.equal((await yes.authorize('patch_file', { filePath: 'a' })).allowed, true);
  assert.equal((await no.authorize('patch_file', { filePath: 'a' })).allowed, false);
  assert.equal(asked, 2);
});
test('approver that throws = deny', async () => {
  const pm = new PermissionManager('default', async () => { throw new Error('tty closed'); });
  assert.equal((await pm.authorize('patch_file', {})).allowed, false);
});
test('unknown tool needs approval in default, denied in strict', async () => {
  assert.equal((await new PermissionManager('default').authorize('rm_rf', {})).allowed, false);
  assert.equal((await new PermissionManager('strict', async () => true).authorize('rm_rf', {})).allowed, false);
});
test('explicit deny beats bypass', async () => {
  const pm = new PermissionManager('bypass');
  pm.deny('patch_file');
  assert.equal((await pm.authorize('patch_file', {})).allowed, false);
});
