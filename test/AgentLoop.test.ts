import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AgentLoop, CompletionResult, LLMProvider } from '../src/engine/AgentLoop';
import { PermissionManager } from '../src/engine/PermissionManager';

function managers() {
  const history: any[] = [];
  const executed: string[] = [];
  const tm: any = {
    executeTool: async (n: string) => { executed.push(n); if (n === 'boom') throw new Error('kaboom'); return { ok: n }; },
    getToolDefinitions: () => []
  };
  const cm: any = { appendHistory: (role: string, content: string) => history.push({ role, content }), getHistory: () => history };
  return { tm, cm, history, executed };
}
const scripted = (steps: (CompletionResult | Error)[]): LLMProvider => ({
  async generateCompletion() { const s = steps.shift(); if (!s || s instanceof Error) throw s ?? new Error('done'); return s; }
});
const quiet = { log: () => {} };

test('primary-only security run completes and is tagged', async () => {
  const { tm, cm } = managers();
  const r = await new AgentLoop(tm, cm, scripted([
    { toolCall: { name: 'read_file', args: {} }, model: 'pro', isPrimary: true },
    { finalResponse: 'MITIGATED', model: 'pro', isPrimary: true }
  ]), { securityMode: true, ...quiet }).runAutonomousLoop(4);
  assert.equal(r.status, 'complete');
  assert.match(r.finalResponse!, /^\[model: pro\]/);
});
test('fallback on ANY step withholds the security verdict', async () => {
  const { tm, cm, history } = managers();
  const r = await new AgentLoop(tm, cm, scripted([
    { toolCall: { name: 'read_file', args: {} }, model: 'lite', isPrimary: false },
    { finalResponse: 'No vulnerability exists.', model: 'pro', isPrimary: true }
  ]), { securityMode: true, ...quiet }).runAutonomousLoop(4);
  assert.equal(r.status, 'withheld');
  assert.equal(r.finalResponse, undefined);
  assert.ok(!history.some((h) => h.role === 'assistant'), 'withheld draft must not enter history');
});
test('untagged provider result counts as fallback', async () => {
  const { tm, cm } = managers();
  const r = await new AgentLoop(tm, cm, scripted([{ finalResponse: 'safe' }]), { securityMode: true, ...quiet }).runAutonomousLoop();
  assert.equal(r.status, 'withheld');
});
test('non-security mode still answers from fallback, but tagged', async () => {
  const { tm, cm } = managers();
  const r = await new AgentLoop(tm, cm, scripted([{ finalResponse: 'hi', model: 'lite', isPrimary: false }]), quiet).runAutonomousLoop();
  assert.equal(r.status, 'complete');
  assert.match(r.finalResponse!, /\[model: lite\]/);
});
test('provider error is status error, not an answer', async () => {
  const { tm, cm } = managers();
  const r = await new AgentLoop(tm, cm, scripted([new Error('All models failed')]), { securityMode: true, ...quiet }).runAutonomousLoop();
  assert.equal(r.status, 'error');
  assert.equal(r.finalResponse, undefined);
});
test('max steps exhausted is incomplete, not silent', async () => {
  const { tm, cm } = managers();
  const step = { toolCall: { name: 'read_file', args: {} }, model: 'pro', isPrimary: true };
  const r = await new AgentLoop(tm, cm, scripted([step, step]), quiet).runAutonomousLoop(2);
  assert.equal(r.status, 'incomplete');
});
test('tool exception is fed back, loop continues', async () => {
  const { tm, cm, history } = managers();
  const r = await new AgentLoop(tm, cm, scripted([
    { toolCall: { name: 'boom', args: {} }, model: 'pro', isPrimary: true },
    { finalResponse: 'done', model: 'pro', isPrimary: true }
  ]), quiet).runAutonomousLoop();
  assert.equal(r.status, 'complete');
  assert.ok(history.some((h) => h.role === 'tool' && h.content.includes('kaboom')));
});
test('readonly permissions stop patch_file before it executes', async () => {
  const { tm, cm, executed } = managers();
  await new AgentLoop(tm, cm, scripted([
    { toolCall: { name: 'patch_file', args: { filePath: 'x', content: 'y' } }, model: 'pro', isPrimary: true },
    { finalResponse: 'done', model: 'pro', isPrimary: true }
  ]), { permissions: new PermissionManager('readonly', async () => true), ...quiet }).runAutonomousLoop();
  assert.ok(!executed.includes('patch_file'));
});
test('malformed tool args never reach the tool', async () => {
  const { tm, cm, executed } = managers();
  await new AgentLoop(tm, cm, scripted([
    { toolCall: { name: 'read_file', args: {}, argsError: 'bad json' }, model: 'pro', isPrimary: true },
    { finalResponse: 'done', model: 'pro', isPrimary: true }
  ]), quiet).runAutonomousLoop();
  assert.deepEqual(executed, []);
});
test('onUsage receives real counts per step', async () => {
  const { tm, cm } = managers();
  const seen: any[] = [];
  await new AgentLoop(tm, cm, scripted([
    { finalResponse: 'x', model: 'pro', isPrimary: true, usage: { promptTokens: 10, completionTokens: 2 } }
  ]), { onUsage: (u) => seen.push(u), ...quiet }).runAutonomousLoop();
  assert.deepEqual(seen, [{ model: 'pro', promptTokens: 10, completionTokens: 2 }]);
});
test('identical repeated tool call is not executed twice', async () => {
  const { tm, cm, executed, history } = managers();
  const step = { toolCall: { name: 'list_directory', args: { dirPath: './src' } }, model: 'pro', isPrimary: true };
  await new AgentLoop(tm, cm, scripted([step, step, step, { finalResponse: 'done', model: 'pro', isPrimary: true }]), quiet).runAutonomousLoop(6);
  assert.deepEqual(executed, ['list_directory']);
  assert.ok(history.some((h) => h.content.includes('already called')));
});
test('a refusal is status refused, never complete', async () => {
  const { tm, cm } = managers();
  const r = await new AgentLoop(tm, cm, scripted([
    { finalResponse: 'Sorry, I cannot fulfill your request to perform a security vulnerability analysis.', model: 'pro', isPrimary: true }
  ]), { securityMode: true, ...quiet }).runAutonomousLoop();
  assert.equal(r.status, 'refused');
  assert.equal(r.finalResponse, undefined);
});
test('answer before required tool ran is rejected once, then accepted after reading', async () => {
  const { tm, cm, history } = managers();
  const r = await new AgentLoop(tm, cm, scripted([
    { finalResponse: 'Looks fine.', model: 'pro', isPrimary: true },
    { toolCall: { name: 'read_file', args: { filePath: 'a.ts' } }, model: 'pro', isPrimary: true },
    { finalResponse: 'a.ts: UNKNOWN', model: 'pro', isPrimary: true }
  ]), { requiredBeforeAnswer: ['read_file'], ...quiet }).runAutonomousLoop(5);
  assert.equal(r.status, 'complete');
  assert.ok(history.some((h) => h.role === 'user' && h.content.includes('without calling read_file')));
});
test('answering twice without the required tool ends incomplete', async () => {
  const { tm, cm } = managers();
  const r = await new AgentLoop(tm, cm, scripted([
    { finalResponse: 'No issues.', model: 'pro', isPrimary: true },
    { toolCall: { name: 'list_directory', args: {} }, model: 'pro', isPrimary: true },
    { finalResponse: 'Still no issues.', model: 'pro', isPrimary: true }
  ]), { requiredBeforeAnswer: ['read_file'], ...quiet }).runAutonomousLoop(5);
  assert.equal(r.status, 'incomplete');
  assert.equal(r.finalResponse, undefined);
});
test('a FAILED required tool call does not count', async () => {
  const { tm, cm } = managers();
  const r = await new AgentLoop(tm, cm, scripted([
    { toolCall: { name: 'boom', args: {} }, model: 'pro', isPrimary: true },
    { finalResponse: 'done', model: 'pro', isPrimary: true },
    { finalResponse: 'done again', model: 'pro', isPrimary: true }
  ]), { requiredBeforeAnswer: ['boom'], ...quiet }).runAutonomousLoop(5);
  assert.equal(r.status, 'incomplete');
});
