import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TokenTracker } from '../src/engine/TokenTracker';

test('TokenTracker: sums prompt, completion and cached tokens; missing cache counts as 0', () => {
  const t = new TokenTracker();
  t.record({ model: 'm', promptTokens: 1000, completionTokens: 50, cachedTokens: 600 });
  t.record({ model: 'm', promptTokens: 200, completionTokens: 10 });
  const s = t.getSummary();
  assert.equal(s.totalRequests, 2);
  assert.equal(s.promptTokens, 1200);
  assert.equal(s.cachedPromptTokens, 600);
  assert.equal(s.completionTokens, 60);
  assert.equal(s.totalTokens, 1260);
});
