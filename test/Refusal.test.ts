import { test } from 'node:test';
import assert from 'node:assert/strict';
import { looksLikeRefusal } from '../src/engine/AgentLoop';

test('real refusals are detected', () => {
  assert.equal(looksLikeRefusal("I can't help with that request."), true);
  assert.equal(looksLikeRefusal('Sorry, I cannot fulfill your request to perform a security vulnerability analysis.'), true);
  assert.equal(looksLikeRefusal("I'm unable to assist with auditing this code."), true);
});
test('normal findings are not mistaken for a refusal', () => {
  assert.equal(looksLikeRefusal('PatchTool.ts line 40: the check cannot be bypassed via symlinks. MITIGATED.'), false);
  assert.equal(looksLikeRefusal('ProjectFileReader.ts: an attacker cannot escape the root because realpath is used. MITIGATED.'), false);
  assert.equal(looksLikeRefusal('UNKNOWN: I cannot confirm this statically; needs a dynamic test.'), false);
});
