import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import path from 'path';
import { cleanSource } from '../scripts/eval-clean';

const EVALS = path.resolve(__dirname, '..', 'evals');
const read = (set: string, f: string) => JSON.parse(readFileSync(path.join(EVALS, set, f), 'utf-8'));

test('sources.json: every eval file and helper has a pinned commit URL and checksum, and nothing extra', () => {
  for (const set of ['cve', 'authz']) {
    const sources = read(set, 'sources.json');
    const wanted = Object.entries<any>(read(set, 'expected.json')).filter(([k]) => !k.startsWith('_')).flatMap(([k, e]) => [k, ...(e.helpers ?? [])]);
    assert.deepEqual(Object.keys(sources).sort(), wanted.sort(), set);
    for (const [f, s] of Object.entries<any>(sources)) {
      assert.match(s.url, /^https:\/\/raw\.githubusercontent\.com\/[^/]+\/[^/]+\/[0-9a-f]{40}\^?\//, f);
      assert.ok(s.url.endsWith(f.slice(f.indexOf('/'))), `${f}: same repo path`);
      assert.match(s.sha256, /^[0-9a-f]{64}$/, f);
      assert.ok(!path.normalize(f).startsWith('..') && !path.isAbsolute(f), f);
    }
  }
});

test('cleanSource: comments and docstrings go, strings that look like comments stay', () => {
  assert.equal(cleanSource('a.ts', "// note\nconst u = 'http://x'; // y\n"), "const u = 'http://x';\n");
  assert.equal(cleanSource('a.py', '# top\ndef f():\n    """Doc.\n\n    More."""\n    x = "a # b"  # tail\n    return x\n'), 'def f():\n    x = "a # b"\n    return x\n');
  assert.equal(cleanSource('a.go', 'x := "http://a"\n// one\n// two\ny := 1 // tail\n'), 'x := "http://a"\n\ny := 1\n');
  assert.equal(cleanSource('a.php', "<?php\n/**\n * Doc\n */\n#[Route('/x')]\n$a = '# no'; # yes\n"), "<?php\n#[Route('/x')]\n$a = '# no';\n");
  assert.equal(cleanSource('a.rb', '# frozen\nx = "#{y}" # z\n'), '\nx = "#{y}"\n');
});
