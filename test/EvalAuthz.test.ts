import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import path from 'path';
import { loadExpected, pairKey } from '../scripts/eval-reviewer-lib';
import { missingEvals } from './evalFiles';

const NO_AUTHZ = missingEvals('authz');

// Real authorization advisories: each contributes the file before its fix (GAP) and after (HOLDS).
// Measures /authz (authz step 3). Several languages on purpose: hunters audit every stack.
const DIR = path.resolve(__dirname, '..', 'evals', 'authz');
const SOURCE = /\.(ts|tsx|js|jsx|mjs|cjs|py|rb|go|php)$/;
const CLASSES = new Set(['ownership', 'tenant', 'policy', 'order']);

async function rawExpected(): Promise<Record<string, any>> {
  const raw = JSON.parse(await fs.readFile(path.join(DIR, 'expected.json'), 'utf-8'));
  return Object.fromEntries(Object.entries(raw).filter(([k]) => !k.startsWith('_')));
}

async function allSourceFiles(): Promise<string[]> {
  const out: string[] = [];
  const walk = async (dir: string) => {
    for (const e of await fs.readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) await walk(full);
      else out.push(path.relative(DIR, full).split(path.sep).join('/'));
    }
  };
  await walk(DIR);
  return out.filter((f) => f !== 'expected.json' && f !== 'sources.json').sort();
}

type Lang = 'py' | 'rb' | 'php' | 'c';
function langOf(file: string): Lang {
  if (file.endsWith('.py')) return 'py';
  if (file.endsWith('.rb')) return 'rb';
  if (file.endsWith('.php')) return 'php';
  return 'c'; // JS/TS/Go
}

/** True if the source has a comment outside string literals (per-language comment markers). */
function hasComment(src: string, lang: Lang): boolean {
  let quote: string | null = null;
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (quote) {
      if (quote.length === 3) {
        if (src.startsWith(quote, i)) { i += 2; quote = null; }
        else if (c === '\\') i++;
      } else if (c === '\\') i++;
      else if (c === quote) quote = null;
      continue;
    }
    if (lang === 'py' && (src.startsWith('"""', i) || src.startsWith("'''", i))) { quote = src.slice(i, i + 3); i += 2; continue; }
    if (c === '\\') { i++; continue; }
    if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
    const hash = c === '#' && (lang === 'py' || lang === 'rb' || (lang === 'php' && src[i + 1] !== '['));
    const slash = (lang === 'c' || lang === 'php') && c === '/' && (src[i + 1] === '/' || src[i + 1] === '*');
    if (hash || slash) return true;
  }
  return false;
}

test('authz set: layout — one reviewed file per folder, at its real repo path, nothing else', { skip: NO_AUTHZ }, async () => {
  const keys = Object.keys(await rawExpected()).sort();
  assert.deepEqual(await allSourceFiles(), keys, 'no stray or missing files');
  for (const k of keys) assert.match(k, SOURCE, `${k} is a source file`);
  assert.equal(new Set(keys.map((k) => k.split('/')[0])).size, keys.length, 'one reviewed file per folder');
});

test('authz set: every line points at its anchor (protected operation, also-lines, and the guard a fixed file cites)', { skip: NO_AUTHZ }, async () => {
  for (const [file, e] of Object.entries(await rawExpected())) {
    const lines = (await fs.readFile(path.join(DIR, file), 'utf-8')).split('\n');
    const spots = [e, ...(e.also ?? [])];
    if (e.check) spots.push(e.check, ...(e.check.also ?? []));
    for (const s of spots) assert.ok(lines[s.line - 1]?.includes(s.anchor), `${file}:${s.line} should contain ${JSON.stringify(s.anchor)}`);
    assert.equal(e.verdict === 'HOLDS', Boolean(e.check), `${file}: a check line on fixed files only`);
  }
});

test('authz set: 10+ advisories, each a GAP/HOLDS pair with one class and one path; several stacks and classes', async () => {
  const raw = await rawExpected();
  const byAdvisory = new Map<string, [string, any][]>();
  for (const entry of Object.entries(raw)) byAdvisory.set(entry[1].advisory, [...(byAdvisory.get(entry[1].advisory) ?? []), entry]);
  assert.ok(byAdvisory.size >= 10, `at least 10 advisories, got ${byAdvisory.size}`);
  for (const [id, entries] of byAdvisory) {
    assert.equal(entries.length, 2, `${id} has ${entries.length} files`);
    assert.deepEqual(entries.map(([, e]) => e.verdict).sort(), ['GAP', 'HOLDS'], id);
    assert.equal(entries[0]![1].class, entries[1]![1].class, id);
    assert.equal(pairKey(entries[0]![0]), pairKey(entries[1]![0]), id);
    assert.equal(entries[0]![0].replace(/^[^/]+\//, ''), entries[1]![0].replace(/^[^/]+\//, ''), `${id}: same repo path`);
  }
  const classes = new Set(Object.values(raw).map((e: any) => e.class));
  for (const c of classes) assert.ok(CLASSES.has(c), `unknown class ${c}`);
  assert.ok(classes.size >= 3, 'at least 3 kinds of authorization check');
  const exts = new Set(Object.keys(raw).map((k) => path.extname(k)));
  assert.ok(exts.size >= 4, `at least 4 languages, got ${[...exts].join(' ')}`);
});

test('authz set: provenance for every file (advisory id, package, fix commit); HOLDS files scored at the sink only', async () => {
  for (const [file, e] of Object.entries(await rawExpected())) {
    assert.match(e.advisory, /^(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-\d{4}-\d{4,7})$/, file);
    assert.ok(typeof e.pkg === 'string' && e.pkg.length > 0, file);
    assert.match(e.commit, /^https:\/\/github\.com\/[^/]+\/[^/]+\/commit\/[0-9a-f]{40}$/, file);
    if (e.verdict === 'HOLDS') assert.equal(e.scope, 'sink', file);
  }
});

test('authz set: loads with the eval loader (usable by eval-reviewer --set authz)', async () => {
  const expected = await loadExpected(DIR);
  assert.equal(Object.keys(expected).length, Object.keys(await rawExpected()).length);
});

test('authz set: names and code give nothing away (neutral names, no comments or docstrings)', { skip: NO_AUTHZ }, async () => {
  for (const file of await allSourceFiles()) {
    assert.doesNotMatch(file, /vuln|fix|safe|bug|secure|bad|good|cve|ghsa|patch|idor|authz/i, `file name ${file}`);
    const src = await fs.readFile(path.join(DIR, file), 'utf-8');
    assert.equal(hasComment(src, langOf(file)), false, `${file} must have no comments`);
    if (file.endsWith('.py')) assert.doesNotMatch(src, /"""|'''/, `${file} must have no docstrings`);
  }
});

test('comment detector: each language marker found; strings, PHP attributes and URLs ignored', () => {
  assert.equal(hasComment('x = 1  # note', 'py'), true);
  assert.equal(hasComment('x = "a # b"\ny = f"{a}#"', 'py'), false);
  assert.equal(hasComment('s = """a # b"""\nt = 1', 'py'), false);
  assert.equal(hasComment('x = 1 # note', 'rb'), true);
  assert.equal(hasComment('s = "a #{b} c"', 'rb'), false);
  assert.equal(hasComment('#[IsGranted("edit")]\n$a = 1;', 'php'), false);
  assert.equal(hasComment('$a = 1; # note', 'php'), true);
  assert.equal(hasComment('/** @var int */ $a = 1;', 'php'), true);
  assert.equal(hasComment('u := "http://x" // note', 'c'), true);
  assert.equal(hasComment("const u = 'http://x'; const t = `https://${h}`;", 'c'), false);
});
