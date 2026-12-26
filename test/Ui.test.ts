import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { COMMANDS, findCommand, formatCommandHelp, formatHelp, suggest } from '../src/ui/help';
import { colorSupported, DEFAULT_THEME, isThemeName, loadTheme, saveTheme, stripControl, Theme, THEME_NAMES } from '../src/ui/theme';

const dirs: string[] = [];
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });
const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'hk-ui-')); dirs.push(d); return d; };
const cli = fs.readFileSync(path.join(__dirname, '..', 'src', 'cli.ts'), 'utf-8');

test('help: every command the CLI handles is documented, and every documented one is handled', () => {
  const handled = new Set([...cli.matchAll(/lower(?: === |\.startsWith\()'\/([a-z]+)/g)].map((m) => m[1]!));
  const documented = new Set(COMMANDS.map((c) => c.name).filter((n) => n !== 'exit'));
  assert.deepEqual([...handled].sort(), [...documented].sort());
  const text = formatHelp(new Theme('plain', false));
  for (const c of COMMANDS) assert.ok(text.includes(c.what), c.name);
});

test('help <command>: usage, examples and whether it needs a model', () => {
  const t = formatCommandHelp(findCommand('/scan')!, new Theme('plain', false));
  assert.match(t, /usage +\/scan \[path\]/);
  assert.match(t, /\/scan --audit 10/);
  assert.match(t, /model +optional/);
  assert.equal(findCommand('nope'), undefined);
});

test('typos: the closest command is suggested, nonsense is not', () => {
  assert.equal(suggest('/rotues'), 'routes');
  assert.equal(suggest('/sibling'), 'siblings');
  assert.equal(suggest('/advis'), 'advisories');
  assert.equal(suggest('/xyzzy'), null);
});

test('colour off: no escape codes at all — not a terminal, NO_COLOR, or the plain theme', () => {
  assert.equal(colorSupported({}, false), false);
  assert.equal(colorSupported({ NO_COLOR: '1', FORCE_COLOR: '1' }, true), false);
  assert.equal(colorSupported({ TERM: 'dumb' }, true), false);
  assert.equal(colorSupported({}, true), true);
  assert.equal(colorSupported({ FORCE_COLOR: '1' }, false), true);
  const line = '  GAP  src/a.ts:4  POST /x\n❌ no';
  assert.equal(new Theme('ocean', false).text(line), line);
  assert.equal(new Theme('plain', true).text(line), line);
});

test('colour on: only colour is added, the text itself never changes, in every theme', () => {
  const block = [
    'Scan of .: 3 source file(s) ranked, 1 route(s) found — riskiest first', '   14  to do     src/routes/invoices.js', '  GAP       src/a.ts  (1 flow)',
    '    code   : const x = await fetch(url)', '    2nd    : confirmed', '  GET    /api/x/:id  — r.js:2', '  3f2b8c1e9d4a  lead', '❌ Unknown', '⚠ careful', '  note: quiet', 'see /scan --audit'
  ].join('\n');
  for (const n of THEME_NAMES) assert.equal(stripControl(new Theme(n, true).text(block)), block, n);
  const out = new Theme('ocean', true).text(block);
  assert.match(out, /\x1b\[1;38;5;203mGAP\x1b\[0m/);
  assert.match(out, /\x1b\[38;5;117msrc\/a\.ts\x1b\[0m/);
  assert.match(out, /\x1b\[38;5;147mto do\x1b\[0m/);
  assert.equal(new Theme('ocean', true).text('0 files reviewed, read by hand, 5 to do'), '0 files reviewed, read by hand, 5 to do', 'ordinary words in a sentence stay plain');
  assert.ok(out.includes(' const x = await fetch(url)'), 'quoted code is left alone');
});

test('text from a target cannot move the cursor, set the title or recolour the terminal', () => {
  const evil = 'reason \x1b[2J\x1b[31mred\x1b]0;owned\x07 \x9b1mx\r done';
  for (const t of [new Theme('ocean', true), new Theme('ocean', false)]) {
    // eslint-disable-next-line no-control-regex
    assert.doesNotMatch(t.text(evil).replace(/\x1b\[[0-9;]*m/g, ''), /[\x00-\x08\x0b-\x1f\x7f-\x9f]/);
    assert.ok(!t.text(evil).includes('\x1b[2J') && !t.text(evil).includes('\x1b[31m'));
  }
});

test('theme choice: saved and loaded; the environment wins; damaged settings fall back to the default', () => {
  const d = tmp();
  assert.equal(loadTheme(d, {}).name, DEFAULT_THEME);
  saveTheme(d, 'ember');
  assert.equal(loadTheme(d, {}).name, 'ember');
  assert.equal(loadTheme(d, { HUNTERKIT_THEME: 'Matrix' }).name, 'matrix');
  const bad = loadTheme(d, { HUNTERKIT_THEME: 'pink' });
  assert.equal(bad.name, DEFAULT_THEME);
  assert.match(bad.note!, /not a theme/);
  fs.writeFileSync(path.join(d, 'settings.json'), '{ nope');
  assert.equal(loadTheme(d, {}).name, DEFAULT_THEME);
  assert.equal(isThemeName('toString'), false);
});
