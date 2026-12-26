import fs from 'fs';
import path from 'path';

/**
 * Terminal colours. The engine modules return plain text; everything here is presentation, applied
 * last, so tests, logs and saved files never contain colour codes.
 *
 * Colour is off when output isn't a terminal, when NO_COLOR is set, or with the 'plain' theme.
 */

export type Role = 'title' | 'accent' | 'path' | 'dim' | 'ok' | 'warn' | 'bad' | 'info' | 'prompt';
type Palette = Record<Role, string>;

const c = (n: number, bold = false) => `${bold ? '1;' : ''}38;5;${n}`;

/** 256-colour codes: also work in the old macOS Terminal, which has no true colour. */
export const THEMES = {
  ocean: { title: c(45, true), accent: c(81), path: c(117), dim: c(247), ok: c(78), warn: c(221), bad: c(203, true), info: c(147), prompt: c(45, true) },
  ember: { title: c(208, true), accent: c(215), path: c(223), dim: c(247), ok: c(114), warn: c(220), bad: c(196, true), info: c(180), prompt: c(208, true) },
  matrix: { title: c(46, true), accent: c(83), path: c(120), dim: c(245), ok: c(46), warn: c(226), bad: c(197, true), info: c(156), prompt: c(46, true) },
  violet: { title: c(177, true), accent: c(183), path: c(153), dim: c(247), ok: c(115), warn: c(222), bad: c(204, true), info: c(147), prompt: c(177, true) },
  light: { title: c(25, true), accent: c(26), path: c(24), dim: c(241), ok: c(28), warn: c(130), bad: c(160, true), info: c(55), prompt: c(25, true) }
} satisfies Record<string, Palette>;

export type ThemeName = keyof typeof THEMES | 'plain';
export const THEME_NAMES: ThemeName[] = [...(Object.keys(THEMES) as (keyof typeof THEMES)[]), 'plain'];
export const DEFAULT_THEME: ThemeName = 'ocean';
export const isThemeName = (s: string): s is ThemeName => (THEME_NAMES as string[]).includes(s);

export function colorSupported(env: NodeJS.ProcessEnv = process.env, isTTY: boolean = Boolean(process.stdout.isTTY)): boolean {
  if ((env.NO_COLOR ?? '') !== '') return false;
  if ((env.FORCE_COLOR ?? '') !== '' && env.FORCE_COLOR !== '0') return true;
  return isTTY && env.TERM !== 'dumb';
}

/** Text from a target or a model must not move the cursor or recolour the terminal. Keeps \n and \t. */
export function stripControl(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '').replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '');
}

// Words with a fixed meaning in HunterKit's own output.
const WORDS: Record<string, Role> = {
  GAP: 'bad', NO_AUTH: 'bad', NO_OWNERSHIP_CHECK: 'bad', NO_CHECK: 'bad', IDOR: 'bad', REFUSED: 'bad', ERROR: 'bad', 'OUT OF SCOPE': 'bad',
  UNCLEAR: 'warn', ROLE_ONLY: 'warn', PARTIAL: 'warn', ACCESSIBLE: 'warn', UNKNOWN: 'warn', 'LIKELY DUPLICATE': 'warn', 'POSSIBLE INCOMPLETE FIX': 'warn',
  HOLDS: 'ok', CHECKED: 'ok', HAS_CHECK: 'ok', BLOCKED: 'ok', COMPLETE: 'ok',
  NO_FLOWS: 'dim', SKIPPED: 'dim',
  GET: 'accent', HEAD: 'accent', OPTIONS: 'accent', ANY: 'accent', POST: 'warn', PUT: 'info', PATCH: 'info', DELETE: 'bad'
};
// The state column of a /scan row. Only there: in a sentence these are ordinary words.
const STATES: Record<string, Role> = { reviewed: 'ok', CHANGED: 'warn', 'to do': 'info', 'by hand': 'dim' };
const words = Object.keys(WORDS).sort((a, b) => b.length - a.length).join('|');
const TOKENS = new RegExp(
  [
    `(?<word>(?<![\\w/.-])(?:${words})(?![\\w/-]))`,
    String.raw`(?<file>(?<![\w/:])(?:[\w@()[\].-]+\/)*[\w@()[\].-]+\.(?:tsx?|jsx?|mjs|cjs|py|rb|php|go|java|kt|cs|json|har)(?::\d+)?(?![\w/]))`,
    String.raw`(?<id>\b[0-9a-f]{12}\b)`,
    String.raw`(?<flag>(?<=[\s(])--[a-z]+\b)`,
    String.raw`(?<cmd>(?<=^|[\s(,])\/(?:help|scan|audit|details|authz|routes|siblings|trace|taint|findings?|advisories|export|har|csp|chains|openapi|graphql|programs?|replay|theme|cost)\b(?![/.]))`
  ].join('|'),
  'g'
);

export class Theme {
  private current: ThemeName;
  constructor(name: ThemeName = DEFAULT_THEME, private readonly enabled: boolean = colorSupported()) {
    this.current = name;
  }

  get name(): ThemeName { return this.current; }
  get on(): boolean { return this.enabled && this.current !== 'plain'; }
  use(name: ThemeName): void { this.current = name; }

  paint(role: Role, s: string): string {
    if (!this.on || !s) return s;
    const code = THEMES[this.current as keyof typeof THEMES][role];
    return `\x1b[${code}m${s}\x1b[0m`;
  }

  /** Colours a block of plain engine text. Control characters in it are removed first, always. */
  text(block: string): string {
    const safe = stripControl(block);
    return this.on ? safe.split('\n').map((l) => this.line(l)).join('\n') : safe;
  }

  private line(l: string): string {
    const t = l.trimStart();
    if (/^(❌|✖)/u.test(t)) return this.paint('bad', l);
    if (/^(⚠|ℹ)/u.test(t)) return this.paint('warn', l);
    if (/^(✔|✅)/u.test(t)) return this.paint('ok', l);
    if (/^●/u.test(t)) return l.replace('●', this.paint('bad', '●')).replace(/(\d+ possible gaps?)$/, (m) => this.paint('bad', m)).replace(/^(\S*\s*\S*●\S*\s+)(\S+)/u, (_, a, f) => a + this.paint('path', f));
    if (/^○/u.test(t)) return this.paint('dim', l);
    if (/^(note:|next:|…)/u.test(t)) return this.paint('dim', l);
    if (/^▸/u.test(t)) return this.paint('title', l);
    const row = l.match(/^(\s+\d+  )(reviewed|CHANGED|to do|by hand)(\s+)(.*)$/);
    if (row) return this.paint('title', row[1]!) + this.paint(STATES[row[2]!]!, row[2]!) + row[3]! + this.tokens(row[4]!);
    if (/^ {17}\S/.test(l)) return this.paint('dim', l); // why a /scan row scored
    // "    code   : …" — quiet label, coloured value. The code itself stays as it is.
    const label = l.match(/^(\s{2,}[a-zA-Z0-9][\w ]{1,10}?\s*:)(\s.*)$/);
    if (label) return this.paint('dim', label[1]!) + (/^\s*(code|why|input|sink)\b/.test(label[1]!) ? label[2]! : this.tokens(label[2]!));
    const head = l.match(/^((?:Scan|Coverage|Routes|Review|Findings|Status|Siblings|Usage|Session)\b[^:—(]*)(.*)$/);
    if (head) return this.paint('title', head[1]!) + this.tokens(head[2]!);
    return this.tokens(l);
  }

  private tokens(s: string): string {
    return s.replace(TOKENS, (...args) => {
      const m = args[0] as string;
      const g = args[args.length - 1] as Record<string, string | undefined>;
      if (g.word) return this.paint(WORDS[m]!, m);
      if (g.file) return this.paint('path', m);
      if (g.id) return this.paint('accent', m);
      return this.paint('accent', m);
    });
  }
}

/** The chosen theme is kept in HunterKit's own state folder. HUNTERKIT_THEME wins for one session. */
export function loadTheme(stateDir: string, env: NodeJS.ProcessEnv = process.env): { name: ThemeName; note?: string } {
  const asked = (env.HUNTERKIT_THEME ?? '').trim().toLowerCase();
  if (asked) return isThemeName(asked) ? { name: asked } : { name: DEFAULT_THEME, note: `HUNTERKIT_THEME="${stripControl(asked).slice(0, 30)}" is not a theme (${THEME_NAMES.join(', ')})` };
  try {
    const t = JSON.parse(fs.readFileSync(path.join(stateDir, 'settings.json'), 'utf-8')).theme;
    if (typeof t === 'string' && isThemeName(t)) return { name: t };
  } catch { /* no settings yet, or unreadable: a theme is never worth failing for */ }
  return { name: DEFAULT_THEME };
}

export function saveTheme(stateDir: string, name: ThemeName): void {
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(stateDir, 'settings.json'), JSON.stringify({ theme: name }, null, 2) + '\n', { mode: 0o600 });
}
