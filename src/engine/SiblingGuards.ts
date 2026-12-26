import path from 'path';
import { declaredFunction, isTestFile } from './CallerTrace';
import { lineDepths } from './FileReviewer';
import { candidatePaths, extractDefinition, parseLocalImports, ReadFn } from './HelperContext';

/**
 * "Is there a better check for this elsewhere in the project, that this code doesn't use?"
 *
 * Incomplete fixes often look like this: the project has a thorough guard (say,
 * src/shared/utils/urlGuard.js), but one code path rolls its own weaker copy (isInternalIp in
 * image.js). Code finds the candidates by name and content; a human compares them. Nothing here
 * says which guard is stronger — only that another one exists and is not used here.
 */

export type GuardTopic = 'ssrf' | 'path' | 'redirect' | 'html' | 'command' | 'sql';

export interface SiblingGuard {
  file: string;
  topics: GuardTopic[];
  /** Guard-like functions it exports (or all guard-like ones, if it exports none by name). */
  guards: { name: string; line: number; exported: boolean; lines: number }[];
  /** Non-test files that import something from it. */
  usedBy: number;
  /** How much checking for these topics the file does (keyword hits across all its guards). Ranking only. */
  strength: number;
}

export interface SiblingResult {
  /** Topics of the checks the flagged file itself uses, plus the sink. */
  topics: GuardTopic[];
  /** Guard-like functions the flagged file defines or imports. */
  localGuards: string[];
  siblings: SiblingGuard[];
  note: string;
}

const GUARD_NAME = /^(is|has|can|assert|validate|verify|check|ensure|sanitize|sanitise|escape|guard|filter|allow|block|deny|reject|restrict|safe)[A-Z_$]|(Safe|Guard|Allowed|Allowlist|Whitelist|Blocklist|Public|Private|Blocked|Trusted)/;

// Name hints are strong; body hints need several hits (a body mentions many things).
const TOPICS: Record<GuardTopic, { name: RegExp; body: RegExp }> = {
  ssrf: {
    name: /ip|host|url|private|public|ssrf|loopback|internal|address|network/i,
    body: /private|loopback|ssrf|localhost|metadata|169\.254|127\.0|::1|fe80|ipv6|ipv4|dns|lookup\(|hostname|0\.0\.0\.0|10\.|192\.168/gi
  },
  path: {
    name: /path|file|dir|travers|within|inside/i,
    body: /traversal|realpath|path\.(?:resolve|normalize|relative|join)|\.\.\/|\.\.\\\\|startsWith\(\s*(?:root|base)/gi
  },
  redirect: {
    name: /redirect|returnto|return_to|next|origin|callback/i,
    body: /redirect|returnTo|location|sameOrigin|allowed(?:Hosts|Origins|Redirect)|new URL\(/gi
  },
  html: { name: /html|xss|markup/i, body: /escape|sanitize|dompurify|innerHTML|&lt;|&amp;|<script/gi },
  command: { name: /shell|command|cmd|argv|arg/i, body: /exec\(|spawn\(|shell|argv|quote|escapeShell|--/gi },
  sql: { name: /sql|query|identifier/i, body: /\bsql\b|placeholder|\$where|\$ne|escapeId|parameteri[sz]/gi }
};

function topicsOf(name: string, body: string): { topics: GuardTopic[]; hits: Partial<Record<GuardTopic, number>> } {
  const topics: GuardTopic[] = [];
  const hits: Partial<Record<GuardTopic, number>> = {};
  for (const [t, re] of Object.entries(TOPICS) as [GuardTopic, { name: RegExp; body: RegExp }][]) {
    const n = (body.match(re.body) ?? []).length;
    if (re.name.test(name) ? n >= 1 : n >= 3) { topics.push(t); hits[t] = n; }
  }
  return { topics, hits };
}

/** What the sink line and model reason say the flow is about. */
/**
 * HTTP-client redirect SETTINGS (fetch `redirect: "manual"`, axios `maxRedirects`, got `followRedirect`,
 * requests `allow_redirects=False`) configure an outgoing request — they are not an open-redirect sink.
 * `fetch(imageUrl, { redirect: "manual", … })` is SSRF only, not SSRF + Open Redirect.
 */
const CLIENT_REDIRECT_OPTION = /\bredirect\s*:\s*['"`]?(manual|follow|error)\b['"`]?|\b(max_?redirects|follow_?redirects?|allow_redirects)\b\s*[:=]?\s*[\w.]*/gi;

export function sinkTopics(text: string): GuardTopic[] {
  // Comments describe code, they are not sinks ("prevents a public URL redirecting to a private one").
  const code = text.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:\w])\/\/.*$/gm, '$1').replace(/^\s*#.*$/gm, '');
  const t = code.replace(CLIENT_REDIRECT_OPTION, ' ').toLowerCase();
  const out: GuardTopic[] = [];
  if (/fetch|request|axios|got\(|http\.get|https\.get|undici|ssrf|url|hostname|connect/.test(t)) out.push('ssrf');
  if (/readfile|writefile|createreadstream|sendfile|path\.|traversal|unlink|\.\.\//.test(t)) out.push('path');
  if (/redirect|location/.test(t)) out.push('redirect');
  if (/innerhtml|dangerouslysetinnerhtml|xss|res\.send\(|render/.test(t)) out.push('html');
  if (/exec|spawn|shell|child_process|command/.test(t)) out.push('command');
  if (/sql|query\(|\$where|find\(|aggregate/.test(t)) out.push('sql');
  return out;
}

interface FileGuard { name: string; line: number; exported: boolean; lines: number; topics: GuardTopic[]; hits: Partial<Record<GuardTopic, number>> }

function guardsIn(text: string): FileGuard[] {
  const lines = text.split('\n');
  const depths = lineDepths(lines);
  const out: FileGuard[] = [];
  const seen = new Set<string>();
  lines.forEach((l, i) => {
    if (depths[i] !== 0) return; // top-level declarations only
    const fn = declaredFunction(l);
    if (!fn || fn.method || seen.has(fn.name) || !GUARD_NAME.test(fn.name)) return;
    seen.add(fn.name);
    const body = extractDefinition(text, fn.name, 80) ?? l;
    const n = fn.name.replace(/\$/g, '\\$');
    const exported = /^\s*export\b/.test(l) || new RegExp(`export\\s*\\{[^}]*\\b${n}\\b|module\\.exports[^;]*\\b${n}\\b|exports\\.${n}\\b`).test(text);
    out.push({ name: fn.name, line: i + 1, exported, lines: body.split('\n').length, ...topicsOf(fn.name, body) });
  });
  return out;
}

export async function findSiblingGuards(
  file: string,
  flowText: string,
  opts: { files: string[]; read: ReadFn; maxFileBytes?: number; maxSiblings?: number }
): Promise<SiblingResult> {
  const maxBytes = opts.maxFileBytes ?? 200 * 1024;
  const norm = (p: string) => path.normalize(p);
  const texts = new Map<string, string>();
  for (const f of opts.files) {
    if (!/\.(m|c)?(j|t)sx?$/.test(f)) continue;
    try {
      const t = await opts.read(f);
      if (Buffer.byteLength(t, 'utf-8') <= maxBytes) texts.set(norm(f), t);
    } catch {
      /* unreadable (outside root, credential file, binary): skipped */
    }
  }
  const own = texts.get(norm(file));
  if (own === undefined) {
    return { topics: [], localGuards: [], siblings: [], note: /\.(m|c)?(j|t)sx?$/.test(file) ? `could not read ${file}` : 'sibling-guard search supports JS/TS only — not searched' };
  }

  // Which files does each file import from (resolved to project files)?
  const importsOf = new Map<string, Set<string>>();
  for (const [f, t] of texts) {
    const deps = new Set<string>();
    for (const imp of parseLocalImports(t)) {
      for (const c of candidatePaths(f, imp.specifier)) if (texts.has(norm(c))) deps.add(norm(c));
    }
    importsOf.set(f, deps);
  }

  // The flagged file's own checks: guards it defines, and guards it imports.
  const ownGuards = guardsIn(own);
  const localGuards = ownGuards.map((g) => g.name);
  const usedHere = importsOf.get(norm(file)) ?? new Set<string>();
  const topics = new Set<GuardTopic>(sinkTopics(flowText));
  for (const g of ownGuards) g.topics.forEach((t) => topics.add(t));
  for (const dep of usedHere) {
    for (const g of guardsIn(texts.get(dep)!)) {
      localGuards.push(g.name);
      g.topics.forEach((t) => topics.add(t));
    }
  }
  if (!topics.size) {
    return { topics: [], localGuards, siblings: [], note: 'could not tell what kind of check this flow needs — not searched' };
  }

  const siblings: SiblingGuard[] = [];
  for (const [f, t] of texts) {
    if (f === norm(file) || usedHere.has(f) || isTestFile(f)) continue;
    const gs = guardsIn(t).filter((g) => g.topics.some((x) => topics.has(x)));
    if (!gs.length) continue;
    const exported = gs.filter((g) => g.exported);
    const shown = (exported.length ? exported : gs).map(({ topics: _t, hits: _h, ...g }) => g);
    const strength = gs.reduce((n, g) => n + [...topics].reduce((m, tp) => m + (g.hits[tp] ?? 0), 0), 0);
    const usedBy = [...importsOf].filter(([other, deps]) => other !== f && deps.has(f) && !isTestFile(other)).length;
    const ts = [...new Set(gs.flatMap((g) => g.topics).filter((x) => topics.has(x)))];
    siblings.push({ file: f, topics: ts, guards: shown, usedBy, strength });
  }
  // A shared module that exports its checks and does a lot of checking for this topic is the strongest
  // signal; a one-off helper that mentions "loopback" once is the weakest.
  const named = (f: string) => (/guard|ssrf|secur|sanitiz|validat|safe|allowlist|policy/i.test(path.basename(f)) ? 25 : 0);
  const rank = (s: SiblingGuard) => (s.guards.some((g) => g.exported) ? 1000 : 0) + s.strength * 3 + named(s.file) + Math.min(s.usedBy, 10);
  siblings.sort((a, b) => rank(b) - rank(a) || a.file.localeCompare(b.file));
  const max = opts.maxSiblings ?? 3;
  const more = siblings.length - max;
  const list = siblings.slice(0, max);

  const note = list.length
    ? `the project has other ${[...topics].join('/')} check(s) this file does not use — compare them with ${localGuards.length ? localGuards.slice(0, 3).join(', ') : 'the checks here'}${more > 0 ? ` (${more} more not shown)` : ''}. Not a verdict on which is stronger.`
    : `no other ${[...topics].join('/')} checks found in the project by name and content`;
  return { topics: [...topics], localGuards, siblings: list, note };
}

export function formatSiblings(r: SiblingResult, clean: (s: string, max?: number) => string = (s) => s): string[] {
  const out = [`  siblings: ${clean(r.note, 300)}`];
  for (const s of r.siblings) {
    const names = s.guards.slice(0, 4).map((g) => `${clean(g.name, 40)}()${g.exported ? '' : ' (not exported)'}`).join(', ');
    out.push(`            ${clean(s.file, 90)} [${s.topics.join(',')}] — ${names}${s.guards.length > 4 ? ', …' : ''}; used by ${s.usedBy} file(s)`);
  }
  return out;
}

/**
 * Strong enough to raise a lead on its own, even when the model said HOLDS: the best sibling is a
 * shared module that exports its checks and is used by at least 2 other files. That is a project
 * convention this file skips — worth a human look, still not proof of a bug.
 */
export function isStrongSiblingSignal(r: SiblingResult | undefined): boolean {
  const top = r?.siblings[0];
  return Boolean(top && top.guards.some((g) => g.exported) && top.usedBy >= 2);
}
