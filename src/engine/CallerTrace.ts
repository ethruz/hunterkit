import path from 'path';
import { lineDepths } from './FileReviewer';
import { candidatePaths, parseLocalImports, ReadFn } from './HelperContext';

/**
 * "Can outside input reach this flagged line?" — the call-graph half of that question, answered by
 * code, not a model. From the function that contains the flagged line, find its call sites across the
 * project (import-aware), then theirs, until something that looks like a request handler.
 *
 * Static and name-based: it follows plain calls of named functions through relative imports. It does
 * not follow callbacks passed as values, dynamic imports, re-exports, DI containers or other packages.
 * So "no callers found" is never "unreachable" — the result always says what was not traced.
 */

export interface CallSite {
  file: string;
  line: number;
  code: string;
  /** Named function this call sits in; null = top level of the module, or an unnamed callback. */
  inFunction: string | null;
  /** Why this site looks like an entry point (route registration, request data at the call...). */
  entry?: string;
  /** Matched by method name only (obj.name(...)): could be another object's method. */
  loose?: boolean;
}

export type ReachStatus = 'entry' | 'callers' | 'no-callers' | 'top-level' | 'unknown';

export interface Reach {
  status: ReachStatus;
  /** Function containing the flagged line. */
  function: string | null;
  /** The flagged line itself sits in entry-like code (e.g. inside a route handler). */
  entry?: string;
  /** Each chain runs outward: first element calls the flagged function, last is the outermost found. */
  chains: CallSite[][];
  truncated: boolean;
  /** Calls from test files: counted, not followed (a test is not an attacker entry point). */
  testCalls?: number;
  /** Files whose contents were searched. */
  scanned: number;
  note: string;
}

export interface TraceOptions {
  /** All source files of the project, relative to root. */
  files: string[];
  read: ReadFn;
  maxDepth?: number;
  maxChains?: number;
  maxFileBytes?: number;
}

/** Test code calls everything; it is not a way in for an attacker. */
export function isTestFile(f: string): boolean {
  return /(^|[\\/])(tests?|__tests__|__mocks__|spec|specs|e2e|fixtures?)[\\/]/i.test(f) || /\.(test|spec)\.[cm]?[jt]sx?$/i.test(f);
}

const KEYWORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'with', 'else', 'do', 'try', 'new', 'typeof', 'await', 'constructor']);

// Lines that register or define request handlers.
const ROUTE_REG = /\b(app|router|server|fastify|api|routes?|r|hono|express)\s*\.\s*(get|post|put|patch|delete|all|use|route|options|head)\s*\(/i;
const NEXT_HANDLER = /export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b/;
const HANDLER_PARAMS = /\(\s*(?:\{[^}]*\}|req|request|ctx|c|event)\s*(?::[^,)]*)?(?:,\s*(?:res|reply|response|h|next)\b[^)]*)?\)\s*(?:=>|\{)/;
// Request data handed over at the call site.
const REQUEST_DATA = /\b(req|request|ctx|c)\s*\.\s*(body|query|params|headers|cookies|json\s*\(|formData\s*\(|text\s*\(|url|request\.body|req\.)/;

function entryReason(line: string): string | undefined {
  if (NEXT_HANDLER.test(line)) return 'Next.js route handler';
  if (ROUTE_REG.test(line)) return 'route registration';
  if (REQUEST_DATA.test(line)) return 'request data at the call';
  return undefined;
}

/** Name declared on this line as a function, or null. */
export function declaredFunction(line: string): { name: string; method: boolean } | null {
  let m = line.match(/\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/);
  if (m) return { name: m[1]!, method: false };
  m = line.match(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>|\($)/);
  if (m) return { name: m[1]!, method: false };
  m = line.match(/\b(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\()/);
  if (m) return { name: m[1]!, method: false };
  // this.save = (req, res) => {   and   Handler.prototype.save = function (req, res) {
  m = line.match(/^\s*(?:this|[A-Za-z_$][\w$]*\.prototype)\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>)/);
  if (m) return { name: m[1]!, method: true };
  m = line.match(/^\s*([A-Za-z_$][\w$]*)\s*:\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>)/);
  if (m) return { name: m[1]!, method: true };
  m = line.match(/^\s*(?:(?:public|private|protected|static|async|override|readonly)\s+)*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\([^)]*\)?\s*(?::\s*[^{]+)?\{?\s*$/);
  if (m && !KEYWORDS.has(m[1]!) && /\{\s*$|\(\s*$|,\s*$/.test(line) && !/['"`]|=>/.test(line)) return { name: m[1]!, method: true };
  return null;
}

/**
 * The function containing `line` (1-based): walks up through every line that opened a scope around
 * it. Stops at the first named function, or at entry-like code (a route callback).
 */
export function enclosing(lines: string[], line: number, depths = lineDepths(lines)): { name: string | null; method: boolean; entry?: string; at: number } {
  let min = depths[line - 1] ?? 0;
  for (let k = line - 1; k >= 1; k--) {
    const d = depths[k - 1]!;
    if (d >= min) continue;
    min = d; // line k opened a scope that contains `line`
    const text = lines[k - 1]!;
    const fn = declaredFunction(text);
    const route = NEXT_HANDLER.test(text) || ROUTE_REG.test(text) ? (NEXT_HANDLER.test(text) ? 'Next.js route handler' : 'route registration') : undefined;
    if (route) return { name: fn?.name ?? null, method: false, entry: route, at: k };
    if (fn) return { ...fn, ...(HANDLER_PARAMS.test(text) ? { entry: 'request-handler signature' } : {}), at: k };
    if (min === 0) break;
  }
  return { name: null, method: false, at: 0 };
}

function callRegex(name: string, prefix: string): RegExp {
  const n = name.replace(/\$/g, '\\$');
  return new RegExp(`${prefix}${n}\\s*(?:<[^>]*>)?\\s*\\(`);
}

function exportsDefault(src: string, name: string): boolean {
  const n = name.replace(/\$/g, '\\$');
  return new RegExp(`export\\s+default\\s+(?:async\\s+)?(?:function\\s+)?${n}\\b|module\\.exports\\s*=\\s*${n}\\b`).test(src);
}

export async function traceCallers(file: string, line: number, opts: TraceOptions): Promise<Reach> {
  const maxDepth = opts.maxDepth ?? 4;
  const maxChains = opts.maxChains ?? 12;
  const maxBytes = opts.maxFileBytes ?? 200 * 1024;
  const sources = new Map<string, { lines: string[]; depths: number[]; text: string } | null>();
  let scanned = 0;
  let testCalls = 0;
  const load = async (f: string) => {
    if (sources.has(f)) return sources.get(f)!;
    let v: { lines: string[]; depths: number[]; text: string } | null = null;
    try {
      const text = await opts.read(f);
      if (Buffer.byteLength(text, 'utf-8') <= maxBytes) {
        const lines = text.split('\n');
        v = { text, lines, depths: lineDepths(lines) };
        scanned++;
      }
    } catch {
      v = null;
    }
    sources.set(f, v);
    return v;
  };

  if (!/\.(m|c)?(j|t)sx?$/.test(file)) {
    return { status: 'unknown', function: null, chains: [], truncated: false, scanned, note: 'caller tracing supports JS/TS only — not traced' };
  }
  const start = await load(file);
  if (!start) return { status: 'unknown', function: null, chains: [], truncated: false, scanned, note: `could not read ${file}` };
  const top = enclosing(start.lines, line, start.depths);
  if (top.entry) {
    return { status: 'entry', function: top.name, entry: top.entry, chains: [], truncated: false, scanned,
      note: `the flagged line is inside entry-like code (${top.entry}, line ${top.at})` };
  }
  if (!top.name) {
    return { status: 'top-level', function: null, chains: [], truncated: false, scanned,
      note: 'the flagged line runs at module load or in an unnamed callback — callers not traced' };
  }

  // Files are searched lazily but all of them get searched once a caller lookup needs them.
  const norm = (p: string) => path.normalize(p);
  const callersOf = async (defFile: string, name: string, method: boolean): Promise<CallSite[]> => {
    const out: CallSite[] = [];
    const def = (await load(defFile))!;
    const isDefault = exportsDefault(def.text, name);
    for (const f of opts.files) {
      const src = await load(f);
      if (!src) continue;
      const patterns: { re: RegExp; loose?: boolean }[] = [];
      const skip = new Set<number>();
      if (norm(f) === norm(defFile)) {
        patterns.push({ re: callRegex(name, '(?:^|[^\\w$.])') });
        if (method) patterns.push({ re: callRegex(name, '\\bthis\\s*\\.\\s*') });
      }
      for (const imp of parseLocalImports(src.text)) {
        if (!candidatePaths(f, imp.specifier).some((c) => norm(c) === norm(defFile))) continue;
        for (let l = imp.startLine; l <= imp.endLine; l++) skip.add(l);
        for (const nm of imp.names) {
          if (nm.imported === name) patterns.push({ re: callRegex(nm.local, '(?:^|[^\\w$.])') });
          else if (nm.imported === 'default') {
            if (isDefault) patterns.push({ re: callRegex(nm.local, '(?:^|[^\\w$.])') });
            patterns.push({ re: callRegex(name, `\\b${nm.local.replace(/\$/g, '\\$')}\\s*\\.\\s*`) }); // cjs: const m = require('./a'); m.name()
          }
        }
      }
      if (method && norm(f) !== norm(defFile)) patterns.push({ re: callRegex(name, '\\.\\s*'), loose: true });
      if (!patterns.length) continue;
      src.lines.forEach((text, i) => {
        const ln = i + 1;
        if (skip.has(ln) || /^\s*(\/\/|\*)/.test(text)) return;
        const hit = patterns.find((p) => p.re.test(text));
        if (!hit) return;
        if (norm(f) === norm(defFile) && declaredFunction(text)?.name === name) return; // the definition itself
        if (isTestFile(f)) { testCalls++; return; }
        const enc = enclosing(src.lines, ln, src.depths);
        const entry = entryReason(text) ?? enc.entry;
        out.push({ file: f, line: ln, code: text.trim().slice(0, 200), inFunction: enc.name,
          ...(entry ? { entry } : {}), ...(hit.loose ? { loose: true } : {}),
          ...({ _method: enc.method } as any) });
      });
    }
    return out;
  };

  const chains: CallSite[][] = [];
  let truncated = false;
  const visited = new Set<string>([`${norm(file)}#${top.name}`]);
  const queue: { file: string; name: string; method: boolean; chain: CallSite[] }[] = [{ file, name: top.name, method: top.method, chain: [] }];
  while (queue.length) {
    const cur = queue.shift()!;
    const sites = await callersOf(cur.file, cur.name, cur.method);
    if (!sites.length && cur.chain.length) chains.push(cur.chain); // dead end: keep how far it got
    for (const s of sites) {
      const { _method, ...site } = s as CallSite & { _method?: boolean };
      const chain = [...cur.chain, site];
      const key = `${norm(site.file)}#${site.inFunction}`;
      // A name-only match (obj.m()) may be another class's method: shown, but not followed further.
      if (site.entry || site.loose || !site.inFunction || visited.has(key) || chain.length >= maxDepth) {
        if (!site.entry && !site.loose && site.inFunction && chain.length >= maxDepth && !visited.has(key)) truncated = true;
        chains.push(chain);
      } else {
        visited.add(key);
        queue.push({ file: site.file, name: site.inFunction, method: Boolean(_method), chain });
      }
      if (chains.length >= maxChains) { truncated = truncated || queue.length > 0 || sites.length > 1; queue.length = 0; break; }
    }
  }
  // Entry chains first, then strict before loose, then shortest.
  const score = (c: CallSite[]) => (c[c.length - 1]?.entry ? 0 : 2) + (c.some((s) => s.loose) ? 1 : 0);
  chains.sort((a, b) => score(a) - score(b) || a.length - b.length);

  const reached = chains.some((c) => c[c.length - 1]?.entry);
  const exported = /\bexport\b|module\.exports|exports\./.test(start.lines.slice(Math.max(0, top.at - 1), top.at).join('\n')) || exportsDefault(start.text, top.name);
  const limits = 'callbacks passed as values, dynamic imports, re-exports and other packages are not followed';
  let status: ReachStatus;
  let note: string;
  if (reached) {
    status = 'entry';
    note = `a call chain reaches entry-like code — check that the attacker-controlled value actually travels along it`;
  } else if (chains.length) {
    status = 'callers';
    note = `callers found, none entry-like within ${maxDepth} calls — ${limits}`;
  } else {
    status = 'no-callers';
    note = `no callers found in the ${scanned} file(s) searched${exported ? `; ${top.name} is exported, so it may be called from outside this project` : ''} — ${limits}. Not proof it is unreachable.`;
  }
  if (testCalls) note += ` (${testCalls} call(s) from test files ignored)`;
  return { status, function: top.name, chains, truncated, ...(testCalls ? { testCalls } : {}), scanned, note };
}

export function formatReach(r: Reach, clean: (s: string, max?: number) => string = (s) => s): string[] {
  const out = [`  reach   : ${r.status}${r.function ? ` (from ${clean(r.function, 60)})` : ''} — ${clean(r.note, 300)}`];
  for (const c of r.chains.slice(0, 5)) {
    const steps = c.map((s) => `${clean(s.file, 80)}:${s.line}${s.inFunction ? ` ${clean(s.inFunction, 40)}()` : ''}${s.entry ? ` [${s.entry}]` : ''}${s.loose ? ' [name match only]' : ''}`);
    out.push(`            ← ${steps.join(' ← ')}`);
  }
  if (r.chains.length > 5) out.push(`            … ${r.chains.length - 5} more chain(s)`);
  if (r.truncated) out.push('            (search stopped at its limit — there may be more)');
  return out;
}
