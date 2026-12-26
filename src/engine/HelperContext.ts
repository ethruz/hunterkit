import path from 'path';

/**
 * Cross-file context for the per-file reviewer.
 *
 * A check often lives in a helper imported from another file of the same codebase
 * (`isLoginRedirectAllowed(...)`, `resolveSafeChildPath(...)`). Reviewed alone, the file shows the
 * call but not what it does, and the model guesses. This module finds functions/constants the file
 * imports from RELATIVE paths ('./', '../'), reads their definitions through the caller's hardened
 * reader (realpath-bounded to the root), and returns them as extra read-only context.
 *
 * Code decides everything here: which imports, which files (source extensions only, so an import of
 * '../.env' or a .json file is never read), how much text. The model only reads the result.
 */

export interface ImportedName {
  /** Name used in this file. */
  local: string;
  /** Name exported by the other file, or 'default'. */
  imported: string;
}

export interface LocalImport {
  specifier: string;
  names: ImportedName[];
  /** 1-based lines the import statement occupies (excluded when checking whether a name is used). */
  startLine: number;
  endLine: number;
}

/** Only these are ever read as helpers. Anything else (.json, .env, keys, no extension) is not. */
export const HELPER_EXT = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];

const IDENT = /^[A-Za-z_$][\w$]*$/;

function lineOf(text: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

function parseNamedList(list: string, out: ImportedName[], sep: 'as' | ':') {
  for (const part of list.split(',')) {
    const p = part.trim();
    if (!p || /^type\s/.test(p)) continue; // `type Foo` inside braces: types carry no checks
    const m = sep === 'as' ? p.match(/^([\w$]+)(?:\s+as\s+([\w$]+))?$/) : p.match(/^([\w$]+)(?:\s*:\s*([\w$]+))?$/);
    if (!m) continue;
    const imported = m[1]!;
    const local = m[2] ?? imported;
    if (IDENT.test(local) && IDENT.test(imported)) out.push({ local, imported });
  }
}

/** Value imports from relative paths and the '@/' / '~/' root alias. Type-only, namespace imports and packages are ignored. */
export function parseLocalImports(source: string): LocalImport[] {
  const out: LocalImport[] = [];

  // ES modules. The clause may span lines but never contains quotes or ';', so one statement can't
  // swallow the next.
  const esm = /^[ \t]*import\s+(type\s+)?([^;'"]*?)\s*from\s*['"]((?:\.{1,2}|@|~)\/[^'"\n]*)['"]/gm;
  for (let m = esm.exec(source); m; m = esm.exec(source)) {
    if (m[1]) continue;
    const clause = m[2]!.trim();
    const names: ImportedName[] = [];
    const def = clause.match(/^([A-Za-z_$][\w$]*)\s*(?:,|$)/);
    if (def) names.push({ local: def[1]!, imported: 'default' });
    const braces = clause.match(/\{([^}]*)\}/);
    if (braces) parseNamedList(braces[1]!, names, 'as');
    if (names.length) {
      out.push({ specifier: m[3]!, names, startLine: lineOf(source, m.index), endLine: lineOf(source, m.index + m[0].length) });
    }
  }

  // CommonJS: const x = require('./a'); const { a, b: c } = require('./a');
  const cjs = /(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"]((?:\.{1,2}|@|~)\/[^'"\n]*)['"]\s*\)/g;
  for (let m = cjs.exec(source); m; m = cjs.exec(source)) {
    const target = m[1]!;
    const names: ImportedName[] = [];
    if (target.startsWith('{')) parseNamedList(target.slice(1, -1), names, ':');
    else names.push({ local: target, imported: 'default' });
    if (names.length) {
      out.push({ specifier: m[2]!, names, startLine: lineOf(source, m.index), endLine: lineOf(source, m.index + m[0].length) });
    }
  }
  return out;
}

/**
 * Files an import specifier may point to, relative to the root. Always source files: a specifier
 * with another extension yields nothing. `.js` also tries `.ts`/`.tsx` (TypeScript ESM convention).
 */
export function candidatePaths(fromFile: string, specifier: string): string[] {
  // '@/x' and '~/x': the usual project-root alias (Next.js, Vite, Nuxt) — tried as src/x, then x.
  // A path alias set to something else in tsconfig/jsconfig is not read.
  const alias = specifier.match(/^[@~]\/(.*)$/);
  if (alias) {
    const rest = alias[1]!;
    if (!rest || rest.split('/').includes('..')) return [];
    return [...candidatePaths('src/_', `./${rest}`), ...candidatePaths('_', `./${rest}`)].filter((p) => path.normalize(p) !== path.normalize(fromFile));
  }
  const base = path.join(path.dirname(fromFile), specifier);
  const ext = path.extname(specifier);
  let out: string[];
  if (ext === '.js') out = [base, base.slice(0, -3) + '.ts', base.slice(0, -3) + '.tsx'];
  else if (ext === '.jsx') out = [base, base.slice(0, -4) + '.tsx'];
  else if (HELPER_EXT.includes(ext)) out = [base];
  else out = [...HELPER_EXT.map((e) => base + e), ...HELPER_EXT.map((e) => path.join(base, 'index' + e))];
  return out.filter((p) => HELPER_EXT.includes(path.extname(p)) && path.normalize(p) !== path.normalize(fromFile));
}

/** True if `name` appears in `text` outside the given import lines. */
export function isUsed(lines: string[], name: string, firstLine: number, skip: Set<number>): boolean {
  const re = new RegExp(`(^|[^\\w$.])${name.replace(/\$/g, '\\$')}(?![\\w$])`);
  return lines.some((l, i) => !skip.has(firstLine + i) && re.test(l));
}

const GUARD_NAME = /^(is|has|can|should|check|validate|verify|assert|ensure|sanitize|sanitise|escape|safe|allow|allowed|resolve|normalize|normalise|clean|filter|guard|parse)[A-Z_$]|^(is|has|can)$/;

/**
 * How likely a helper is to be the check we need to see. 0 = guard-like name or called inside a
 * condition; 1 = other function; 2 = constant, class or anything else.
 */
export function helperPriority(name: string, definition: string, lines: string[]): number {
  const n = name.replace(/\$/g, '\\$');
  const call = new RegExp(`(^|[^\\w$.])${n}\\s*\\(`);
  const inCondition = lines.some((l) => call.test(l) && /\b(if|while)\s*\(|&&|\|\||[!?]\s*(await\s+)?[\w$]+\s*\(|===|!==/.test(l));
  if (GUARD_NAME.test(name) || inCondition) return 0;
  const head = definition.split('\n', 1)[0]!;
  if (/\bfunction\b|=>|=\s*(async\s+)?(function|\()/.test(head)) return 1;
  return 2;
}

/**
 * Index just past the declaration that starts at `start`: balanced brackets, skipping strings and
 * comments. Ends at a ';' or newline at depth 0 once the statement is complete.
 */
function declarationEnd(src: string, start: number): number {
  let depth = 0;
  let opened = false;
  let i = start;
  while (i < src.length) {
    const c = src[i]!;
    const n = src[i + 1];
    if (c === '/' && n === '/') { const e = src.indexOf('\n', i); i = e === -1 ? src.length : e; continue; }
    if (c === '/' && n === '*') { const e = src.indexOf('*/', i + 2); i = e === -1 ? src.length : e + 2; continue; }
    if (c === '"' || c === "'" || c === '`') {
      i++;
      while (i < src.length && src[i] !== c) { if (src[i] === '\\') i++; i++; }
      i++;
      continue;
    }
    if (c === '(' || c === '{' || c === '[') { depth++; opened = true; }
    else if (c === ')' || c === '}' || c === ']') {
      depth--;
      if (depth <= 0 && opened) {
        // A function/class body closes the declaration; `= {...}` / `= (...) =>` may continue.
        const rest = src.slice(i + 1).match(/^[ \t]*(=>|\{|\.|\?|:|\(|,|&&|\|\||\+)/);
        if (!rest) { const e = src.indexOf('\n', i); return e === -1 ? src.length : e; }
      }
    } else if (depth <= 0 && c === ';') return i + 1;
    else if (depth <= 0 && c === '\n' && i > start) {
      const before = src.slice(start, i).trimEnd();
      const after = src.slice(i + 1).trimStart();
      if (!/[=,(+\-*/?:&|]$|=>$/.test(before) && !/^[.?:+\-*/&|=]/.test(after) && !/^(=>|\{)/.test(after)) return i;
    }
    i++;
  }
  return src.length;
}

/** The source text that defines `name` (or the default export) in `source`, or null. */
export function extractDefinition(source: string, name: string, maxLines = 60): string | null {
  const find = (patterns: RegExp[]) => {
    for (const re of patterns) {
      const m = re.exec(source);
      if (m) return m;
    }
    return null;
  };
  let m: RegExpExecArray | null;
  if (name === 'default') {
    const ref = source.match(/^[ \t]*(?:export\s+default|module\.exports\s*=)\s*([A-Za-z_$][\w$]*)\s*;?\s*$/m);
    if (ref && !['function', 'class', 'async'].includes(ref[1]!)) return extractDefinition(source, ref[1]!, maxLines);
    m = find([/^[ \t]*export\s+default\b/m, /^[ \t]*module\.exports\s*=/m]);
  } else {
    if (!IDENT.test(name)) return null;
    const n = name.replace(/\$/g, '\\$');
    m = find([
      new RegExp(`^[ \\t]*export\\s+(?:default\\s+)?(?:async\\s+)?function\\s*\\*?\\s*${n}\\b`, 'm'),
      new RegExp(`^[ \\t]*export\\s+(?:const|let|var)\\s+${n}\\b`, 'm'),
      new RegExp(`^[ \\t]*export\\s+(?:default\\s+)?(?:abstract\\s+)?class\\s+${n}\\b`, 'm'),
      new RegExp(`^[ \\t]*(?:async\\s+)?function\\s*\\*?\\s*${n}\\b`, 'm'),
      new RegExp(`^[ \\t]*(?:const|let|var)\\s+${n}\\s*[=:]`, 'm'),
      new RegExp(`^[ \\t]*(?:abstract\\s+)?class\\s+${n}\\b`, 'm'),
      new RegExp(`^[ \\t]*(?:module\\.)?exports\\.${n}\\s*=`, 'm')
    ]);
  }
  if (!m) return null;
  const start = m.index;
  const lines = source.slice(start, declarationEnd(source, start)).split('\n');
  if (lines.length > maxLines) return [...lines.slice(0, maxLines), '  /* … definition truncated … */'].join('\n');
  return lines.join('\n');
}

export interface HelperSnippet {
  name: string;
  file: string;
  text: string;
}

export interface HelperContext {
  snippets: HelperSnippet[];
  /** Used imports whose definition could not be shown (not found, unreadable, over budget). */
  missing: string[];
}

export type ReadFn = (relPath: string) => Promise<string>;

/**
 * Definitions of relative imports that are USED in `lines` (a whole file or a chunk starting at
 * `firstLine`). `read` must be the hardened, root-bounded reader: a specifier like
 * '../../../../etc/x.js' resolves outside the root and the read fails, so it is simply missing.
 */
export async function collectHelpers(
  relPath: string,
  fullSource: string,
  lines: string[],
  firstLine: number,
  read: ReadFn,
  opts: { maxChars?: number; maxPerHelper?: number; maxFileBytes?: number; cache?: Map<string, string | null> } = {}
): Promise<HelperContext> {
  const maxChars = opts.maxChars ?? 3000;
  const maxPer = opts.maxPerHelper ?? 1500;
  const maxFileBytes = opts.maxFileBytes ?? 100 * 1024;
  const cache = opts.cache ?? new Map<string, string | null>();
  const imports = parseLocalImports(fullSource);
  const skip = new Set<number>();
  for (const imp of imports) for (let l = imp.startLine; l <= imp.endLine; l++) skip.add(l);

  const readCached = async (p: string): Promise<string | null> => {
    if (cache.has(p)) return cache.get(p)!;
    let text: string | null = null;
    try {
      const t = await read(p);
      text = Buffer.byteLength(t, 'utf-8') <= maxFileBytes ? t : null;
    } catch {
      text = null;
    }
    cache.set(p, text);
    return text;
  };

  const found: (HelperSnippet & { label: string; order: number; priority: number })[] = [];
  const missing: string[] = [];
  const seen = new Set<string>();
  for (const imp of imports) {
    for (const nm of imp.names) {
      if (!isUsed(lines, nm.local, firstLine, skip)) continue;
      const label = `${nm.local} (${imp.specifier})`;
      let file: string | null = null;
      let source: string | null = null;
      for (const c of candidatePaths(relPath, imp.specifier)) {
        source = await readCached(c);
        if (source !== null) { file = c; break; }
      }
      const key = `${file ?? `?${imp.specifier}`}#${nm.imported}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (!file || source === null) { missing.push(label); continue; }
      let text = extractDefinition(source, nm.imported);
      if (!text) { missing.push(label); continue; }
      if (text.length > maxPer) text = text.slice(0, maxPer) + '\n  /* … definition truncated … */';
      const priority = helperPriority(nm.local, text, lines);
      found.push({ name: nm.local, file: file.split(path.sep).join('/'), text, label, order: found.length, priority });
    }
  }

  // Budget: likely checks first (guard-like names, calls inside conditions), then other functions,
  // then constants/classes; smallest first within a tier. Big classes and services are rarely the
  // check and would otherwise crowd it out.
  let used = 0;
  const kept: typeof found = [];
  const rank = (x: (typeof found)[number], y: (typeof found)[number]) =>
    x.priority - y.priority || x.text.length - y.text.length || x.order - y.order;
  for (const f of [...found].sort(rank)) {
    if (used + f.text.length > maxChars) { missing.push(`${f.label} (context budget)`); continue; }
    used += f.text.length;
    kept.push(f);
  }
  kept.sort((x, y) => x.order - y.order);
  return { snippets: kept.map(({ name, file, text }) => ({ name, file, text })), missing };
}

/** Prompt block for the snippets; '' when there are none. Tag look-alikes inside are defused. */
export function formatHelpers(ctx: HelperContext): string {
  if (!ctx.snippets.length) return '';
  const defuse = (s: string) => s.replace(/<\/?(helpers|file)>/gi, (t) => t.replace('<', '‹'));
  return [
    '<helpers>',
    ...ctx.snippets.map((s) => `// ${s.name} — defined in ${s.file}\n${defuse(s.text)}`),
    '</helpers>'
  ].join('\n');
}
