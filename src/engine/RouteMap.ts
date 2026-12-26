import path from 'path';
import { isTestFile } from './CallerTrace';
import { lineDepths } from './FileReviewer';
import { candidatePaths, parseLocalImports, ReadFn } from './HelperContext';

/**
 * Route map: every HTTP route in a project, found by code — no model, no requests.
 *
 * The first step of authorization review: which endpoints exist, which take an object id, and is
 * there anything auth-like attached to them. Works across stacks with a pattern library:
 *   JS/TS   Express-style (Express, Koa, Hono, Fastify shorthand), Next.js app + pages routers, NestJS
 *   Python  Flask, FastAPI, Django urls.py
 *   Ruby    Rails routes.rb (incl. `resources`)       PHP   Laravel (incl. Route::resource)
 *   Go      net/http, gin, echo, chi                   Java/Kotlin  Spring    C#  ASP.NET (attributes, minimal APIs)
 * Frameworks outside the library are not guessed at — the result says which files were searched.
 *
 * "auth" is only a hint: an auth-like NAME was seen on the route, its decorators, its class or its
 * file. It never says a route is protected or unprotected — that needs the handler (next step).
 */

export type AuthHintKind = 'route' | 'class' | 'group' | 'file' | 'anonymous' | 'none' | 'elsewhere';

export interface Route {
  method: string;
  path: string;
  file: string;
  line: number;
  framework: string;
  /** Path parameters: object references an IDOR could swap. */
  params: string[];
  auth: { kind: AuthHintKind; evidence?: string };
  /** Which path list in the global guard names this route (Next.js proxy/middleware and the files it imports). */
  gate?: Gate;
  /** Express-style: where this route's router is mounted (`file:line` of the app.use line); the path includes its prefix. */
  mount?: string;
  /**
   * Object ids the handler reads from the query string or body, as `query.ownerId` / `body.taskId`.
   * Only the handler's own lines (inline callback / def under the decorator) are read.
   */
  inputs?: string[];
}

/** Every object reference a caller controls: path parameters plus query/body ids. */
export const objectRefs = (r: Route): string[] => [...r.params, ...(r.inputs ?? [])];

export interface PathList {
  name: string;
  kind: 'public' | 'protected' | 'other';
  file: string;
  line: number;
  entries: string[];
}

export type Gate =
  | { kind: 'public' | 'protected' | 'other'; list: string; file: string; line: number; entry: string; alsoIn?: string[] }
  | { kind: 'unlisted' };

export interface RouteMapResult {
  routes: Route[];
  /** Path lists found in the global guard (empty when there is none). */
  lists: PathList[];
  scanned: number;
  /** Files that could not be read (outside root, credential file, too big). */
  unreadable: number;
  notes: string[];
}

// Auth-like names across stacks. A hint only: matching a name proves nothing about the check itself.
const AUTH_RE = /\b(?:\w*auth\w*|\w*Auth\w*|login_required|jwt_required|\w*[jJ]wt\w*|verify\w*Token|requireUser|requireLogin|require(?:Admin|Role|Permission|Owner)\w*|isAdmin|adminOnly|ensureLoggedIn|isLoggedIn|signedIn|protect(?:ed)?|requireSession|\w*Guard|UseGuards|permission_required|permission_classes|requireRole|hasRole|roles_required|PreAuthorize|Secured|RolesAllowed|Authorize|RequireAuthorization|sanctum|passport\.authenticate|get_current_\w+|current_user)\b/;
/**
 * Names that contain "auth" but are not checks: data fields (authorId, oauthDiscordId), rate limiters
 * (authLimiter), and the routers/config of the login feature itself (authRoutes, authConfig).
 * "authorize" / "authorized" stay auth-like.
 */
const NOT_A_CHECK = /^author(?!i[sz])|(?:Id|ID|Ids|_id|Routes?|Router|Limiter|limiter|Url|URL|Path|Cookie|Mode|Config|Header|Provider)$/;
const AUTH_RE_G = new RegExp(AUTH_RE.source, 'g');

/** First auth-like name in `text` that is not a known non-check, or null. */
export function authName(text: string): string | null {
  for (const m of text.matchAll(AUTH_RE_G)) if (!NOT_A_CHECK.test(m[0])) return m[0];
  return null;
}

const ANON_RE = /\b(AllowAnonymous|permitAll|AllowAny|skip_before_action\s+:authenticate\w*)\b/;
// Client calls look like routes (`axios.get('/x')`): never treat these receivers as routers.
const CLIENT_RECEIVERS = new Set(['axios', 'http', 'https', 'request', 'superagent', 'supertest', 'got', 'ky', 'client', 'fetcher', 'httpClient', '$http', 'agent', 'instance', 'ajax', '$']);
const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

/** Path parameters in any common syntax: :id  {id}  {id:int}  <int:id>  [id]  [...slug] */
export function pathParams(p: string): string[] {
  const out: string[] = [];
  const re = /:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)[^}]*\}|<(?:\w+:)?([A-Za-z_]\w*)>|\[(?:\.\.\.)?([A-Za-z_]\w*)\]|\(\?P<([A-Za-z_]\w*)>/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(p))) out.push((m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5])!);
  return [...new Set(out)];
}

const joinPath = (a: string, b: string) => ('/' + [a, b].map((s) => s.replace(/^\/+|\/+$/g, '')).filter(Boolean).join('/')).replace(/\/+/g, '/');

/** Decorator/annotation lines directly above `line` (1-based), stopping at the first other line. */
function decoratorBlock(lines: string[], line: number): string[] {
  const out: string[] = [];
  for (let k = line - 2; k >= 0; k--) {
    const t = lines[k]!.trim();
    if (!t) continue;
    if (/^(@|\[)/.test(t) || /^#\[/.test(t)) out.push(t);
    else break;
  }
  return out;
}

function hintFrom(texts: string[]): { kind: 'route' | 'anonymous'; evidence: string } | null {
  for (const t of texts) {
    const anon = t.match(ANON_RE);
    if (anon) return { kind: 'anonymous', evidence: anon[0] };
  }
  for (const t of texts) {
    const a = authName(t);
    if (a) return { kind: 'route', evidence: a };
  }
  return null;
}

/**
 * Inside a handler body only a CALL to a check-like function counts (`isAuthenticated(req)`,
 * `requireUser(`, `getServerSession(`), not any name containing "auth" (`setAuthCookie`, `authMode`).
 */
const BODY_CHECK_RE = /\b((?:require|ensure|check|verify|assert|is|has|get|current|validate)\w*(?:Auth(?:enticated|orized|User)?|Session|User|Login|LoggedIn|Admin|Role|Permission|Token|Owner|Jwt)|getServerSession|currentUser|auth)\s*\(/;

/** JS/TS: check-like calls inside the handler's own body (the lines nested under `line`). */
function bodyHint(lines: string[], depths: number[], line: number): { kind: 'route'; evidence: string } | null {
  const d0 = depths[line - 1] ?? 0;
  for (let k = line; k < Math.min(lines.length, line + 120); k++) {
    if ((depths[k] ?? 0) <= d0 && k > line) break; // back at the handler's own level: body ended
    const a = lines[k]!.match(BODY_CHECK_RE);
    if (a && !/^\s*(\/\/|\*)/.test(lines[k]!)) return { kind: 'route', evidence: `in handler: ${a[1]}()` };
  }
  return null;
}

/** Auth-like name on a class-level decorator, or on a file/router-wide `use(...)` before `line`. */
function wideHint(lines: string[], line: number, style: 'decorator' | 'use'): { kind: 'class' | 'file'; evidence: string } | null {
  if (style === 'decorator') {
    for (let k = line - 1; k >= 0; k--) {
      if (/^\s*(export\s+)?(public\s+|abstract\s+|open\s+|data\s+)*(class|interface)\b/.test(lines[k]!)) {
        const a = decoratorBlock(lines, k + 1).find((t) => authName(t) && !ANON_RE.test(t));
        return a ? { kind: 'class', evidence: authName(a)! } : null;
      }
    }
    return null;
  }
  for (let k = 0; k < line - 1; k++) {
    const t = lines[k]!;
    if (/\.\s*(use|Use|middleware|group|before_action)\s*\(?/.test(t) || /before_action\s/.test(t)) {
      const a = authName(t.replace(/(['"`])[^'"`]*\1/g, '')); // a mount path like '/api/auth' is not a check
      if (a) return { kind: 'file', evidence: a };
    }
  }
  return null;
}

function nextJsPath(file: string): { kind: 'app' | 'pages'; path: string } | null {
  const parts = file.split(/[\\/]/);
  const appAt = parts.lastIndexOf('app');
  const base = parts[parts.length - 1]!;
  if (appAt >= 0 && /^route\.(m?[jt]sx?)$/.test(base)) {
    const segs = parts.slice(appAt + 1, -1).filter((s) => !/^\(.*\)$/.test(s) && !s.startsWith('@'));
    return { kind: 'app', path: '/' + segs.join('/') };
  }
  const pagesAt = parts.lastIndexOf('pages');
  if (pagesAt >= 0 && parts[pagesAt + 1] === 'api' && /\.(m?[jt]sx?)$/.test(base)) {
    const segs = [...parts.slice(pagesAt + 1, -1), base.replace(/\.[^.]+$/, '')].filter((s) => s !== 'index');
    return { kind: 'pages', path: '/' + segs.join('/') };
  }
  return null;
}

function expandResource(name: string, idParam: string): { method: string; path: string }[] {
  const base = '/' + name.replace(/^\/+/, '');
  const one = `${base}/${idParam}`;
  return [
    { method: 'GET', path: base }, { method: 'POST', path: base },
    { method: 'GET', path: one }, { method: 'PUT', path: one }, { method: 'PATCH', path: one }, { method: 'DELETE', path: one }
  ];
}

/** Routes in one file. Pure: text in, routes out. */
/**
 * The same text with every comment replaced by spaces (line breaks kept, so line numbers hold).
 * Strings are kept as they are: a path like '/api/x' or a URL with "//" survives. Real case: HunterKit's
 * own source listed `GET /x` from an example inside a comment.
 */
export function maskComments(text: string, file: string): string {
  const ext = path.extname(file).toLowerCase();
  const hashComments = ['.py', '.rb'].includes(ext);
  const php = ext === '.php';
  const out = text.split('');
  let quote: string | null = null;
  let i = 0;
  const blank = (from: number, to: number) => { for (let k = from; k < to; k++) if (out[k] !== '\n') out[k] = ' '; };
  while (i < text.length) {
    const c = text[i]!;
    if (quote) {
      if (quote.length === 3 ? text.startsWith(quote, i) : c === quote) { i += quote.length; quote = null; continue; }
      if (c === '\\') { i += 2; continue; }
      if (c === '\n' && quote.length === 1 && quote !== '`') quote = null; // unterminated one-line string: stop at the line end
      i++;
      continue;
    }
    if (hashComments && (text.startsWith('"""', i) || text.startsWith("'''", i))) { quote = text.slice(i, i + 3); i += 3; continue; }
    if (c === '"' || c === "'" || (c === '`' && !hashComments)) { quote = c; i++; continue; }
    const lineComment = hashComments ? c === '#' : (c === '/' && text[i + 1] === '/') || (php && c === '#' && text[i + 1] !== '[');
    if (lineComment) {
      const end = text.indexOf('\n', i);
      blank(i, end < 0 ? text.length : end);
      i = end < 0 ? text.length : end;
      continue;
    }
    if (!hashComments && c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      blank(i, end < 0 ? text.length : end + 2);
      i = end < 0 ? text.length : end + 2;
      continue;
    }
    if (ext === '.rb' && c === '=' && text.startsWith('=begin', i) && (i === 0 || text[i - 1] === '\n')) {
      const end = text.indexOf('\n=end', i);
      blank(i, end < 0 ? text.length : end + 5);
      i = end < 0 ? text.length : end + 5;
      continue;
    }
    i++;
  }
  return out.join('');
}

/** Names that pick an object: ids, keys and slugs (not page, limit, sort, search…). */
const ID_NAME = /^(id|ids|uuid|guid|slug|key)$|(Id|ID|Ids|IDs|_id|_ids|Uuid|_uuid|Slug|_slug|Key|_key)$/;
/** Where a handler reads a client-chosen value from the query string, body or form, per stack. */
const INPUT_PATTERNS: { re: RegExp; source: 'query' | 'body' }[] = [
  { re: /\b(?:req|request|ctx\.request)\.query\.([A-Za-z_$][\w$]*)/g, source: 'query' },
  { re: /\b(?:req|request|ctx\.request)\.query\[\s*['"]([^'"]+)['"]\s*\]/g, source: 'query' },
  { re: /\b(?:req|request|ctx\.request)\.body\.([A-Za-z_$][\w$]*)/g, source: 'body' },
  { re: /\b(?:req|request|ctx\.request)\.body\[\s*['"]([^'"]+)['"]\s*\]/g, source: 'body' },
  { re: /searchParams\.get\(\s*['"]([^'"]+)['"]/g, source: 'query' },
  { re: /\brequest\.(?:args|GET|query_params)(?:\.get\(\s*|\[\s*)['"]([^'"]+)['"]/g, source: 'query' },
  { re: /\brequest\.(?:json|form|POST|data|get_json\(\))(?:\.get\(\s*|\[\s*)['"]([^'"]+)['"]/g, source: 'body' },
  { re: /\$request->(?:query)\(\s*['"]([^'"]+)['"]/g, source: 'query' },
  { re: /\$request->(?:input|get|post)\(\s*['"]([^'"]+)['"]/g, source: 'body' },
  { re: /\$_GET\[\s*['"]([^'"]+)['"]/g, source: 'query' },
  { re: /\$_POST\[\s*['"]([^'"]+)['"]/g, source: 'body' },
  { re: /\b(?:URL\.Query\(\)\.Get|c\.Query|c\.DefaultQuery|c\.QueryParam)\(\s*"([^"]+)"/g, source: 'query' },
  { re: /\b(?:c\.PostForm|c\.FormValue|r\.FormValue|r\.PostFormValue)\(\s*"([^"]+)"/g, source: 'body' },
  { re: /\bparams\[\s*:([a-z_]+)\s*\]/g, source: 'body' }
];

/** Lines of a route's own handler: the inline callback (brace depth) or the def under a Python decorator. */
function handlerLines(lines: string[], line: number, file: string): string[] {
  if (file.endsWith('.py')) {
    let def = -1;
    for (let k = line - 1; k < Math.min(lines.length, line + 10); k++) if (/^\s*(async\s+)?def\s/.test(lines[k]!)) { def = k; break; }
    if (def < 0) return [];
    const base = lines[def]!.match(/^\s*/)![0].length;
    const body = [lines[def]!];
    for (let k = def + 1; k < Math.min(lines.length, def + 200); k++) {
      if (lines[k]!.trim() && lines[k]!.match(/^\s*/)![0].length <= base) break;
      body.push(lines[k]!);
    }
    return body;
  }
  const depths = lineDepths(lines);
  const d0 = depths[line - 1] ?? 0;
  const body = [lines[line - 1]!];
  for (let k = line; k < Math.min(lines.length, line + 200); k++) {
    if ((depths[k] ?? 0) <= d0) break;
    body.push(lines[k]!);
  }
  return body;
}

/** Object ids a handler reads from the query string or body (`query.ownerId`), id-like names only. */
export function inputIds(body: string[]): string[] {
  const text = body.join('\n');
  const found = new Set<string>();
  for (const { re, source } of INPUT_PATTERNS) {
    for (const m of text.matchAll(re)) if (ID_NAME.test(m[1]!)) found.add(`${source}.${m[1]}`);
  }
  // Destructuring: const { ownerType, ownerId: oid } = req.query / req.body (one statement, may span lines).
  for (const m of text.matchAll(/(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?(?:req|request|ctx\.request)\.(query|body)\b/g)) {
    for (const part of m[1]!.split(',')) {
      const name = part.split(':')[0]!.replace(/=.*$/, '').trim();
      if (name && ID_NAME.test(name)) found.add(`${m[2]}.${name}`);
    }
  }
  return [...found].sort();
}

export function routesInFile(file: string, rawText: string): Route[] {
  // Comments never hold routes, mounts or checks.
  const text = maskComments(rawText, file);
  const routes = routesFromText(file, text);
  const lines = text.split('\n');
  for (const route of routes) {
    const ids = inputIds(handlerLines(lines, route.line, file));
    if (ids.length) route.inputs = ids;
  }
  return routes;
}

function routesFromText(file: string, text: string): Route[] {
  const lines = text.split('\n');
  const ext = path.extname(file).toLowerCase();
  const out: Route[] = [];
  const add = (method: string, p: string, line: number, framework: string, auth: Route['auth']) =>
    out.push({ method: method.toUpperCase(), path: p, file, line, framework, params: pathParams(p), auth });
  const none = { kind: 'none' as const };

  if (['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'].includes(ext)) {
    const depths = lineDepths(lines);
    // Next.js: the path is the file location; methods are exported functions.
    const next = nextJsPath(file);
    if (next) {
      if (next.kind === 'app') {
        lines.forEach((l, i) => {
          const m = l.match(/export\s+(?:async\s+)?(?:function\s+|const\s+)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/);
          if (m) add(m[1]!, next.path, i + 1, 'Next.js app router', hintFrom([l]) ?? bodyHint(lines, depths, i + 1) ?? wideHint(lines, i + 1, 'use') ?? none);
        });
      } else {
        const i = lines.findIndex((l) => /export\s+default\b/.test(l));
        if (i >= 0) add('ANY', next.path, i + 1, 'Next.js pages API', hintFrom([lines[i]!]) ?? bodyHint(lines, depths, i + 1) ?? wideHint(lines, i + 1, 'use') ?? none);
      }
    }
    // NestJS: class prefix + method decorators.
    let nestPrefix: string | null = null;
    lines.forEach((l, i) => {
      const c = l.match(/@Controller\(\s*(?:['"`]([^'"`]*)['"`])?/);
      if (c) nestPrefix = c[1] ?? '';
      const d = l.match(/^\s*@(Get|Post|Put|Patch|Delete|All)\(\s*(?:['"`]([^'"`]*)['"`])?\s*\)/);
      if (d && nestPrefix !== null) {
        const auth = hintFrom([l, ...decoratorBlock(lines, i + 1)]) ?? wideHint(lines, i + 1, 'decorator') ?? none;
        add(d[1] === 'All' ? 'ANY' : d[1]!, joinPath(nestPrefix, d[2] ?? ''), i + 1, 'NestJS', auth);
      }
    });
    // Express-style: <router>.<method>('/path', <handler or middleware>...)
    lines.forEach((l, i) => {
      const re = /(?:^|[^\w$.])([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete|all|options|head)\s*\(\s*(['"`])((?:\/|\*)[^'"`]*)\3\s*,\s*(.*)$/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(l))) {
        const [, recv, method, , p, rest] = m;
        if (CLIENT_RECEIVERS.has(recv!) || /^\s*\{/.test(rest!)) continue; // client call with a config object
        add(method === 'all' ? 'ANY' : method!, p!, i + 1, 'Express-style', hintFrom([rest!]) ?? bodyHint(lines, depths, i + 1) ?? wideHint(lines, i + 1, 'use') ?? none);
      }
      const r = l.match(/\.route\(\s*(['"`])(\/[^'"`]*)\1\s*\)((?:\s*\.\s*(?:get|post|put|patch|delete|all)\s*\([^)]*\)?)+)/);
      if (r) {
        for (const mm of r[3]!.matchAll(/\.\s*(get|post|put|patch|delete|all)\s*\(/g)) {
          add(mm[1] === 'all' ? 'ANY' : mm[1]!, r[2]!, i + 1, 'Express-style', hintFrom([r[3]!]) ?? wideHint(lines, i + 1, 'use') ?? none);
        }
      }
    });
  } else if (ext === '.py') {
    lines.forEach((l, i) => {
      const fl = l.match(/^\s*@\w+(?:\.\w+)*\.route\(\s*r?(['"])([^'"]*)\1(.*)$/);
      const fa = l.match(/^\s*@\w+(?:\.\w+)*\.(get|post|put|patch|delete|api_route)\(\s*r?(['"])([^'"]*)\2/);
      if (fl || fa) {
        // Auth: decorators around the route, and the def signature below (FastAPI Depends).
        const block = [l, ...decoratorBlock(lines, i + 1)];
        for (let k = i + 1; k < Math.min(lines.length, i + 8); k++) {
          block.push(lines[k]!);
          if (/^\s*(async\s+)?def\s/.test(lines[k]!) && /\)\s*(->.*)?:\s*$/.test(lines[k]!)) break;
        }
        const auth = hintFrom(block) ?? wideHint(lines, i + 1, 'use') ?? none;
        if (fl) {
          const methods = fl[3]!.match(/methods\s*=\s*[[(]([^\])]*)/)?.[1]?.match(/[A-Za-z]+/g) ?? ['GET'];
          for (const mth of methods) add(mth, fl[2]!, i + 1, 'Flask', auth);
        } else {
          add(fa![1] === 'api_route' ? 'ANY' : fa![1]!, fa![3]!, i + 1, 'FastAPI', auth);
        }
      }
      const dj = l.match(/^\s*(?:re_)?path\(\s*r?(['"])([^'"]*)\1\s*,\s*([\w.]+)/);
      if (dj && /urls\.py$/.test(file)) {
        add('ANY', '/' + dj[2]!.replace(/^\^|\$$/g, ''), i + 1, 'Django', hintFrom([l]) ?? { kind: 'elsewhere', evidence: `view ${dj[3]}` });
      }
    });
  } else if (ext === '.rb' && /routes\.rb$/.test(file)) {
    lines.forEach((l, i) => {
      const m = l.match(/^\s*(get|post|put|patch|delete|match)\s+(['"])([^'"]+)\2/);
      if (m) add(m[1] === 'match' ? 'ANY' : m[1]!, joinPath('', m[3]!), i + 1, 'Rails', { kind: 'elsewhere', evidence: 'controller before_action' });
      const r = l.match(/^\s*resources?\s+:(\w+)/);
      if (r) for (const e of expandResource(r[1]!, ':id')) add(e.method, e.path, i + 1, 'Rails (resources)', { kind: 'elsewhere', evidence: 'controller before_action' });
    });
  } else if (ext === '.php') {
    // Laravel groups: Route::middleware('auth…')->group(function () { … }) covers only the routes inside
    // its braces — never the whole file.
    const depths = lineDepths(lines);
    const groups: { from: number; to: number; evidence: string }[] = [];
    lines.forEach((l, i) => {
      const g = l.match(/middleware\(([^)]*)\)[^;]*->\s*group\s*\(/);
      const a = g ? authName(g[1]!) : null;
      if (!g || !a) return;
      const d0 = depths[i] ?? 0;
      let end = i;
      for (let k = i + 1; k < lines.length && (depths[k] ?? 0) > d0; k++) end = k;
      groups.push({ from: i + 1, to: end, evidence: a });
    });
    const groupHint = (i: number) => {
      const g = groups.find((x) => i >= x.from && i <= x.to);
      return g ? { kind: 'group' as const, evidence: g.evidence } : null;
    };
    lines.forEach((l, i) => {
      const m = l.match(/Route::(get|post|put|patch|delete|any)\(\s*(['"])([^'"]*)\2/);
      const auth = hintFrom([l]) ?? groupHint(i) ?? none;
      if (m) add(m[1] === 'any' ? 'ANY' : m[1]!, joinPath('', m[3]!), i + 1, 'Laravel', auth);
      const r = l.match(/Route::(?:api)?[rR]esource\(\s*(['"])([^'"]+)\1/);
      if (r) for (const e of expandResource(r[2]!, '{id}')) add(e.method, e.path, i + 1, 'Laravel (resource)', auth);
    });
  } else if (ext === '.go') {
    lines.forEach((l, i) => {
      const m = l.match(/\.\s*(GET|POST|PUT|PATCH|DELETE|Any|Get|Post|Put|Patch|Delete|Handle|HandleFunc|Method)\(\s*(?:"(GET|POST|PUT|PATCH|DELETE)"\s*,\s*)?"([^"]+)"(.*)$/);
      if (!m) return;
      let method = /^(Handle|HandleFunc)$/.test(m[1]!) ? 'ANY' : m[1] === 'Method' ? m[2] ?? 'ANY' : m[1] === 'Any' ? 'ANY' : m[1]!;
      let p = m[3]!;
      const g = p.match(/^(GET|POST|PUT|PATCH|DELETE)\s+(\/.*)$/); // Go 1.22 "GET /x/{id}"
      if (g) { method = g[1]!; p = g[2]!; }
      if (!p.startsWith('/')) return;
      add(method, p, i + 1, 'Go', hintFrom([m[4]!]) ?? wideHint(lines, i + 1, 'use') ?? none);
    });
  } else if (ext === '.java' || ext === '.kt') {
    let prefix = '';
    lines.forEach((l, i) => {
      const cls = l.match(/^\s*@RequestMapping\(\s*(?:value\s*=\s*|path\s*=\s*)?\[?\s*"([^"]*)"/);
      const isClassLevel = cls && lines.slice(i + 1, i + 6).some((x) => /\bclass\b/.test(x));
      if (cls && isClassLevel) { prefix = cls[1]!; return; }
      const m = l.match(/^\s*@(Get|Post|Put|Patch|Delete|Request)Mapping(?:\(\s*(?:value\s*=\s*|path\s*=\s*)?\[?\s*(?:"([^"]*)")?(.*))?/);
      if (!m) return;
      const method = m[1] === 'Request' ? (m[3]?.match(/RequestMethod\.(\w+)/)?.[1] ?? 'ANY') : m[1]!;
      const auth = hintFrom([l, ...decoratorBlock(lines, i + 1), ...lines.slice(i + 1, i + 4).filter((x) => x.trim().startsWith('@'))]) ?? wideHint(lines, i + 1, 'decorator') ?? none;
      add(method, joinPath(prefix, m[2] ?? ''), i + 1, 'Spring', auth);
    });
  } else if (ext === '.cs') {
    let prefix = '';
    let className = '';
    lines.forEach((l, i) => {
      const cn = l.match(/\bclass\s+(\w+?)(Controller)?\b/);
      if (cn) className = cn[1]!;
      const rt = l.match(/^\s*\[Route\(\s*"([^"]*)"\s*\)\]/);
      if (rt && lines.slice(i + 1, i + 6).some((x) => /\bclass\b/.test(x))) {
        const cls = lines.slice(i + 1, i + 6).join(' ').match(/\bclass\s+(\w+?)(?:Controller)?\b/)?.[1] ?? className;
        prefix = rt[1]!.replace(/\[controller\]/gi, cls.toLowerCase());
        return;
      }
      const m = l.match(/^\s*\[Http(Get|Post|Put|Patch|Delete)(?:\(\s*"([^"]*)"\s*\))?\]/);
      if (m) {
        const auth = hintFrom([l, ...decoratorBlock(lines, i + 1)]) ?? wideHint(lines, i + 1, 'decorator') ?? none;
        add(m[1]!, joinPath(prefix, m[2] ?? ''), i + 1, 'ASP.NET', auth);
      }
      const mm = l.match(/\.Map(Get|Post|Put|Patch|Delete)\(\s*"([^"]+)"(.*)$/);
      if (mm) add(mm[1]!, mm[2]!, i + 1, 'ASP.NET minimal API', hintFrom([mm[3]!]) ?? wideHint(lines, i + 1, 'use') ?? none);
    });
  }
  return out;
}

/** Lists of path strings in a guard file: `const PUBLIC_PATHS = ["/api/health", ...]` (also `new Set([...])`). */
export function pathLists(file: string, text: string): PathList[] {
  const out: PathList[] = [];
  const re = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:new\s+Set\(\s*)?\[([\s\S]*?)\]/g;
  const depths = lineDepths(text.split('\n'));
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    const line = text.slice(0, m.index).split('\n').length;
    if ((depths[line - 1] ?? 0) !== 0) continue; // only top-level lists: temporaries inside functions are not policy
    // A bare "/" names every route and says nothing.
    const entries = [...m[2]!.matchAll(/(['"`])(\/[^'"`\s]*)\1/g)].map((e) => e[2]!).filter((e) => e !== '/');
    if (!entries.length) continue;
    const name = m[1]!;
    // The list's NAME says what the guard does with it; a name that says neither is 'other'.
    const kind = /public|allow|open|skip|exempt|whitelist|bypass|anonym|unauth|no_?auth|guest/i.test(name)
      ? 'public'
      : /protect|private|require|secure|auth|admin|restrict|deny|block|local_?only|localhost|loopback|internal/i.test(name) ? 'protected' : 'other';
    out.push({ name, kind, file, line, entries });
  }
  return out;
}

/** Most specific list entry naming this path (exact, or a prefix at a segment boundary). */
export function gateFor(routePath: string, lists: PathList[]): Gate {
  const hits: { list: PathList; entry: string }[] = [];
  // Only lists whose name says what they are count as gates; 'other' lists are reported, not used.
  for (const list of lists.filter((l) => l.kind !== 'other')) {
    for (const e of list.entries) {
      const entry = e.replace(/\/+$/, '') || '/';
      if (routePath === entry || routePath.startsWith(entry === '/' ? '/' : entry + '/')) hits.push({ list, entry });
    }
  }
  if (!hits.length) return { kind: 'unlisted' };
  hits.sort((a, b) => b.entry.length - a.entry.length);
  const top = hits[0]!;
  // Named both public and protected: the guard's precedence decides — worth a look.
  const alsoIn = [...new Set(hits.filter((h) => h.list.kind !== top.list.kind).map((h) => h.list.name))];
  return { kind: top.list.kind, list: top.list.name, file: top.list.file, line: top.list.line, entry: top.entry, ...(alsoIn.length ? { alsoIn } : {}) };
}

/** One `x.use(...)` line: optional path prefix, then its arguments (middleware and/or routers). */
export interface UseLine {
  file: string;
  line: number;
  recv: string;
  prefix: string;
  args: { name: string | null; spec?: string }[];
}

/** Split on commas that are not inside (), [], {} or quotes. */
function splitArgs(s: string): string[] {
  const out: string[] = [];
  let depth = 0, quote: string | null = null, cur = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (quote) { cur += c; if (c === '\\') cur += s[++i] ?? ''; else if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'" || c === '`') quote = c;
    else if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    else if (c === ',' && depth === 0) { out.push(cur.trim()); cur = ''; continue; }
    cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/**
 * Express-style `use` lines in one JS/TS file, one line each: `app.use('/api', requireUser)`,
 * `app.use('/api/tasks', taskRoutes)`, `router.use(verifyToken)`, `app.use('/x', require('./x'))`.
 * A call written over several lines is not read.
 */
export function useLines(file: string, text: string): UseLine[] {
  const out: UseLine[] = [];
  text.split('\n').forEach((raw, i) => {
    const l = raw.replace(/\)\s*;?\s*\/\/.*$/, ')');
    const m = l.match(/^\s*(?:if\s*\([^)]*\)\s*)?([A-Za-z_$][\w$]*)\s*\.\s*use\s*\(\s*(?:(['"`])(\/[^'"`]*)\2\s*(?:,|(?=\))))?(.*)\)\s*;?\s*$/);
    if (!m || CLIENT_RECEIVERS.has(m[1]!)) return;
    const args = splitArgs(m[4]!).map((a) => {
      const req = a.match(/^require\(\s*['"]([^'"]+)['"]\s*\)$/);
      if (req) return { name: null, spec: req[1]! };
      return { name: a.match(/^([A-Za-z_$][\w$.]*)/)?.[1] ?? null };
    });
    if (args.length) out.push({ file, line: i + 1, recv: m[1]!, prefix: m[3] ?? '/', args });
  });
  return out;
}

interface Mount { file: string; line: number; prefix: string; guards: string[] }

/** `p` covers `prefix` when it is the same path or a parent at a segment boundary. */
const covers = (p: string, prefix: string) => {
  const a = p.replace(/\/+$/, '') || '/';
  const b = prefix.replace(/\/+$/, '') || '/';
  return a === '/' || a === b || b.startsWith(a + '/');
};

/**
 * Where each router file is mounted, with the prefix and the auth-like middleware in front of it:
 * its own arguments (`app.use('/x', requireUser, router)`) and earlier `app.use('/api', requireUser)`
 * lines on the same receiver whose path covers the mount (Express runs them in registration order).
 */
function expressMounts(texts: Map<string, string>, routeFiles: Set<string>): Map<string, Mount[]> {
  const mounts = new Map<string, Mount[]>();
  for (const [file, text] of texts) {
    const imports = new Map<string, string>();
    for (const imp of parseLocalImports(text)) for (const n of imp.names) imports.set(n.local, imp.specifier);
    const target = (spec: string | undefined) =>
      spec ? candidatePaths(file, spec).map((c) => c.split(path.sep).join('/')).find((c) => routeFiles.has(c)) : undefined;
    const scoped: { recv: string; line: number; prefix: string; name: string }[] = [];
    for (const u of useLines(file, text)) {
      const routers = u.args.map((a) => target(a.spec ?? (a.name ? imports.get(a.name) : undefined)));
      const guardsHere = u.args.filter((a, k) => !routers[k] && a.name && authName(a.name)).map((a) => `${file}:${u.line} ${authName(a.name!)}`);
      if (!routers.some(Boolean)) {
        for (const a of u.args) if (a.name && authName(a.name)) scoped.push({ recv: u.recv, line: u.line, prefix: u.prefix, name: authName(a.name)! });
        continue;
      }
      const before = scoped.filter((s) => s.recv === u.recv && s.line < u.line && covers(s.prefix, u.prefix)).map((s) => `${file}:${s.line} ${s.name}`);
      for (const t of routers) {
        if (!t || t === file) continue;
        mounts.set(t, [...(mounts.get(t) ?? []), { file, line: u.line, prefix: u.prefix, guards: [...before, ...guardsHere] }]);
      }
    }
  }
  return mounts;
}

export async function mapRoutes(opts: { files: string[]; read: ReadFn; maxFileBytes?: number }): Promise<RouteMapResult> {
  const maxBytes = opts.maxFileBytes ?? 300 * 1024;
  const routes: Route[] = [];
  let scanned = 0;
  let unreadable = 0;
  let tests = 0;
  const jsTexts = new Map<string, string>();
  for (const f of opts.files) {
    if (isTestFile(f)) { tests++; continue; }
    let text: string;
    try {
      text = await opts.read(f);
    } catch {
      unreadable++;
      continue;
    }
    if (Buffer.byteLength(text, 'utf-8') > maxBytes) { unreadable++; continue; }
    scanned++;
    routes.push(...routesInFile(f, text));
    if (/\.(m?[jt]sx?|cjs)$/.test(f)) jsTexts.set(f.split(path.sep).join('/'), maskComments(text, f));
  }
  // Express-style mounts: add each router's prefix, and the auth-like middleware in front of it.
  const notes: string[] = [];
  const express = routes.filter((x) => x.framework === 'Express-style');
  let mountFiles = 0;
  if (express.length) {
    const mounts = expressMounts(jsTexts, new Set(express.map((x) => x.file.split(path.sep).join('/'))));
    mountFiles = new Set([...mounts.values()].flat().map((m) => m.file)).size;
    // A router mounted inside another mounted router: follow the chain up (a few hops).
    const chain = (file: string, seen: Set<string> = new Set()): { prefix: string; guards: string[]; at: string } | null => {
      const m = mounts.get(file)?.[0];
      if (!m || seen.has(file) || seen.size > 5) return null;
      seen.add(file);
      const up = chain(m.file, seen);
      return { prefix: joinPath(up?.prefix ?? '', m.prefix), guards: [...(up?.guards ?? []), ...m.guards], at: `${m.file}:${m.line}` };
    };
    let multi = 0;
    for (const f of new Set(express.map((x) => x.file))) {
      const c = chain(f.split(path.sep).join('/'));
      if (!c) continue;
      if ((mounts.get(f.split(path.sep).join('/'))?.length ?? 0) > 1) multi++;
      for (const x of express) {
        if (x.file !== f) continue;
        x.path = joinPath(c.prefix, x.path);
        x.params = pathParams(x.path);
        x.mount = c.at;
        if (x.auth.kind === 'none' && c.guards.length) x.auth = { kind: 'elsewhere', evidence: c.guards[0]! };
      }
    }
    if (multi) notes.push(`${multi} router file(s) are mounted more than once — shown with their first mount`);
  }
  const lists: PathList[] = [];
  // Next.js global middleware (middleware.js, or proxy.js since Next 16) runs before every matched route.
  // It lives at the project root even when only a subfolder was mapped, so look for it directly.
  let mw = opts.files.find((f) => /^(src[\\/])?(middleware|proxy)\.(m?[jt]s)$/.test(f));
  let mwText: string | null = null;
  if (routes.some((x) => x.framework.startsWith('Next.js'))) {
    const candidates = mw ? [mw] : ['src/proxy', 'src/middleware', 'proxy', 'middleware'].flatMap((b) => ['.ts', '.js', '.mjs'].map((e) => b + e));
    for (const c of candidates) {
      try { mwText = await opts.read(c); mw = c; break; } catch { /* not there */ }
    }
    if (!mwText) mw = undefined;
  }
  if (mw && mwText !== null) {
    try {
      const text = mwText;
      const a = authName(text);
      const matcher = text.match(/matcher\s*:\s*(\[[^\]]*\]|(['"`])[^'"`]*\2)/)?.[1]?.replace(/\s+/g, ' ');
      // Path lists in the middleware and in the files it imports (one hop, root-locked reader).
      const guardTexts: [string, string][] = [[mw, text]];
      for (const imp of parseLocalImports(text)) {
        for (const c of candidatePaths(mw, imp.specifier)) {
          try { guardTexts.push([c, await opts.read(c)]); break; } catch { /* next candidate */ }
        }
      }
      lists.push(...guardTexts.flatMap(([f, t]) => pathLists(f, t)));
      const guardHasAuth = guardTexts.map(([, t]) => authName(t)).find(Boolean) ?? a;
      if (guardHasAuth) {
        for (const x of routes) {
          if (!x.framework.startsWith('Next.js')) continue;
          if (x.auth.kind === 'none') x.auth = { kind: 'elsewhere', evidence: `${mw}: ${guardHasAuth}` };
          if (lists.length) x.gate = gateFor(x.path, lists);
        }
        notes.push(`Next.js ${mw} has auth-like code (${guardHasAuth})${matcher ? ` with matcher ${matcher}` : ' and no matcher (runs on every route)'} — check which routes it really gates`);
        if (lists.length) notes.push(`guard path lists (read by name; 'other' lists are not used as gates): ${lists.map((l) => `${l.name} (${l.kind}, ${l.entries.length}) ${l.file}:${l.line}`).join('; ')}`);
      } else {
        notes.push(`Next.js ${mw} has no auth-like code`);
      }
    } catch {
      notes.push(`Next.js ${mw} could not be read`);
    }
  }
  if (tests) notes.push(`${tests} test file(s) skipped`);
  if (unreadable) notes.push(`${unreadable} file(s) not read (outside root, credential-like, or too big)`);
  if (express.length) {
    notes.push(mountFiles
      ? `Express mounts read from ${mountFiles} file(s): prefixes and auth-like middleware from one-line app.use(...) calls are applied in registration order; a mount split over several lines or built dynamically is not read`
      : 'Express-style paths are shown as registered: no app.use(\'/prefix\', router) line for these routers was found in the mapped files — map the folder that holds the app setup to add prefixes and app-level middleware');
  }
  if (!routes.length) notes.push('no routes found — the framework may be outside the pattern library');
  return { routes, lists, scanned, unreadable, notes };
}

export function formatRoutes(
  r: RouteMapResult,
  clean: (s: string, max?: number) => string = (s) => s,
  opts: { all?: boolean } = {}
): string {
  const out: string[] = [];
  const withId = r.routes.filter((x) => objectRefs(x).length);
  const count = (f: (x: Route) => boolean) => r.routes.filter(f).length;
  out.push(`Routes: ${r.routes.length} in ${r.scanned} file(s) searched — ${withId.length} take an object id (path, query or body), ${count((x) => x.auth.kind === 'none')} have no auth-like name nearby.`);
  const byFw = new Map<string, number>();
  for (const x of r.routes) byFw.set(x.framework, (byFw.get(x.framework) ?? 0) + 1);
  if (byFw.size) out.push(`  frameworks: ${[...byFw].map(([k, v]) => `${k} ${v}`).join(', ')}`);
  const gated = r.routes.some((x) => x.gate);
  if (gated) {
    out.push(`  guard lists: public ${count((x) => x.gate?.kind === 'public')} · protected ${count((x) => x.gate?.kind === 'protected')} · in no public/protected list ${count((x) => x.gate?.kind === 'unlisted')}`);
  }

  const tag: Record<AuthHintKind, string> = { route: 'auth-like', class: 'auth-like (class)', group: 'auth-like (group)', file: 'auth-like (file/router)', anonymous: 'explicitly anonymous', none: 'no auth-like name', elsewhere: 'auth set elsewhere' };
  const line = (x: Route) => {
    const id = objectRefs(x).length ? ` [${objectRefs(x).join(', ')}]` : '';
    const ev = x.auth.evidence ? ` (${clean(x.auth.evidence, 70)})` : '';
    const g = x.gate
      ? x.gate.kind === 'unlisted'
        ? '  [in no guard list]'
        : `  [${x.gate.kind}: ${clean(x.gate.list, 30)} "${clean(x.gate.entry, 40)}"${x.gate.alsoIn ? `, also ${x.gate.alsoIn.map((n) => clean(n, 30)).join(', ')}` : ''}]`
      : '';
    return `    ${x.method.padEnd(6)} ${clean(x.path, 70)}${id}  ${tag[x.auth.kind]}${ev}${g}  — ${clean(x.file, 70)}:${x.line}`;
  };
  const sorted = [...r.routes].sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));

  if (opts.all) {
    out.push(...sorted.map(line));
  } else {
    // Only what is worth a look; every route lands in at most one group.
    const shown = new Set<Route>();
    const group = (title: string, f: (x: Route) => boolean, cap = 40) => {
      const xs = sorted.filter((x) => !shown.has(x) && f(x));
      if (!xs.length) return;
      out.push(`  ▸ ${title} (${xs.length})`);
      xs.slice(0, cap).forEach((x) => { out.push(line(x)); shown.add(x); });
      if (xs.length > cap) { out.push(`    … ${xs.length - cap} more`); xs.forEach((x) => shown.add(x)); }
    };
    group('Named in both a public and a protected list — the guard\'s precedence decides, check it', (x) => Boolean(x.gate && x.gate.kind !== 'unlisted' && x.gate.alsoIn));
    group('Public by the guard\'s own list — reachable without login by design: the public attack surface', (x) => x.gate?.kind === 'public');
    group('In no public/protected guard list — depends on the guard\'s default, check it', (x) => x.gate?.kind === 'unlisted');
    group('No auth-like name nearby', (x) => x.auth.kind === 'none');
    group('Explicitly anonymous', (x) => x.auth.kind === 'anonymous');
    group('Own check inside the handler', (x) => x.auth.kind === 'route' && /^in handler:/.test(x.auth.evidence ?? ''));
    group('Take an object id (path, query or body) — references an IDOR could swap', (x) => objectRefs(x).length > 0);
    const hidden = r.routes.length - shown.size;
    if (hidden > 0) out.push(`  … ${hidden} other route(s) not shown (auth-like hint or protected list, no path parameter) — /routes --all lists every route.`);
  }
  for (const n of r.notes) out.push(`  note: ${n}`);
  out.push('  "auth-like" means a name was seen, not that the check works; lists are read by name; "no auth-like name" and "in no list" are leads, not findings.');
  return out.join('\n');
}

/** HTTP methods the route map knows (for callers that filter). */
export const KNOWN_METHODS = [...HTTP_METHODS, 'ANY', 'HEAD', 'OPTIONS'];
