import { hostInScope, templatePath } from './HarMap';

/**
 * The hidden surface: endpoint paths an app's own JavaScript references but that no request in the
 * capture actually called. `/har` shows what you clicked; this shows what the client code *knows about*
 * — admin routes, debug routes, old endpoints — so you can go and trigger them.
 *
 * Offline and code only: regexes plus small balanced scans over the script bodies already in the HAR
 * (saved "with content"). Candidates, never proof — like /taint. Nothing is sent; no value is printed:
 * id-shaped segments are templated to :id (reusing /har's own rules), and only path shapes, parameter
 * NAMES and a gate kind are extracted — never tokens, values or the gate condition text.
 *
 * What it reads, in any bundle (not tied to one framework):
 *  - path literals (quoted or template), absolute URLs only on in-scope hosts;
 *  - simple concatenations: "/users/"+u+"/invoices", "/users/".concat(u,"/x"), BASE+"/x";
 *  - API clients with a base: `api = axios.create({baseURL: X})` (also ky `prefixUrl`), where X is a
 *    literal or a variable assigned from an expression ending in a path literal (`H[env]+"/v2"`) —
 *    literals passed to `api.get(...)` get that prefix; a client whose base is an out-of-scope host is dropped;
 *  - endpoint vs page route: a literal passed straight to get/post/fetch/request/…, or set as `url:`, is API;
 *  - parameter names: `params/data/body/json/query: {…}` keys (shorthand and spread keys included — the
 *    keys inside `...(debug && {trace:1})` are exactly the hidden ones), JSON.stringify({…}) bodies, the
 *    data object of post/put/patch, and `?a=&b=` in the literal itself;
 *  - client-side gates: a call that only runs inside `if (…)` / `cond && …` whose condition names a role,
 *    a debug/dev switch or a feature flag. The browser hiding a route is not the server protecting it.
 */

export type PathKind = 'api' | 'path';
/** Why the client only calls this path sometimes: a role/permission check, a debug/dev switch, a feature flag. */
export type GateKind = 'role' | 'debug' | 'flag';
export interface ScriptPath { path: string; kind: PathKind; params?: string[]; gate?: GateKind }

export interface ScriptSurface {
  scriptsRead: number;
  /** In-scope scripts whose body was not in the file (not saved "with content", or base64). */
  scriptsNoBody: number;
  /** Every in-scope endpoint path referenced in the scripts. */
  fromScripts: ScriptPath[];
  /** API-like paths not called in this capture. */
  newApi: ScriptPath[];
  /** Other path strings (mostly SPA page routes) not called in this capture. */
  newOther: ScriptPath[];
  /** The API prefix learned from traffic (e.g. "api"), used to rejoin fragments; absent if none learned. */
  apiPrefix?: string;
}

const ASSET_EXT = /\.(js|mjs|cjs|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|pdf|wasm|json|html?|xml|txt|md)(\?|#|$)/i;
/** Paths that look like a server endpoint rather than a page route. */
const API_HINT = /^\/(api|rest|graphql|gql|v\d+|internal|admin|oauth|auth|webhooks?|_next\/data|\.netlify\/functions|\.netlify\/builders)(\/|$)/i;
/** A quoted string or template literal whose content is a path or an absolute URL. */
const LITERAL = /(['"`])((?:https?:\/\/[^'"`\n ]{3,300})|\/[A-Za-z0-9_\-./~:${}?=&%]{1,300})\1/g;
const isScriptMime = (m: string) => /javascript|ecmascript/i.test(m);

const HTTP_METHODS = 'get|post|put|patch|delete|del|head|options|request|fetch|ajax|getJSON|query|mutate';
/** Text just before a literal that makes it an HTTP call's first argument: `api.get(`, `fetch(`, `$.ajax(`. Group 1 = receiver, 2 = method. */
const CALL_BEFORE = new RegExp('(?:([A-Za-z_$][\\w$]*)\\s*\\.\\s*)?\\b(' + HTTP_METHODS + ')\\s*\\(\\s*$', 'i');
/** `url: "/x"` in a request config object (jQuery ajax, axios({url}), fetch wrappers). */
const URL_KEY_BEFORE = /\b(?:url|endpoint|path|uri)\s*:\s*$/i;
const BODY_METHODS = /^(post|put|patch)$/i;

// ---------- concatenation joining ----------
const EXPR = '[A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*|\\[[\\w$"\']{1,40}\\])*';
// Head: any quote (a backtick one may be the result of an earlier join, so it may hold ${x}). Tail: " or '.
const HEAD = '(["\'`])(\\/[A-Za-z0-9_\\-./~${}]*\\/)\\1';
const TAIL = '(["\'])(\\/[A-Za-z0-9_\\-./~]*)\\3';
const CONCAT_PLUS = new RegExp(HEAD + '\\s*\\+\\s*' + EXPR + '\\s*\\+\\s*' + TAIL, 'g');
const CONCAT_CALL = new RegExp(HEAD + '\\.concat\\(\\s*' + EXPR + '\\s*,\\s*' + TAIL + '\\s*\\)', 'g');
/** A trailing id with nothing after it: "/users/"+u → `/users/${x}` (only when the next token ends the expression). */
const CONCAT_END = new RegExp(HEAD + '\\s*\\+\\s*' + EXPR + '(?=\\s*[),;\\]}])', 'g');

/**
 * Minifiers keep `"/users/"+u+"/invoices"` and `"/users/".concat(u,"/invoices")` as concatenations, which the
 * literal regex would split into `/users` + a dangling `/invoices`. Rewrite the common shapes into one template
 * literal first: a literal ending in "/", a simple expression (identifier / member / index), a literal starting
 * with "/" (or the end of the expression). Anything else (a function call in between…) is left alone.
 */
export function joinConcatenations(js: string): string {
  let out = js;
  for (let i = 0; i < 6; i++) { // chains: "/a/"+x+"/b/"+y+"/c" joins one link per pass
    const before = out;
    for (const re of [CONCAT_PLUS, CONCAT_CALL]) out = out.replace(re, (_m, _q1, a: string, _q2, b: string) => `\`${a}\${x}${b}\``);
    if (out === before) break;
  }
  return out.replace(CONCAT_END, (_m, _q1, a: string) => `\`${a}\${x}\``);
}

// ---------- small scanners ----------
/** Index of the quote that closes the string starting at `i` (text[i] is the quote), or -1. */
function skipString(text: string, i: number): number {
  const q = text[i];
  for (let j = i + 1; j < text.length && j < i + 2000; j++) {
    if (text[j] === '\\') { j++; continue; }
    if (text[j] === q) return j;
    if (q !== '`' && text[j] === '\n') return -1;
  }
  return -1;
}

/** From `from`, the index where the current call's argument list ends (its `)` at depth 0), capped. */
function argsEnd(text: string, from: number, cap = 3000): number {
  let depth = 0;
  const stop = Math.min(text.length, from + cap);
  for (let i = from; i < stop; i++) {
    const c = text[i]!;
    if (c === '"' || c === "'" || c === '`') { const j = skipString(text, i); if (j < 0) return i; i = j; continue; }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') { if (depth === 0) return i; depth--; }
    else if (c === ';' && depth === 0) return i;
  }
  return stop;
}

/** The index of the brace that closes the one at `open` (text[open] === '{'), or -1. */
function matchBrace(text: string, open: number, cap = 4000): number {
  let depth = 0;
  const stop = Math.min(text.length, open + cap);
  for (let i = open; i < stop; i++) {
    const c = text[i]!;
    if (c === '"' || c === "'" || c === '`') { const j = skipString(text, i); if (j < 0) return -1; i = j; continue; }
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return i; }
  }
  return -1;
}

const KEY = /[{,]\s*([A-Za-z_$][\w$]*|"[A-Za-z0-9_\-.$[\]]{1,60}"|'[A-Za-z0-9_\-.$[\]]{1,60}')\s*(?=[:,}])/g;
const NOT_PARAMS = new Set(['headers', 'withCredentials', 'credentials', 'method', 'signal', 'timeout', 'responseType', 'mode', 'cache', 'baseURL', 'url', 'params', 'data', 'body', 'json']);

/** Key names of the object literal opening at `open` — shorthand, quoted and spread-object keys included. */
function objectKeys(text: string, open: number): string[] {
  const close = matchBrace(text, open);
  if (close < 0) return [];
  const region = text.slice(open, close + 1);
  const keys: string[] = [];
  for (const m of region.matchAll(KEY)) {
    const k = m[1]!.replace(/^['"]|['"]$/g, '');
    if (k.length <= 60 && !keys.includes(k)) keys.push(k);
  }
  return keys;
}

/** Parameter names sent by the call whose arguments are text[from, end). */
function callParams(text: string, from: number, end: number, method: string): string[] {
  const args = text.slice(from, end);
  const out: string[] = [];
  const add = (ks: string[]) => { for (const k of ks) if (!out.includes(k)) out.push(k); };
  // Named config keys: params / data / body / json / query, optionally JSON.stringify({…}).
  for (const m of args.matchAll(/\b(params|data|body|json|query|searchParams|qs|variables)\s*:\s*(?:JSON\.stringify\(\s*)?\{/g)) {
    add(objectKeys(text, from + m.index! + m[0].length - 1));
  }
  // axios-style post/put/patch(url, {data}): the second argument is the body unless it is a config object.
  const second = /^\s*,\s*\{/.exec(args);
  if (second && BODY_METHODS.test(method)) {
    const keys = objectKeys(text, from + second[0].length - 1);
    if (!keys.some((k) => ['headers', 'params', 'withCredentials', 'method', 'body'].includes(k))) add(keys);
  }
  return out.filter((k) => !NOT_PARAMS.has(k));
}

const ROLE_WORDS = /\b(admin|isAdmin|is_admin|roles?|permissions?|perms?|isStaff|staff|superuser|is_superuser|isOwner|scopes?|hasRole|hasPermission|can[A-Z]\w*|entitlements?)\b|:admin\b|admin:/i;
const DEBUG_WORDS = /\b(debug|__DEV__|isDev|isDebug|devMode|NODE_ENV|development|isInternal|internalUser)\b/i;
const FLAG_WORDS = /\b(feature|features|featureFlags?|flags?|isEnabled|enabled|beta|experiments?|toggles?|ff)\b/i;
function gateKind(cond: string): GateKind | undefined {
  if (ROLE_WORDS.test(cond)) return 'role';
  if (DEBUG_WORDS.test(cond)) return 'debug';
  if (FLAG_WORDS.test(cond)) return 'flag';
  return undefined;
}

/**
 * The condition the client checks before this call, if any: the `if (…)` that opens the enclosing block
 * (looking back up to 800 chars), or a `cond && …` / `cond ? …` earlier in the same statement. Heuristic.
 */
function enclosingGate(text: string, at: number): GateKind | undefined {
  const lo = Math.max(0, at - 800);
  // Same statement: back to the last ; { } at this level.
  let s = at - 1;
  while (s > lo && !';{}'.includes(text[s]!)) s--;
  const stmt = text.slice(s + 1, at);
  const short = /(&&|\?)/.test(stmt) ? gateKind(stmt.replace(/\b[A-Za-z_$][\w$]*\s*\.\s*(?:get|post|put|patch|delete|fetch|request)\s*\($/, '')) : undefined;
  if (short) return short;
  // Enclosing block: walk back to an unmatched '{' (naive: strings are rare in the few hundred chars before a call).
  let depth = 0;
  for (let i = at - 1; i >= lo; i--) {
    const c = text[i];
    if (c === '}') depth++;
    else if (c === '{') {
      if (depth === 0) {
        // The block's own header: `if (cond) {` — match the condition's parentheses backward from the `)`.
        let j = i - 1;
        while (j >= lo && /\s/.test(text[j]!)) j--;
        if (text[j] !== ')') return undefined;
        let pd = 0, k = j;
        for (; k >= lo; k--) { if (text[k] === ')') pd++; else if (text[k] === '(' && --pd === 0) break; }
        if (k < lo || !/\bif\s*$/.test(text.slice(Math.max(lo, k - 10), k))) return undefined;
        return gateKind(text.slice(k + 1, j));
      }
      depth--;
    }
  }
  return undefined;
}

// ---------- bases and clients ----------
interface Base { path: string; outOfScope: boolean }

/** Turn a base value (literal URL/path) into a path prefix, noting an out-of-scope host. */
function basePath(lit: string, scope: string[]): Base | null {
  if (/^https?:\/\//i.test(lit)) {
    let u: URL;
    try { u = new URL(lit); } catch { return null; }
    const out = scope.length > 0 && !hostInScope(u.host, scope);
    return { path: u.pathname.replace(/\/+$/, ''), outOfScope: out };
  }
  if (lit.startsWith('/') && !lit.startsWith('//')) return { path: lit.replace(/\/+$/, ''), outOfScope: false };
  return null;
}

/** The value assigned to `name` (`name = …` / `name: …` up to the next , ; at depth 0) — its last path literal. */
function resolveIdent(text: string, name: string, scope: string[]): Base | null {
  const re = new RegExp('(?:^|[^\\w$.])' + name.replace(/\$/g, '\\$') + '\\s*=(?!=)\\s*', 'g');
  for (const m of text.matchAll(re)) {
    const from = m.index! + m[0].length;
    const end = argsEnd(text, from, 400);
    const rhs = text.slice(from, end).split(/,(?![^([{]*[)\]}])/)[0]!;
    const lits = [...rhs.matchAll(/(["'`])((?:https?:\/\/[^'"`\s]+)|\/[A-Za-z0-9_\-./~]*)\1/g)];
    if (lits.length) { const b = basePath(lits[lits.length - 1]![2]!, scope); if (b) return b; }
  }
  return null;
}

/** `client = X.create({ baseURL: … })` (axios) / `{ prefixUrl: … }` (ky) → client name → base. */
function findClients(text: string, scope: string[]): Map<string, Base> {
  const clients = new Map<string, Base>();
  for (const m of text.matchAll(/(?<![\w$])([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$.]*\.(?:create|extend)\(\s*\{/g)) {
    const open = m.index! + m[0].length - 1;
    const close = matchBrace(text, open);
    if (close < 0) continue;
    const obj = text.slice(open, close + 1);
    const b = /\b(?:baseURL|baseUrl|prefixUrl)\s*:\s*(?:(["'`])([^'"`\n]{1,300})\1|([A-Za-z_$][\w$]*))/.exec(obj);
    if (!b) continue;
    const base = b[2] !== undefined ? basePath(b[2], scope) : resolveIdent(text, b[3]!, scope);
    if (base) clients.set(m[1]!, base);
  }
  return clients;
}

/** `NAME = "/api/v3"` / `NAME = "https://host/v1"` where NAME reads like a base (API_BASE, baseUrl, apiRoot…). */
function findBaseVars(text: string, scope: string[]): Map<string, Base> {
  const vars = new Map<string, Base>();
  for (const m of text.matchAll(/(?<![\w$])([A-Za-z_$][\w$]*)\s*[=:]\s*(["'`])((?:https?:\/\/[^'"`\s]{3,300})|\/[A-Za-z0-9_\-./~]{1,200})\2/g)) {
    if (!/base|api|root|prefix|endpoint|server|host|url/i.test(m[1]!)) continue;
    const b = basePath(m[3]!, scope);
    if (b && !vars.has(m[1]!)) vars.set(m[1]!, b);
  }
  return vars;
}

const joinBase = (base: string, p: string) => (!base || p === base || p.startsWith(base + '/') ? p : base + p);

/** `segment` normaliser: `${expr}` and `:param` become `:id`; an interpolation inside a segment is replaced in place. */
function normalizeSegment(seg: string): string {
  if (/^\$\{[^}]*\}$/.test(seg) || seg.startsWith(':')) return ':id';
  if (seg.includes('${')) return seg.replace(/\$\{[^}]*\}/g, ':id');
  return seg;
}

interface Acc { kind: PathKind; params: string[]; gate?: GateKind; ungated: boolean }
function merge(map: Map<string, Acc>, path: string, kind: PathKind, params: string[], gate: GateKind | undefined): void {
  const prev = map.get(path);
  if (!prev) { map.set(path, { kind, params: [...params], ...(gate ? { gate } : {}), ungated: !gate }); return; }
  if (prev.kind === 'path' && kind === 'api') prev.kind = 'api';
  for (const k of params) if (!prev.params.includes(k)) prev.params.push(k);
  if (!gate) { prev.ungated = true; delete prev.gate; }
  else if (!prev.ungated && !prev.gate) prev.gate = gate;
}
const toPaths = (map: Map<string, Acc>): ScriptPath[] => [...map.entries()].map(([path, a]) => ({
  path, kind: a.kind,
  ...(a.params.length ? { params: [...a.params].sort() } : {}),
  ...(a.gate && !a.ungated ? { gate: a.gate } : {})
}));

/** Pure: endpoint paths (with parameter names and client-side gates) referenced in one script body. */
export function extractScriptPaths(js: string, scope: string[]): ScriptPath[] {
  if (typeof js !== 'string' || !js) return [];
  const original = js.length > 8_000_000 ? js.slice(0, 8_000_000) : js;
  const clients = findClients(original, scope);
  const baseVars = findBaseVars(original, scope);

  let text = joinConcatenations(original);
  // BASE + "/x" → one literal carrying the base path (out-of-scope bases are marked so their paths drop).
  const OUT = '\u0000out';
  if (baseVars.size) {
    const names = [...baseVars.keys()].map((n) => n.replace(/\$/g, '\\$')).join('|');
    text = text.replace(new RegExp('(?<![\\w$.])(' + names + ')\\s*\\+\\s*([\'"`])(\\/)', 'g'),
      (_m, n: string, q: string) => { const b = baseVars.get(n)!; return q + (b.outOfScope ? OUT : b.path) + '/'; });
  }

  const out = new Map<string, Acc>();
  for (const m of text.matchAll(LITERAL)) {
    let raw = m[2]!;
    const at = m.index!;
    if (raw.startsWith(OUT)) continue;
    const before = text.slice(Math.max(0, at - 60), at);
    const call = CALL_BEFORE.exec(before);
    const httpCall = !!call || URL_KEY_BEFORE.test(before);
    const receiver = call?.[1];
    const client = receiver ? clients.get(receiver) : undefined;
    if (client?.outOfScope) continue;

    let pathname: string, query = '';
    if (/^https?:\/\//i.test(raw)) {
      let u: URL;
      try { u = new URL(raw.replace(/\$\{[^}]*\}/g, 'x')); } catch { continue; }
      if (!scope.length || !hostInScope(u.host, scope)) continue;
      pathname = raw.slice(raw.indexOf(u.host) + u.host.length).split('?')[0]!.split('#')[0]! || '/';
      query = u.search;
    } else {
      if (raw.startsWith('//')) continue;
      const qi = raw.indexOf('?');
      if (qi >= 0) { query = raw.slice(qi); raw = raw.slice(0, qi); }
      pathname = raw.split('#')[0]!;
    }
    if (pathname.length < 2 || ASSET_EXT.test(pathname) || /[<>\\]/.test(pathname)) continue;
    const pre = '/' + pathname.split('/').filter(Boolean).map(normalizeSegment).join('/');
    let t = templatePath(pre).path;
    if (t === '/' || !/\/[A-Za-z]/.test(t)) continue; // need at least one alphabetic segment
    if (/[A-Za-z0-9]:/.test(t)) continue; // malformed: a colon mid-segment, e.g. /api:id from `/api${e}`
    if (client) t = joinBase(client.path, t);

    const params: string[] = [];
    for (const q of query.matchAll(/[?&]([A-Za-z0-9_\-.[\]]{1,60})=/g)) if (!params.includes(q[1]!)) params.push(q[1]!);
    if (call) {
      const from = at + m[0].length;
      for (const k of callParams(text, from, argsEnd(text, from), call[2]!)) if (!params.includes(k)) params.push(k);
    }
    const kind: PathKind = API_HINT.test(t) || httpCall ? 'api' : 'path';
    const gate = kind === 'api' ? enclosingGate(text, at) : undefined;
    merge(out, t, kind, params, gate);
  }
  return toPaths(out);
}

/**
 * What the real traffic says the API looks like: the prefix segment(s) of the called routes (usually
 * one, like "api") and the resource names seen under them. A fetch wrapper means the bundle holds
 * fragments like "/projects/:id" (base "/api" lives in a separate constant), so these let us rejoin
 * a fragment to "/api/projects/:id" when its first segment is a resource the traffic actually hit.
 */
export function learnApi(seenPaths: Set<string>): { apiPrefixes: Set<string>; resources: Set<string>; primary: string | null } {
  const firsts: string[] = [], resources = new Set<string>(), apiPrefixes = new Set<string>();
  for (const p of seenPaths) {
    const segs = p.split('/').filter(Boolean);
    if (segs[0]) { apiPrefixes.add(segs[0]); firsts.push(segs[0]); }
    if (segs[1]) resources.add(segs[1]);
  }
  const count = new Map<string, number>();
  for (const f of firsts) count.set(f, (count.get(f) ?? 0) + 1);
  let primary: string | null = null, best = 0;
  for (const [f, n] of count) if (n > best) { best = n; primary = f; }
  return { apiPrefixes, resources, primary };
}

/** Walk the HAR's in-scope script bodies, collect the surface, and subtract the paths already called. */
export function scriptSurface(har: any, scope: string[], seenPaths: Set<string>): ScriptSurface {
  const entries: any[] = Array.isArray(har?.log?.entries) ? har.log.entries : [];
  let scriptsRead = 0, scriptsNoBody = 0;
  const all = new Map<string, Acc>();
  for (const e of entries) {
    const req = e?.request, res = e?.response;
    let url: URL;
    try { url = new URL(String(req?.url)); } catch { continue; }
    const mime = String(res?.content?.mimeType ?? '');
    if (!isScriptMime(mime) && !/\.(js|mjs|cjs)(\?|#|$)/i.test(url.pathname)) continue;
    if (scope.length && !hostInScope(url.host, scope)) continue;
    const text = res?.content?.text;
    if (res?.content?.encoding === 'base64' || typeof text !== 'string') { scriptsNoBody++; continue; }
    scriptsRead++;
    for (const p of extractScriptPaths(text, scope)) merge(all, p.path, p.kind, p.params ?? [], p.gate);
  }
  // Rejoin bare fragments to their real endpoint using the prefix the traffic actually used.
  const { apiPrefixes, resources, primary } = learnApi(seenPaths);
  const reclassed = new Map<string, Acc>();
  for (const [path, a] of all) {
    let p = path; let k: PathKind = a.kind;
    const s1 = path.split('/')[1] ?? '';
    if (apiPrefixes.has(s1)) k = 'api';                                  // first segment is a real API root
    else if (primary && resources.has(s1)) { p = '/' + primary + path; k = 'api'; } // a known resource, prefix missing
    merge(reclassed, p, k, a.params, a.ungated ? undefined : a.gate);
  }
  const fromScripts = toPaths(reclassed);
  const unseen = fromScripts.filter((p) => !seenPaths.has(p.path));
  const byPath = (a: ScriptPath, b: ScriptPath) => a.path.localeCompare(b.path);
  return {
    scriptsRead, scriptsNoBody, fromScripts,
    newApi: unseen.filter((p) => p.kind === 'api').sort(byPath),
    newOther: unseen.filter((p) => p.kind === 'path').sort(byPath),
    ...(primary ? { apiPrefix: primary } : {})
  };
}

const GATE_LABEL: Record<GateKind, string> = { role: 'role check', debug: 'debug/dev switch', flag: 'feature flag' };

export function formatScriptSurface(s: ScriptSurface, clean: (x: string, max?: number) => string = (x) => x, opts: { all?: boolean } = {}): string {
  const out: string[] = [];
  if (!s.scriptsRead) {
    out.push(s.scriptsNoBody
      ? `  JavaScript: ${s.scriptsNoBody} in-scope script(s) had no body in this file — re-save as HAR "with content" to read them.`
      : '  JavaScript: no in-scope scripts in this file — if the bundles load from a CDN host, add it to --scope.');
    return out.join('\n');
  }
  const unseen = s.newApi.length + s.newOther.length;
  out.push(`  JavaScript: read ${s.scriptsRead} script(s); ${s.fromScripts.length} endpoint path(s) referenced, ${unseen} not called in this capture.`);
  if (s.apiPrefix) out.push(`  (fragments whose resource matched your traffic were rejoined with the "/${s.apiPrefix}" prefix; the rest stay as SPA/other below)`);
  const line = (p: ScriptPath) => {
    let l = `      ${clean(p.path, 90)}`;
    if (p.params?.length) l += `   params: ${p.params.map((x) => clean(x, 40)).join(', ')}`;
    if (p.gate) l += `   [client-gated: ${GATE_LABEL[p.gate]}]`;
    return l;
  };
  if (s.newApi.length) {
    out.push('  ▸ Referenced in JS, never called here — API surface to trigger (candidates, regex-extracted)');
    for (const p of s.newApi) out.push(line(p));
  }
  if (s.newOther.length) {
    if (opts.all) { out.push('  ▸ Other path strings (mostly SPA page routes)'); for (const p of s.newOther) out.push(line(p)); }
    else out.push(`  ${s.newOther.length} other path string(s) (SPA routes, etc.) — add --all to list them`);
  }
  if (s.newApi.some((p) => p.gate)) out.push('  client-gated: the browser only calls these behind a role/debug/flag check — call them as a normal user; only a server-side check counts.');
  if (s.scriptsNoBody) out.push(`  note: ${s.scriptsNoBody} more script(s) had no body in this file — save "with content" to read them`);
  out.push('  Regex over minified JS: the method is unknown, a path built by concatenation may be partial, and a referenced path is not proof it exists or works. Trigger and confirm by hand.');
  return out.join('\n');
}
