import fs from 'fs/promises';
import os from 'os';
import path from 'path';

/**
 * Route map from a HAR file the hunter captured in their own browser (DevTools → Network → Save all as HAR).
 * Offline: nothing is sent anywhere. Closed-source targets get the same kind of map /routes gives for code:
 * which endpoints exist, and where each one takes an object id (path, query, body) — the places to try a
 * two-account test.
 *
 * A HAR holds live sessions (Cookie, Authorization) and often tokens in URLs and bodies. So:
 *   - header values are never kept: only whether the request carried a session;
 *   - no value from the file is ever printed or saved — ids are described by kind (number, uuid, hex, opaque);
 *   - only hosts the hunter names with --scope are mapped. No scope = list the hosts and stop (fail closed).
 * Everything in the file is untrusted data: shown through the terminal cleaner, never treated as instructions.
 */

export const MAX_HAR_BYTES = 250 * 1024 * 1024;

export type IdKind = 'number' | 'uuid' | 'objectid' | 'hex' | 'opaque';

export interface HarRoute {
  method: string;
  host: string;
  /** Path with ids replaced: /api/tasks/:id/move */
  path: string;
  /** GraphQL operation name, when the body names one. */
  operation?: string;
  /** Where the object ids are: `path :id (hex)`, `query.board`, `body.task.columnId (uuid)`. */
  ids: string[];
  /** Id-like keys in JSON responses (names only): leads to other objects to try. */
  returnedIds: string[];
  statuses: number[];
  count: number;
  /** Some requests carried a Cookie or Authorization header (values never kept). */
  session: boolean;
  /** Some requests went without one. */
  noSession: boolean;
}

export interface HarHost { host: string; requests: number; api: number }

export interface HarMap {
  entries: number;
  hosts: HarHost[];
  scope: string[];
  routes: HarRoute[];
  skipped: { static: number; pages: number; outOfScope: number; other: number };
  /** Mapped requests whose response body is not in the file (exported without content): `returns` is incomplete. */
  noResponseBody: number;
  /** Mapped requests answered 304 (served from the browser cache, so no body in the file). */
  notModified: number;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const OBJECTID = /^[0-9a-f]{24}$/i;
const HEX = /^(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}$/i;
/** cuid / nanoid / base62 ids: letters and digits, no word separators (slugs like my-post-2024 are not ids). */
const OPAQUE = /^(?=(?:[^0-9]*[0-9]){2})(?=(?:[^A-Za-z]*[A-Za-z]){2})[A-Za-z0-9_]{10,64}$/;
const ID_NAME = /^(id|ids|uuid|guid)$|(Id|ID|Ids|IDs|_id|_ids|Uuid|_uuid)$/;
/** Keys whose values are credentials, never ids. Not "auth" alone: authorId is an id (e.g. on posts). */
const SECRET_NAME = /token|secret|passw|pwd|session|^auth$|authoriz|auth_?(key|code)|api[_-]?key|signature|^sig$|^code$|jwt|(^|_)otp|csrf|xsrf|nonce|cookie/i;
const STATIC_EXT = /\.(js|mjs|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|pdf|txt|wasm)$/i;
const STATIC_MIME = /^(image|font|video|audio)\/|^text\/css|javascript|^application\/(font|wasm)/i;

/** What kind of id a value is, or null. Numbers count only where the key says id (page=2 is not an object). */
export function idKind(v: string, numberOk = true): IdKind | null {
  if (UUID.test(v)) return 'uuid';
  if (OBJECTID.test(v)) return 'objectid';
  if (/^\d{1,20}$/.test(v)) return numberOk ? 'number' : null;
  if (HEX.test(v)) return 'hex';
  if (OPAQUE.test(v)) return 'opaque';
  return null;
}

const isIdKey = (k: string) => ID_NAME.test(k) && !SECRET_NAME.test(k);

/** Path template: id-like segments become :id, :id2 … ; the kinds are returned alongside. */
export function templatePath(p: string): { path: string; kinds: IdKind[] } {
  const kinds: IdKind[] = [];
  const segs = p.split('/').map((s) => {
    let d = s;
    try { d = decodeURIComponent(s); } catch { /* keep raw */ }
    const k = d ? idKind(d) : null;
    if (!k) return s;
    kinds.push(k);
    return kinds.length === 1 ? ':id' : `:id${kinds.length}`;
  });
  return { path: segs.join('/') || '/', kinds };
}

/** Id-like keys in a JSON value, as dotted paths (arrays as []), up to `depth` levels. Values are only classified. */
export function jsonIds(v: unknown, prefix: string, depth = 4): string[] {
  const out = new Set<string>();
  const walk = (x: unknown, at: string, d: number) => {
    if (d < 0 || x === null || typeof x !== 'object') return;
    if (Array.isArray(x)) { for (const y of x.slice(0, 20)) walk(y, `${at}[]`, d - 1); return; }
    for (const [k, val] of Object.entries(x as Record<string, unknown>).slice(0, 200)) {
      if (SECRET_NAME.test(k)) continue;
      const p = `${at}.${k}`;
      if (typeof val === 'string' || typeof val === 'number') {
        const kind = idKind(String(val), isIdKey(k));
        if (kind && (isIdKey(k) || kind !== 'opaque')) out.add(`${p} (${kind})`);
      } else if (Array.isArray(val) && isIdKey(k) && val.every((e) => typeof e === 'string' || typeof e === 'number')) {
        if (val.length) out.add(`${p}[] (${idKind(String(val[0])) ?? 'value'})`);
      } else walk(val, p, d - 1);
    }
  };
  walk(v, prefix, depth);
  return [...out];
}

/** Query and form ids: an id-named key, or a value that is clearly an id (uuid, ObjectId, hex). */
function paramIds(pairs: [string, string][], prefix: string): string[] {
  const out = new Set<string>();
  for (const [k, v] of pairs) {
    if (!k || SECRET_NAME.test(k)) continue;
    const kind = idKind(v, isIdKey(k));
    if (kind && (isIdKey(k) || kind === 'uuid' || kind === 'objectid' || kind === 'hex')) out.add(`${prefix}.${k} (${kind})`);
  }
  return [...out];
}

const header = (hs: unknown, name: string): string | undefined => {
  if (!Array.isArray(hs)) return undefined;
  const h = hs.find((x: any) => typeof x?.name === 'string' && x.name.toLowerCase() === name);
  return typeof h?.value === 'string' ? h.value : undefined;
};
const hasHeader = (hs: unknown, name: string) => Array.isArray(hs) && hs.some((x: any) => typeof x?.name === 'string' && x.name.toLowerCase() === name);

export function hostInScope(host: string, scope: string[]): boolean {
  const h = host.toLowerCase();
  return scope.some((s) => {
    const p = s.toLowerCase();
    return p.startsWith('*.') ? h.endsWith(p.slice(1)) && h.length > p.length - 1 : h === p;
  });
}

function parseJson(text: unknown): unknown {
  if (typeof text !== 'string' || text.length > 2_000_000) return undefined;
  const t = text.trim();
  if (!t.startsWith('{') && !t.startsWith('[')) return undefined;
  try { return JSON.parse(t); } catch { return undefined; }
}

/** Pure: a parsed HAR → route map. */
export function mapHar(har: any, scope: string[]): HarMap {
  const entries: any[] = Array.isArray(har?.log?.entries) ? har.log.entries : [];
  const hosts = new Map<string, HarHost>();
  const routes = new Map<string, HarRoute>();
  const skipped = { static: 0, pages: 0, outOfScope: 0, other: 0 };
  let noResponseBody = 0, notModified = 0;
  for (const e of entries) {
    const req = e?.request, res = e?.response;
    let url: URL;
    try { url = new URL(String(req?.url)); } catch { skipped.other++; continue; }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') { skipped.other++; continue; }
    const method = String(req?.method ?? 'GET').toUpperCase();
    const mime = String(res?.content?.mimeType ?? header(res?.headers, 'content-type') ?? '');
    const isStatic = method === 'GET' && (STATIC_EXT.test(url.pathname) || STATIC_MIME.test(mime) || url.pathname.startsWith('/_next/static/'));
    // Page loads: HTML, or a Next.js/React Server Components navigation. A 304 has no content type, so the
    // request headers decide too (/app/* were listed as API routes).
    const isPage = method === 'GET' && (/text\/html|text\/x-component/i.test(mime) || /text\/html/i.test(header(req?.headers, 'accept') ?? '')
      || hasHeader(req?.headers, 'rsc') || hasHeader(req?.headers, 'next-router-state-tree') || url.searchParams.has('_rsc'));
    const host = url.host;
    const hh = hosts.get(host) ?? { host, requests: 0, api: 0 };
    hh.requests++;
    if (!isStatic && method !== 'OPTIONS' && !isPage) hh.api++;
    hosts.set(host, hh);
    if (!scope.length || !hostInScope(host, scope)) { skipped.outOfScope++; continue; }
    if (isStatic) { skipped.static++; continue; }
    if (method === 'OPTIONS') { skipped.other++; continue; }
    if (isPage) { skipped.pages++; continue; }

    const t = templatePath(url.pathname);
    const ids = t.kinds.map((k, i) => `path ${i ? `:id${i + 1}` : ':id'} (${k})`);
    ids.push(...paramIds([...url.searchParams.entries()], 'query'));
    let operation: string | undefined;
    const pd = req?.postData;
    const body = parseJson(pd?.text);
    if (body !== undefined) {
      ids.push(...jsonIds(body, 'body'));
      const op = (body as any)?.operationName;
      if (typeof op === 'string' && /^[A-Za-z_]\w{0,80}$/.test(op)) operation = op;
    } else if (Array.isArray(pd?.params)) {
      ids.push(...paramIds(pd.params.map((p: any) => [String(p?.name ?? ''), String(p?.value ?? '')]), 'body'));
    } else if (typeof pd?.text === 'string' && /x-www-form-urlencoded/i.test(String(pd?.mimeType ?? ''))) {
      ids.push(...paramIds([...new URLSearchParams(pd.text).entries()], 'body'));
    }
    if (Number(res?.status) === 304) notModified++;
    else if (typeof res?.content?.text !== 'string' && Number(res?.status) !== 204 && Number(res?.status) > 0) noResponseBody++;
    const returned = res?.content?.encoding === 'base64' ? [] : jsonIds(parseJson(res?.content?.text), 'response', 3)
      .map((s) => s.replace(/^response\.?/, '').replace(/ \(.*\)$/, ''));
    const session = hasHeader(req?.headers, 'cookie') || hasHeader(req?.headers, 'authorization');
    const key = `${method} ${host}${t.path}${operation ? ` ${operation}` : ''}`;
    const r = routes.get(key) ?? { method, host, path: t.path, ...(operation ? { operation } : {}), ids: [], returnedIds: [], statuses: [], count: 0, session: false, noSession: false };
    r.count++;
    for (const i of ids) if (!r.ids.includes(i)) r.ids.push(i);
    for (const i of returned) if (!r.returnedIds.includes(i) && r.returnedIds.length < 12) r.returnedIds.push(i);
    const status = Number(res?.status);
    if (Number.isInteger(status) && status > 0 && !r.statuses.includes(status)) r.statuses.push(status);
    if (session) r.session = true; else r.noSession = true;
    routes.set(key, r);
  }
  const list = [...routes.values()].map((r) => ({ ...r, statuses: r.statuses.sort((a, b) => a - b) }));
  list.sort((a, b) => a.host.localeCompare(b.host) || a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
  return { entries: entries.length, hosts: [...hosts.values()].sort((a, b) => b.api - a.api || b.requests - a.requests), scope, routes: list, skipped, noResponseBody, notModified };
}

/** `/har <file> [--scope a,b] [--all]` — the path may contain spaces or be quoted; unknown options are errors. */
export function parseHarCommand(arg: string): { file: string; scope: string[]; all: boolean; js: boolean; program?: string } {
  const words = arg.trim().split(/\s+/).filter(Boolean);
  const scope: string[] = [];
  let all = false, js = false, program: string | undefined;
  const fileWords: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    if (w === '--all') all = true;
    else if (w === '--js') js = true;
    else if (w === '--program') {
      const v = words[++i];
      if (!v || v.startsWith('--')) throw new Error('--program needs a name: --program acme');
      program = v;
    } else if (w === '--scope') {
      const v = words[++i];
      if (!v || v.startsWith('--')) throw new Error('--scope needs hosts: --scope app.example.com,api.example.com');
      for (const s of v.split(',').map((x) => x.trim()).filter(Boolean)) {
        if (!/^(\*\.)?[a-z0-9.-]+(:\d{1,5})?$/i.test(s)) throw new Error(`"${s}" is not a host (use app.example.com or *.example.com, no https:// or paths)`);
        scope.push(s);
      }
    } else if (w.startsWith('--')) throw new Error(`Unknown option ${w}. Usage: /har <file.har> [--scope host[,host] | --program name] [--all] [--js]`);
    else fileWords.push(w);
  }
  let file = fileWords.join(' ').replace(/^(['"])(.*)\1$/, '$2');
  if (!file) throw new Error('Usage: /har <file.har> --scope host[,host] [--all]   (DevTools → Network → Save all as HAR)');
  if (file === '~' || file.startsWith('~/')) file = path.join(os.homedir(), file.slice(1));
  return { file, scope, all, js, ...(program ? { program } : {}) };
}

/** Read the hunter's own HAR file (a path they typed, never one from a model or a target). */
export async function readHar(file: string): Promise<any> {
  if (file === '~' || file.startsWith('~/')) file = path.join(os.homedir(), file.slice(1)); // expand ~ for every caller (/har expands in its parser, /replay calls here directly)
  let real: string;
  try { real = await fs.realpath(file); } catch { throw new Error(`cannot open ${file} — check the path (DevTools saves to your Downloads folder by default)`); }
  const st = await fs.stat(real);
  if (!st.isFile()) throw new Error(`${file} is not a file`);
  if (st.size > MAX_HAR_BYTES) throw new Error(`${file} is ${Math.round(st.size / 1048576)} MB — over the ${MAX_HAR_BYTES / 1048576} MB limit; capture fewer pages`);
  let har: any;
  try { har = JSON.parse(await fs.readFile(real, 'utf8')); } catch { throw new Error(`${file} is not valid JSON — is it a .har file?`); }
  if (!Array.isArray(har?.log?.entries)) throw new Error(`${file} has no log.entries — not a HAR file`);
  return har;
}

export function formatHar(m: HarMap, clean: (s: string, max?: number) => string = (s) => s, opts: { all?: boolean } = {}): string {
  const out: string[] = [];
  if (!m.scope.length) {
    out.push(`HAR: ${m.entries} request(s) to ${m.hosts.length} host(s). Nothing mapped yet — name the hosts in scope:`);
    for (const h of m.hosts.slice(0, 25)) out.push(`    ${clean(h.host, 80).padEnd(44)} ${String(h.requests).padStart(5)} request(s), ${h.api} non-static`);
    if (m.hosts.length > 25) out.push(`    … ${m.hosts.length - 25} more`);
    out.push('  Then: /har <file> --scope host[,host]   (only hosts the program lists as in scope; *.example.com for subdomains)');
    return out.join('\n');
  }
  const withId = m.routes.filter((r) => r.ids.length);
  const without = m.routes.filter((r) => !r.ids.length);
  out.push(`HAR: ${m.entries} request(s); in scope (${m.scope.map((s) => clean(s, 60)).join(', ')}): ${m.routes.length} route(s), ${withId.length} take an object id.`);
  const s = m.skipped;
  out.push(`  skipped: ${s.outOfScope} out of scope, ${s.static} static file(s), ${s.pages} HTML page load(s), ${s.other} other (OPTIONS, non-http, bad URL)`);
  const line = (r: HarRoute) => {
    const who = r.session && r.noSession ? 'with and without session' : r.session ? 'session' : 'no session';
    return `    ${r.method.padEnd(6)} ${clean(r.host + r.path, 90)}${r.operation ? ` [${clean(r.operation, 60)}]` : ''}  ${r.count}× ${r.statuses.join('/') || '—'}  ${who}`;
  };
  const returns = (r: HarRoute) => { if (r.returnedIds.length) out.push(`        returns: ${r.returnedIds.map((i) => clean(i, 60)).join(', ')}`); };
  if (withId.length) {
    out.push('  ▸ Take an object id — candidates for a two-account test');
    for (const r of withId) {
      out.push(line(r));
      out.push(`        ids: ${r.ids.map((i) => clean(i, 80)).join('; ')}`);
      returns(r);
    }
  } else if (m.routes.length) {
    out.push('  No request in this capture sent an object id (numbers, uuids, ObjectIds, hex, opaque ids, or id-named keys).');
    const listing = without.filter((r) => r.returnedIds.length);
    if (listing.length) {
      out.push(`  ${listing.length} route(s) returned ids, e.g. ${listing.slice(0, 3).map((r) => `${r.method} ${clean(r.path, 50)} → ${r.returnedIds.slice(0, 3).map((i) => clean(i, 30)).join(', ')}`).join('; ')}`);
      out.push('  → open single objects in the app (a project, a task, an attachment) while capturing, then map again.');
    } else out.push('  → capture again while opening single objects in the app (a project, a task, an attachment).');
  }
  if (without.length) {
    if (opts.all) {
      out.push('  ▸ No object id');
      for (const r of without) { out.push(line(r)); returns(r); }
    } else out.push(`  ${without.length} route(s) without an object id — /har … --all lists them`);
  }
  if (m.notModified) out.push(`  note: ${m.notModified} response(s) were 304 (from the browser cache, no body), so their ids are not seen — tick "Disable cache" in DevTools → Network before capturing`);
  if (m.noResponseBody) out.push(`  note: ${m.noResponseBody} response(s) have no body in this file, so "returns" is incomplete — in Chrome use "Save all as HAR (with content)"`);
  if (!m.routes.length) out.push('  No API requests to the in-scope hosts in this file — check the host names, or capture while using the app.');
  out.push('  Only what this browser session did: endpoints you did not trigger are not here. Cookies, headers, query and body values are never shown or saved; paths are shown with recognised ids replaced by :id.');
  return out.join('\n');
}
