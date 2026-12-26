import { idKind, templatePath } from './HarMap';
import { classifyHost, Program, RateLimit } from './Programs';
import { authzKey } from './AuthzReviewer';
import type { RouteLead } from './FindingsStore';

/**
 * Two-account replay (Autorize-style), the one place HunterKit sends a request — and only under a wall
 * of guards. You capture a HAR as account A (the owner). HunterKit takes A's id-bearing requests and
 * re-sends each as account B (a second account you also own), plus a no-session variant, and asks: did
 * B reach A's object? Code decides the verdict from the real responses.
 *
 * Safety (every one enforced before a byte is sent):
 *   - Fail closed: no program / no scope = nothing sends. Only `classifyHost === 'in'` hosts are sent to.
 *   - GET only in v1 (reads). Writes (POST/PATCH/DELETE/PUT) are planned-and-skipped — they change state.
 *   - Rate paced to the program's limit; the required headers are injected on every request.
 *   - B's session comes from the environment, never the command line, and is redacted from every log line.
 *   - Plan mode is the default and sends nothing; a real run needs an explicit, typed confirmation.
 * Only test accounts you own, on a program you are authorised for.
 */

export interface Candidate {
  method: string;
  url: string;
  host: string;
  /** Templated path for display: /api/projects/:id. */
  path: string;
  /** The real object-id values A used (path + query) — what we look for in B's response. */
  objectIds: string[];
  /** A's request headers, as captured. */
  headers: [string, string][];
  bodyText?: string;
  /** A's response status. */
  originalStatus: number;
  /** A's response body (from the HAR), for same-object comparison when the id is not echoed. */
  originalBody?: string;
}

export type Verdict = 'IDOR' | 'ACCESSIBLE' | 'BLOCKED' | 'NO_AUTH' | 'BROKEN_AUTH' | 'ERROR' | 'SKIPPED';

export interface PlanItem {
  candidate: Candidate;
  scope: 'in' | 'out' | 'unlisted';
  send: boolean;
  skipReason?: string;
}

export interface ReplayResult {
  candidate: Candidate;
  verdict: Verdict;
  bStatus?: number;
  noAuthStatus?: number;
  detail: string;
}

export type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body?: string }) =>
  Promise<{ status: number; text(): Promise<string> }>;

const SESSION_HEADERS = /^(cookie|authorization|x-csrf-token|x-xsrf-token|x-auth-token|x-session|x-access-token)$/i;
const SECRET_IN_VALUE = /[A-Za-z0-9._-]{16,}/;

const isIdKey = (k: string) => /^(id|ids|uuid|guid)$|(Id|ID|Ids|IDs|_id|_ids|Uuid|_uuid)$/.test(k) && !/token|secret|passw|session|auth|key|csrf|sig/i.test(k);

const STATIC_EXT = /\.(js|mjs|cjs|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|pdf|wasm)$/i;
const hdr = (hs: any, name: string): string | undefined => {
  if (!Array.isArray(hs)) return undefined;
  const h = hs.find((x: any) => typeof x?.name === 'string' && x.name.toLowerCase() === name);
  return typeof h?.value === 'string' ? h.value : undefined;
};
/** A page navigation or static asset is not an API endpoint — never a replay candidate (the Next.js RSC `?_rsc` token is not an object id). */
function isPageOrStatic(req: any, res: any, url: URL): boolean {
  const method = String(req?.method ?? 'GET').toUpperCase();
  const mime = String(res?.content?.mimeType ?? hdr(res?.headers, 'content-type') ?? '');
  if (method === 'OPTIONS') return true;
  if (method === 'GET' && (STATIC_EXT.test(url.pathname) || url.pathname.startsWith('/_next/static/') || /^(image|font|video|audio)\/|text\/css|javascript|^application\/(font|wasm)/i.test(mime))) return true;
  if (method === 'GET') {
    if (/text\/html|text\/x-component/i.test(mime)) return true;
    if (/text\/html/i.test(hdr(req?.headers, 'accept') ?? '')) return true;
    if (hdr(req?.headers, 'rsc') !== undefined || hdr(req?.headers, 'next-router-state-tree') !== undefined || url.searchParams.has('_rsc')) return true;
  }
  return false;
}

/** A request worth replaying: a GET/other with an object id in the path or query. Keeps A's real ids. */
export function replayCandidates(har: any): Candidate[] {
  const entries: any[] = Array.isArray(har?.log?.entries) ? har.log.entries : [];
  const out: Candidate[] = [];
  const seen = new Set<string>();
  for (const e of entries) {
    const req = e?.request, res = e?.response;
    let url: URL;
    try { url = new URL(String(req?.url)); } catch { continue; }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') continue;
    if (isPageOrStatic(req, res, url)) continue; // page navigations (incl. Next.js ?_rsc) and assets are not API endpoints
    const method = String(req?.method ?? 'GET').toUpperCase();
    const t = templatePath(url.pathname);
    const objectIds: string[] = [];
    // path ids (the segments that templated to :id)
    const rawSegs = url.pathname.split('/').filter(Boolean);
    for (const s of rawSegs) { let d = s; try { d = decodeURIComponent(s); } catch { /* keep */ } if (idKind(d)) objectIds.push(d); }
    // query ids: an id-named key, or a value that is clearly an id
    const idKeys: string[] = [];
    for (const [k, v] of url.searchParams) {
      if (k.startsWith('_')) continue; // framework params (_rsc, _next) are never object ids
      if (isIdKey(k) ? idKind(v, true) : (idKind(v, false) && !/token|secret|sig|csrf/i.test(k))) { objectIds.push(v); idKeys.push(k); }
    }
    if (!objectIds.length) continue; // no object id → not an IDOR candidate
    const key = `${method} ${url.host}${t.path}`;
    if (seen.has(key)) continue; // one representative per route+method
    seen.add(key);
    // Drop A's session/CSRF headers at the source: we replace them with B's and never need A's — so a
    // serialized candidate can never leak A's session.
    const headers: [string, string][] = Array.isArray(req?.headers)
      ? req.headers.filter((h: any) => typeof h?.name === 'string' && typeof h?.value === 'string' && !SESSION_HEADERS.test(h.name)).map((h: any) => [h.name, h.value] as [string, string]) : [];
    const query = idKeys.length ? `?${idKeys.join('&')}` : '';
    out.push({ method, url: req.url, host: url.host, path: t.path + query, objectIds, headers,
      ...(typeof req?.postData?.text === 'string' ? { bodyText: req.postData.text } : {}),
      originalStatus: Number(res?.status) || 0,
      ...(typeof res?.content?.text === 'string' && res.content.encoding !== 'base64' ? { originalBody: res.content.text } : {}) });
  }
  return out;
}

/** Decide per candidate whether it will be sent: GET + in-scope only (v1). Everything else is planned-skipped. */
export function planReplay(candidates: Candidate[], program: Pick<Program, 'scope' | 'outOfScope'>, opts: { writes?: boolean } = {}): PlanItem[] {
  return candidates.map((c) => {
    const scope = classifyHost(c.host, program);
    let send = true, skipReason: string | undefined;
    if (scope !== 'in') { send = false; skipReason = `host is ${scope} — not sending`; }
    else if (c.method !== 'GET' && !opts.writes) { send = false; skipReason = `${c.method} changes state — not sent (add --writes to send writes)`; }
    return { candidate: c, scope, send, ...(skipReason ? { skipReason } : {}) };
  });
}

/** B's request: A's headers minus any session/CSRF header, plus B's session line and the program's required headers. */
export function buildRequest(c: Candidate, session: string | null, required: Record<string, string>): { url: string; method: string; headers: Record<string, string> } {
  const headers: Record<string, string> = {};
  for (const [name, value] of c.headers) if (!SESSION_HEADERS.test(name)) headers[name] = value;
  if (session) {
    const ci = session.indexOf(':');
    if (ci > 0) headers[session.slice(0, ci).trim()] = session.slice(ci + 1).trim();
  }
  for (const [k, v] of Object.entries(required)) headers[k] = v; // required headers always win
  return { url: c.url, method: c.method, headers };
}

/** Code decides, from the real responses. B reaching A's object (id echoed back) is the IDOR signal. */
export function decideVerdict(c: Candidate, bStatus: number, bBody: string, noAuthStatus: number | null): { verdict: Verdict; detail: string } {
  if (noAuthStatus !== null && noAuthStatus >= 200 && noAuthStatus < 300) {
    return { verdict: 'NO_AUTH', detail: `reached with NO session (HTTP ${noAuthStatus}) — unauthenticated access` };
  }
  if (bStatus === 401 || bStatus === 403) return { verdict: 'BLOCKED', detail: `account B got HTTP ${bStatus} — access control holds here` };
  if (bStatus >= 200 && bStatus < 300) {
    const echoed = c.objectIds.filter((id) => id.length >= 4 && bBody.includes(id));
    if (echoed.length) return { verdict: 'IDOR', detail: `account B received A's object — id ${echoed[0]} is in B's ${bStatus} response` };
    if (c.originalBody && c.originalBody.length > 40 && bBody.length > 40) {
      const sim = bodySimilarity(c.originalBody, bBody);
      if (sim >= 0.6) return { verdict: 'IDOR', detail: `account B's ${bStatus} response matches A's (${Math.round(sim * 100)}% of significant tokens shared) — same object` };
    }
    return { verdict: 'ACCESSIBLE', detail: `account B got HTTP ${bStatus} but A's id is not echoed — verify whether it is A's data or B's own` };
  }
  return { verdict: 'ERROR', detail: `account B got HTTP ${bStatus || 'no response'} — unexpected, check by hand` };
}

/** Significant tokens (quoted strings, long numbers, hex ids) in a body — for same-object comparison. */
function bodyTokens(s: string): Set<string> {
  return new Set((s.match(/"[^"\n]{4,40}"|\b\d{4,}\b|[a-f0-9]{8,}/gi) ?? []).slice(0, 2000));
}
/** Jaccard overlap of two bodies' significant tokens, 0..1. */
export function bodySimilarity(a: string, b: string): number {
  const ta = bodyTokens(a), tb = bodyTokens(b);
  if (ta.size < 3 || tb.size < 3) return 0;
  let inter = 0;
  for (const t of ta) if (tb.has(t)) inter++;
  return inter / (ta.size + tb.size - inter);
}

const rateDelayMs = (r?: RateLimit): number => (r && r.requests > 0 ? Math.ceil((r.perSeconds / r.requests) * 1000) : 0);

/**
 * Run the plan. Pure except for the injected `fetchFn` and `sleep`: tests pass fakes, so nothing is sent
 * and nothing waits. Only `send` items are requested. For each, B's request then a no-session request.
 */
export async function runReplay(
  plan: PlanItem[],
  opts: { fetchFn: FetchLike; sleep: (ms: number) => Promise<void>; session: string; required: Record<string, string>; rate?: RateLimit; onStep?: (r: ReplayResult) => void; approve?: (c: Candidate, i: number, total: number) => Promise<boolean> }
): Promise<ReplayResult[]> {
  const results: ReplayResult[] = [];
  const delay = rateDelayMs(opts.rate);
  const sendable = plan.filter((p) => p.send);
  let first = true, idx = 0;
  // One send, with a single 429 backoff (respects the stated wait, capped).
  const send = async (c: Candidate, session: string | null) => {
    const req = buildRequest(c, session, opts.required);
    let res = await opts.fetchFn(req.url, { method: req.method, headers: req.headers, ...(c.bodyText ? { body: c.bodyText } : {}) });
    if (res.status === 429) { await opts.sleep(Math.min(delay * 4 || 2000, 65_000)); res = await opts.fetchFn(req.url, { method: req.method, headers: req.headers, ...(c.bodyText ? { body: c.bodyText } : {}) }); }
    return res;
  };
  for (const item of plan) {
    if (!item.send) { const r: ReplayResult = { candidate: item.candidate, verdict: 'SKIPPED', detail: item.skipReason ?? 'skipped' }; results.push(r); opts.onStep?.(r); continue; }
    if (opts.approve && !(await opts.approve(item.candidate, idx, sendable.length))) {
      const r: ReplayResult = { candidate: item.candidate, verdict: 'SKIPPED', detail: 'you declined this request' }; results.push(r); opts.onStep?.(r); idx++; continue;
    }
    idx++;
    if (!first && delay) await opts.sleep(delay);
    first = false;
    let r: ReplayResult;
    try {
      const bRes = await send(item.candidate, opts.session);
      const bBody = (await bRes.text()).slice(0, 100_000);
      if (delay) await opts.sleep(delay);
      const naRes = await send(item.candidate, null);
      const { verdict, detail } = decideVerdict(item.candidate, bRes.status, bBody, naRes.status);
      r = { candidate: item.candidate, verdict, detail, bStatus: bRes.status, noAuthStatus: naRes.status };
    } catch (err: any) {
      r = { candidate: item.candidate, verdict: 'ERROR', detail: `request failed: ${String(err?.message ?? err).slice(0, 120)}` };
    }
    results.push(r); opts.onStep?.(r);
  }
  return results;
}

/** A redacted request line for the log/plan: session and long token-like values masked. */
export function redactHeaders(headers: [string, string][] | Record<string, string>): string {
  const entries = Array.isArray(headers) ? headers : Object.entries(headers);
  return entries.map(([k, v]) => `${k}: ${SESSION_HEADERS.test(k) ? '<redacted>' : String(v).replace(SECRET_IN_VALUE, '<redacted>')}`).join('; ');
}

export function formatPlan(plan: PlanItem[], program: string, clean: (s: string, max?: number) => string = (s) => s): string {
  const sendN = plan.filter((p) => p.send).length;
  const out = [`Replay plan for "${clean(program, 40)}" — ${plan.length} id-bearing request(s), ${sendN} would be sent (reads, in-scope). NOTHING is sent in plan mode.`];
  for (const p of plan) {
    const mark = p.send ? '→ SEND' : '· skip';
    out.push(`  ${mark}  ${p.candidate.method.padEnd(6)} ${clean(p.candidate.host + p.candidate.path, 80)}  [${p.scope}${p.skipReason ? `; ${clean(p.skipReason, 60)}` : ''}]`);
  }
  out.push('  Add --send to run it: each is sent as account B and once with no session, paced to the rate limit, B\'s session from $HUNTERKIT_REPLAY_SESSION (never shown).');
  out.push('  Only test accounts you own, on a program you are authorised for.');
  return out.join('\n');
}

const RANK: Record<Verdict, number> = { NO_AUTH: 0, IDOR: 1, ACCESSIBLE: 2, BROKEN_AUTH: 3, ERROR: 4, BLOCKED: 5, SKIPPED: 6 };

export function formatResults(results: ReplayResult[], clean: (s: string, max?: number) => string = (s) => s): string {
  const sorted = [...results].sort((a, b) => RANK[a.verdict] - RANK[b.verdict]);
  const hits = sorted.filter((r) => r.verdict === 'IDOR' || r.verdict === 'NO_AUTH');
  const out = [`Replay done — ${results.length} request(s): ${hits.length} to confirm (IDOR/NO_AUTH), ${results.filter((r) => r.verdict === 'BLOCKED').length} blocked, ${results.filter((r) => r.verdict === 'SKIPPED').length} skipped.`];
  for (const r of sorted) {
    if (r.verdict === 'SKIPPED') continue;
    out.push(`  ${r.verdict.padEnd(10)} ${r.candidate.method.padEnd(6)} ${clean(r.candidate.host + r.candidate.path, 70)}  — ${clean(r.detail, 90)}`);
  }
  const skipped = sorted.filter((r) => r.verdict === 'SKIPPED').length;
  if (skipped) out.push(`  (${skipped} not sent — out of scope or a write)`);
  if (hits.length) out.push('  A 2xx as account B is a strong lead, not proof: open the two responses and confirm B truly got A\'s data before reporting.');
  out.push('  This compares live responses only; a BLOCKED is one request on one object — not a guarantee the route is protected everywhere.');
  return out.join('\n');
}

/** Replay hits (IDOR / NO_AUTH) → findings, keyed like authz so a replay confirms a code/model authz lead on the same route. */
export function replayLeads(results: ReplayResult[]): RouteLead[] {
  const out: RouteLead[] = [];
  for (const r of results) {
    if (r.verdict !== 'IDOR' && r.verdict !== 'NO_AUTH') continue;
    const route = { method: r.candidate.method, path: r.candidate.path };
    out.push({
      origin: 'authz',
      file: `replay:${r.candidate.host}`,
      line: 0,
      route,
      key: authzKey(route),
      input: `the caller-chosen object (${r.candidate.objectIds.length ? 'id in path/query' : 'id'})`,
      sink: `${r.candidate.method} ${r.candidate.host}${r.candidate.path} (live)`,
      checks: [],
      reason: `${r.verdict === 'NO_AUTH' ? 'NO_AUTH' : 'NO_OWNERSHIP_CHECK'}: replay — ${r.detail}. Confirm by hand that account B truly got account A's data before reporting.`,
      verdict: r.verdict === 'NO_AUTH' ? 'NO_AUTH' : 'NO_OWNERSHIP_CHECK',
      trusted: false
    });
  }
  return out;
}
