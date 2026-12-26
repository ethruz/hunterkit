import type { AdvisoryTopic } from './AdvisoryCheck';
import { areaWords } from './AdvisoryCheck';

/**
 * "Has this already been reported on this program?" — a second duplicate check next to GitHub
 * advisories: publicly disclosed HackerOne reports, searched through HexBrain's read-only API
 * (hexbrainai.com, which indexes the open hackerone-reports dataset). Optional: only runs with
 * HEXBRAIN_API_KEY set and a HackerOne program name.
 *
 * Code decides the label, not a model:
 *   similar      same program, same bug class, and the title names this feature area
 *   same-class   same program, same bug class
 * A failed or skipped lookup is "not checked", never "no reports". Disclosed reports are only the
 * public ones: an empty result does not mean nobody reported it.
 *
 * Report titles come from researchers via a third-party API: shown as data, cleaned for the terminal,
 * never treated as instructions.
 */

export interface DisclosedMatch {
  id: string;
  title: string;
  url: string;
  label: 'similar' | 'same-class';
  /** Which feature words the title shares with the finding. */
  shared: string[];
  bounty?: number;
  status?: string;
}

export interface DisclosedResult {
  status: 'checked' | 'not-checked';
  program?: string;
  /** HexBrain topics searched. */
  topics: string[];
  /** Reports looked at. */
  total: number;
  matches: DisclosedMatch[];
  note: string;
  checkedAt: string;
}

export type FetchFn = (url: string, init: { method: string; headers: Record<string, string>; body: string }) => Promise<{
  ok: boolean; status: number; headers?: { get(name: string): string | null }; json(): Promise<any>;
}>;

export const HEXBRAIN_URL = 'https://hexbrainai.com/api/v1/search_reports';

/** HexBrain's class names for HunterKit's bug kinds. */
const HEXBRAIN_TOPICS: Record<AdvisoryTopic, string[]> = {
  ssrf: ['Server-Side Request Forgery'],
  path: ['Path Traversal'],
  redirect: ['Open Redirect'],
  html: ['Cross-site Scripting'],
  command: ['Code Execution'],
  sql: ['SQL Injection'],
  access: ['Insecure Direct Object Reference', 'Access Control']
};

/** Any array of objects in the answer, wherever it is: the API's field names are not assumed. */
function reportsIn(body: any): any[] | null {
  if (Array.isArray(body)) return body;
  if (body && typeof body === 'object') {
    for (const k of ['reports', 'results', 'items', 'data', 'hits']) if (Array.isArray(body[k])) return body[k];
    for (const v of Object.values(body)) if (Array.isArray(v) && v.length && typeof v[0] === 'object') return v as any[];
    if (Object.values(body).some((v) => Array.isArray(v))) return [];
  }
  return null;
}

function toReport(raw: any): { id: string; title: string; url: string; bounty?: number; status?: string } | null {
  if (!raw || typeof raw !== 'object') return null;
  const id = raw.id ?? raw.report_id ?? raw.reportId;
  const title = raw.title ?? raw.name;
  if (id === undefined || typeof title !== 'string' || !/^\d+$/.test(String(id))) return null;
  const bounty = Number(raw.bounty ?? raw.bounty_amount ?? raw.award);
  const url = typeof raw.url === 'string' && /^https:\/\/hackerone\.com\/reports\/\d+$/.test(raw.url) ? raw.url : `https://hackerone.com/reports/${id}`;
  return { id: String(id), title, url, ...(Number.isFinite(bounty) && bounty > 0 ? { bounty } : {}), ...(typeof raw.status === 'string' ? { status: raw.status } : {}) };
}

/** Pure: label each disclosed report by the feature words its title shares with the finding. */
export function labelDisclosed(words: string[], reports: { id: string; title: string; url: string; bounty?: number; status?: string }[]): DisclosedMatch[] {
  const inTitle = (w: string, t: string) => new RegExp(`\\b${w}(s|es|ed|ing)?\\b`, 'i').test(t);
  return reports
    .map((r) => {
      const shared = words.filter((w) => inTitle(w, r.title)).sort();
      return { ...r, shared, label: (shared.length ? 'similar' : 'same-class') as DisclosedMatch['label'] };
    })
    .sort((a, b) => (a.label === b.label ? b.shared.length - a.shared.length || a.id.localeCompare(b.id) : a.label === 'similar' ? -1 : 1));
}

/** Feature words for a finding: file, function and, for route findings, the route path's own words. */
export function findingWords(f: { file: string; fn?: string | null; routePath?: string }): string[] {
  const segs = (f.routePath ?? '').split('/').filter((s) => s && !/^(:|\{|<|\[|\$\{)/.test(s) && s !== 'api');
  return areaWords({ file: f.file, fn: f.fn ?? null, callers: segs });
}

export async function checkDisclosed(
  f: { file: string; fn?: string | null; routePath?: string; topics: AdvisoryTopic[] },
  opts: { program?: string; key?: string; fetchFn?: FetchFn; now?: () => Date; limit?: number }
): Promise<DisclosedResult> {
  const checkedAt = (opts.now ?? (() => new Date()))().toISOString();
  const topics = [...new Set(f.topics.flatMap((t) => HEXBRAIN_TOPICS[t]))];
  const base = { topics, total: 0, matches: [] as DisclosedMatch[], checkedAt, ...(opts.program ? { program: opts.program } : {}) };
  const skip = (why: string): DisclosedResult => ({ ...base, status: 'not-checked', note: `disclosed reports NOT checked — ${why}` });
  if (!opts.key) return skip('no HEXBRAIN_API_KEY (optional: create one at hexbrainai.com, load it with read -rs)');
  if (!opts.program) return skip('no --program: HexBrain matches by HackerOne program name');
  if (opts.program.length > 80 || /[\u0000-\u001f]/.test(opts.program)) return skip('program name looks wrong');
  if (!topics.length) return skip('could not tell what kind of bug this is');
  const fetchFn: FetchFn = opts.fetchFn ?? ((u, i) => fetch(u, i) as any);
  const seen = new Map<string, ReturnType<typeof toReport> & {}>();
  for (const topic of topics) {
    let res;
    try {
      res = await fetchFn(HEXBRAIN_URL, {
        method: 'POST',
        // The key goes in the header only — never in the URL or the output.
        headers: { Authorization: `Bearer ${opts.key}`, 'Content-Type': 'application/json', 'User-Agent': 'hunterkit' },
        body: JSON.stringify({ program: opts.program, topic, sort: 'new', limit: opts.limit ?? 25 })
      });
    } catch (err: any) {
      return skip(`${topic}: ${String(err?.message ?? err).slice(0, 160)}`);
    }
    if (!res.ok) {
      const retry = res.headers?.get('retry-after');
      const hint = res.status === 401 ? ' (key missing or revoked)' : res.status === 429 ? ` (rate limit — 200 calls a day${retry ? `; retry in ${retry}s` : ''})` : '';
      return skip(`${topic}: HTTP ${res.status}${hint}`);
    }
    let body: any;
    try { body = await res.json(); } catch { return skip(`${topic}: response was not JSON`); }
    const list = reportsIn(body);
    if (!list) return skip(`${topic}: unexpected response (no list of reports)`);
    for (const raw of list) {
      const r = toReport(raw);
      if (r && !seen.has(r.id)) seen.set(r.id, r);
    }
  }
  const matches = labelDisclosed(findingWords(f), [...seen.values()]);
  const similar = matches.filter((m) => m.label === 'similar').length;
  const note = !matches.length
    ? `no disclosed ${topics.join(' / ')} reports on ${opts.program} — only public reports are searched; it does not rule out private or undisclosed ones`
    : similar
      ? `${similar} disclosed report(s) on ${opts.program} in this class name this feature — read them before reporting`
      : `${matches.length} disclosed report(s) on ${opts.program} in this class, none naming this feature`;
  return { ...base, status: 'checked', total: matches.length, matches, note };
}

export function formatDisclosed(r: DisclosedResult, clean: (s: string, max?: number) => string = (s) => s): string[] {
  const out = [`  disclosed: ${clean(r.note, 300)} (${r.status}, ${r.checkedAt.slice(0, 10)}${r.topics.length ? `; ${r.topics.join(' + ')}` : ''})`];
  for (const m of r.matches.slice(0, 5)) {
    out.push(`            ${m.label === 'similar' ? 'SIMILAR' : 'same class'}: #${m.id} ${clean(m.title, 100)}${m.bounty ? ` ($${m.bounty})` : ''}${m.shared.length ? `  [shares: ${m.shared.join(', ')}]` : ''}`);
    out.push(`              ${clean(m.url, 120)}`);
  }
  if (r.matches.length > 5) out.push(`            … ${r.matches.length - 5} more`);
  return out;
}
