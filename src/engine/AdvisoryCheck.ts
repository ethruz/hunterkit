import { execFile } from 'child_process';
import path from 'path';
import type { GuardTopic } from './SiblingGuards';

/**
 * "Has this already been reported?" — before you write a report, compare a finding with the
 * published GitHub advisories for the same project.
 *
 * The model plays no part: code fetches the advisories and decides the label.
 *   likely-duplicate         same kind of bug, same place, and your version is in the affected range
 *   possible-incomplete-fix  same kind of bug, same place, but your version already has the fix
 *                            (worth a close look: the fix may not cover every case)
 *   related                  same kind of bug in the same project, place not mentioned
 * A failed lookup is "not checked", never "no advisories".
 */

export interface Advisory {
  ghsa: string;
  cve?: string;
  summary: string;
  description: string;
  severity: string;
  cwes: string[];
  url: string;
  /** For the matching package, if the advisory lists one. */
  vulnerableRange?: string;
  patched?: string;
}

export type AdvisoryLabel = 'likely-duplicate' | 'possible-incomplete-fix' | 'related';

export interface AdvisoryMatch {
  ghsa: string;
  cve?: string;
  summary: string;
  severity: string;
  url: string;
  label: AdvisoryLabel;
  /** Why code chose the label: which signals matched. */
  why: string[];
  versionNote?: string;
}

export interface AdvisoryResult {
  status: 'checked' | 'not-checked';
  /** What was queried, so "nothing found" can be judged. */
  sources: string[];
  /** Advisories looked at (after removing withdrawn ones). */
  total: number;
  matches: AdvisoryMatch[];
  note: string;
  checkedAt: string;
}

/** Bug kinds compared with advisories: the data-flow topics, plus access control for /authz and /siblings findings. */
export type AdvisoryTopic = GuardTopic | 'access';

export interface FindingLike {
  file: string;
  code: string;
  sink: string;
  reason: string;
  /** Function containing the flagged line (from caller tracing), if known. */
  fn?: string | null;
  /** Functions on the call chain (from caller tracing): their names describe the feature area. */
  callers?: string[];
  topics: AdvisoryTopic[];
}

export const TOPIC_CWES: Record<AdvisoryTopic, string[]> = {
  ssrf: ['CWE-918'],
  path: ['CWE-22', 'CWE-23', 'CWE-36', 'CWE-73'],
  redirect: ['CWE-601'],
  html: ['CWE-79', 'CWE-80'],
  command: ['CWE-77', 'CWE-78', 'CWE-88'],
  sql: ['CWE-89', 'CWE-943'],
  access: ['CWE-639', 'CWE-284', 'CWE-285', 'CWE-862', 'CWE-863', 'CWE-266', 'CWE-269']
};
const TOPIC_WORDS: Record<AdvisoryTopic, RegExp> = {
  ssrf: /\bssrf\b|server-side request forgery|internal (network|address|service)|private (ip|address|network)|loopback|metadata/i,
  path: /path traversal|directory traversal|\.\.\/|arbitrary file (read|write)/i,
  redirect: /open redirect/i,
  html: /cross-site scripting|\bxss\b/i,
  command: /command injection|argument injection|remote code execution|\brce\b/i,
  sql: /sql injection|nosql injection/i,
  access: /\bidor\b|insecure direct object|broken (object level )?(access control|authori[sz]ation)|missing authori[sz]ation|access control|privilege escalation|unauthori[sz]ed (access|users?)/i
};

/** x.y.z compare; non-numeric parts (pre-releases) are ignored. */
export function cmpVersion(a: string, b: string): number {
  const p = (v: string) => v.trim().replace(/^v/, '').split(/[.+-]/).slice(0, 3).map((n) => Number.parseInt(n, 10) || 0);
  const [x, y] = [p(a), p(b)];
  for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) < (y[i] ?? 0) ? -1 : 1;
  return 0;
}

/** GitHub ranges look like "< 2.5.80", ">= 1.0.0, < 1.2.3", "<= 2.0". null = could not tell. */
export function inRange(version: string, range: string): boolean | null {
  const parts = range.split(',').map((s) => s.trim()).filter(Boolean);
  if (!parts.length) return null;
  for (const part of parts) {
    const m = part.match(/^(<=|>=|<|>|=)?\s*v?(\d+(?:\.\d+){0,2}[\w.+-]*)$/);
    if (!m) return null;
    const c = cmpVersion(version, m[2]!);
    const op = m[1] ?? '=';
    const ok = op === '<' ? c < 0 : op === '<=' ? c <= 0 : op === '>' ? c > 0 : op === '>=' ? c >= 0 : c === 0;
    if (!ok) return false;
  }
  return true;
}

// Too generic to say "same feature": nearly every project has them.
const GENERIC = new Set(['index', 'utils', 'util', 'helper', 'helpers', 'common', 'shared', 'server', 'client', 'handler', 'handlers',
  'routes', 'route', 'router', 'service', 'services', 'request', 'response', 'fetch', 'query', 'value', 'input', 'string', 'config',
  'execute', 'process', 'handle', 'create', 'update', 'delete', 'source', 'module', 'translator', 'concerns', 'api', 'base64', 'async']);

/** Words naming the feature area: from the file name, the function and its callers (camelCase/kebab split). */
export function areaWords(f: Pick<FindingLike, 'file' | 'fn' | 'callers'>): string[] {
  const names = [f.file ? path.basename(f.file).replace(/\.[^.]+$/, '') : '', f.fn ?? '', ...(f.callers ?? [])];
  const words = names.flatMap((n) => n.replace(/([a-z0-9])([A-Z])/g, '$1 $2').split(/[^A-Za-z0-9]+/)).map((w) => w.toLowerCase());
  return [...new Set(words.filter((w) => w.length >= 5 && !GENERIC.has(w)).map((w) => w.replace(/s$/, '')))];
}

function identifiers(code: string): string[] {
  const skip = new Set(['await', 'const', 'return', 'function', 'signal', 'redirect', 'manual', 'async', 'string', 'require', 'import', 'export', 'default', 'response', 'request', 'fetch']);
  return [...new Set(code.match(/[A-Za-z_$][\w$]{5,}/g) ?? [])].filter((w) => !skip.has(w));
}

/** Pure: code decides the label for each advisory. */
export function matchAdvisories(f: FindingLike, advisories: Advisory[], projectVersion?: string): AdvisoryMatch[] {
  const base = path.basename(f.file);
  const stem = base.replace(/\.[^.]+$/, '');
  // Feature words from the file and the flagged function are strong; words from callers further up
  // the chain ("remote" from prefetchRemoteImageSet) only count when two of them match.
  const own = areaWords({ file: f.file, fn: f.fn ?? null });
  const fromCallers = areaWords({ file: '', fn: null, callers: f.callers ?? [] }).filter((w) => !own.includes(w));
  const inTitle = (w: string, title: string) => new RegExp(`\\b${w}(s|es)?\\b`, 'i').test(title);
  const scored: (AdvisoryMatch & { score: number })[] = [];
  for (const a of advisories) {
    const text = `${a.summary}\n${a.description}`;
    const why: string[] = [];
    const cweHit = f.topics.some((t) => TOPIC_CWES[t].some((c) => a.cwes.includes(c)));
    // Words only decide the kind of bug when the advisory gives no CWE at all. Listed CWEs that
    // don't match mean a different kind of bug, even if the text says "internal" or "loopback".
    const wordHit = !a.cwes.length && f.topics.some((t) => TOPIC_WORDS[t].test(text));
    if (!cweHit && !wordHit) continue;
    let score = cweHit ? 2 : 1;
    why.push(cweHit ? `same weakness (${a.cwes.filter((c) => f.topics.some((t) => TOPIC_CWES[t].includes(c))).join(', ')})` : 'same kind of bug (by description; no CWE listed)');

    // Strong place signals: the advisory names the file or the function, or its title names the feature.
    const place: string[] = [];
    if (text.toLowerCase().includes(f.file.toLowerCase())) place.push(`names ${f.file}`);
    else if (new RegExp(`\\b${stem.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\.(m|c)?[jt]sx?\\b`, 'i').test(text)) place.push(`names ${base}`);
    if (f.fn && new RegExp(`\\b${f.fn.replace(/\$/g, '\\$')}\\b`).test(text)) place.push(`names ${f.fn}()`);
    score += place.length * 3;
    if (!place.length) {
      const ownHits = own.filter((w) => inTitle(w, a.summary));
      const callerHits = fromCallers.filter((w) => inTitle(w, a.summary));
      if (ownHits.length || callerHits.length >= 2) {
        place.push(`same area (title mentions ${[...ownHits, ...callerHits].join(', ')})`);
        score += 2;
      }
    }
    why.push(...place);
    // Weak: a variable name from the flagged line appears in the text. Shown, never enough on its own.
    const ids = identifiers(f.code).filter((id) => new RegExp(`\\b${id.replace(/\$/g, '\\$')}\\b`).test(text)).slice(0, 2);
    if (ids.length) { why.push(`mentions ${ids.join(', ')} (weak)`); score += 0.5; }

    let label: AdvisoryLabel = 'related';
    let versionNote: string | undefined;
    if (place.length) {
      const affected = projectVersion && a.vulnerableRange ? inRange(projectVersion, a.vulnerableRange) : null;
      if (affected === true) {
        label = 'likely-duplicate';
        versionNote = `your version ${projectVersion} is in the affected range (${a.vulnerableRange})`;
      } else if (affected === false) {
        label = 'possible-incomplete-fix';
        versionNote = `your version ${projectVersion} is outside the affected range (${a.vulnerableRange}${a.patched ? `; patched ${a.patched}` : ''}) — flagged again after the fix`;
      } else {
        label = 'likely-duplicate';
        versionNote = projectVersion ? `could not compare version ${projectVersion} with "${a.vulnerableRange ?? 'no range given'}"` : 'project version unknown — check the affected range by hand';
      }
    }
    scored.push({ ghsa: a.ghsa, ...(a.cve ? { cve: a.cve } : {}), summary: a.summary, severity: a.severity, url: a.url, label, why, ...(versionNote ? { versionNote } : {}), score });
  }
  const order: Record<AdvisoryLabel, number> = { 'likely-duplicate': 0, 'possible-incomplete-fix': 1, related: 2 };
  // Label first, then the strongest evidence, then id (stable).
  return scored
    .sort((x, y) => order[x.label] - order[y.label] || y.score - x.score || x.ghsa.localeCompare(y.ghsa))
    .map(({ score: _s, ...m }) => m);
}

/** Only owner/repo is kept from a git remote — credentials or tokens in the URL are dropped. */
export function githubRepoFromRemote(url: string): string | null {
  const m = url.trim().match(/github\.com[:/]+([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/);
  return m ? `${m[1]}/${m[2]}` : null;
}

export async function gitRemote(root: string): Promise<string | null> {
  return new Promise((resolve) => {
    execFile('git', ['-C', root, 'remote', 'get-url', 'origin'], { timeout: 5000 }, (err, stdout) => resolve(err ? null : githubRepoFromRemote(String(stdout))));
  });
}

type FetchFn = (url: string, init?: { headers?: Record<string, string> }) => Promise<{ ok: boolean; status: number; json: () => Promise<any> }>;

function toAdvisory(raw: any, pkg?: string): Advisory | null {
  if (!raw || typeof raw.ghsa_id !== 'string' || raw.withdrawn_at) return null;
  const vulns: any[] = Array.isArray(raw.vulnerabilities) ? raw.vulnerabilities : [];
  const v = vulns.find((x) => x?.package?.name === pkg) ?? vulns[0];
  const cwes = [
    ...(Array.isArray(raw.cwes) ? raw.cwes.map((c: any) => c?.cwe_id) : []),
    ...(Array.isArray(raw.cwe_ids) ? raw.cwe_ids : [])
  ].filter((c): c is string => typeof c === 'string');
  return {
    ghsa: raw.ghsa_id,
    ...(typeof raw.cve_id === 'string' ? { cve: raw.cve_id } : {}),
    summary: String(raw.summary ?? ''),
    description: String(raw.description ?? '').slice(0, 20000),
    severity: String(raw.severity ?? 'unknown'),
    cwes: [...new Set(cwes)],
    url: String(raw.html_url ?? `https://github.com/advisories/${raw.ghsa_id}`),
    ...(typeof v?.vulnerable_version_range === 'string' ? { vulnerableRange: v.vulnerable_version_range } : {}),
    ...(v?.patched_versions ? { patched: String(v.patched_versions) } : {})
  };
}

/**
 * Fetches advisories for an npm package and/or a GitHub repo. GITHUB_TOKEN (optional) goes in the
 * Authorization header only. Any source that fails makes the whole result "not-checked" — a partial
 * list must not read as "these are all the advisories".
 */
export async function fetchAdvisories(
  opts: { pkg?: string; repo?: string; token?: string; fetchFn?: FetchFn }
): Promise<{ advisories: Advisory[]; sources: string[]; error?: string }> {
  const fetchFn: FetchFn = opts.fetchFn ?? ((u, i) => fetch(u, i) as any);
  const headers: Record<string, string> = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'hunterkit' };
  if (opts.token) headers.Authorization = `Bearer ${opts.token}`;
  const urls: { label: string; url: string }[] = [];
  if (opts.pkg) {
    if (!/^(@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/i.test(opts.pkg)) return { advisories: [], sources: [], error: `not an npm package name: ${JSON.stringify(opts.pkg)}` };
    urls.push({ label: `npm package ${opts.pkg}`, url: `https://api.github.com/advisories?ecosystem=npm&affects=${encodeURIComponent(opts.pkg)}&per_page=100` });
  }
  if (opts.repo) {
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(opts.repo)) return { advisories: [], sources: [], error: `not an owner/repo: ${JSON.stringify(opts.repo)}` };
    urls.push({ label: `repo ${opts.repo}`, url: `https://api.github.com/repos/${opts.repo}/security-advisories?state=published&per_page=100` });
  }
  if (!urls.length) return { advisories: [], sources: [], error: 'no package name or GitHub repo to look up (pass --pkg or --repo)' };

  const byId = new Map<string, Advisory>();
  for (const { label, url } of urls) {
    let res;
    try {
      res = await fetchFn(url, { headers });
    } catch (err: any) {
      return { advisories: [], sources: urls.map((u) => u.label), error: `${label}: ${String(err?.message ?? err).slice(0, 160)}` };
    }
    if (!res.ok) {
      const hint = res.status === 403 || res.status === 429 ? ' (rate limit? set GITHUB_TOKEN)' : res.status === 404 ? ' (not found)' : '';
      return { advisories: [], sources: urls.map((u) => u.label), error: `${label}: HTTP ${res.status}${hint}` };
    }
    let body: any;
    try {
      body = await res.json();
    } catch {
      return { advisories: [], sources: urls.map((u) => u.label), error: `${label}: response was not JSON` };
    }
    if (!Array.isArray(body)) return { advisories: [], sources: urls.map((u) => u.label), error: `${label}: unexpected response` };
    for (const raw of body) {
      const a = toAdvisory(raw, opts.pkg);
      if (a && !byId.has(a.ghsa)) byId.set(a.ghsa, a);
    }
  }
  return { advisories: [...byId.values()], sources: urls.map((u) => u.label) };
}

export async function checkAdvisories(
  f: FindingLike,
  opts: { pkg?: string; repo?: string; version?: string; token?: string; fetchFn?: FetchFn; now?: () => Date }
): Promise<AdvisoryResult> {
  const checkedAt = (opts.now ?? (() => new Date()))().toISOString();
  const got = await fetchAdvisories(opts);
  if (got.error) {
    return { status: 'not-checked', sources: got.sources, total: 0, matches: [], checkedAt, note: `advisories NOT checked — ${got.error}` };
  }
  if (!f.topics.length) {
    return { status: 'not-checked', sources: got.sources, total: got.advisories.length, matches: [], checkedAt, note: 'could not tell what kind of bug this is — compare by hand' };
  }
  const matches = matchAdvisories(f, got.advisories, opts.version);
  const dup = matches.filter((m) => m.label !== 'related').length;
  const note = !got.advisories.length
    ? `no published advisories in ${got.sources.join(' + ')} — that does not rule out private reports or other programs`
    : !matches.length
      ? `${got.advisories.length} advisory(ies) found, none for this kind of bug`
      : dup
        ? `${dup} advisory(ies) about this kind of bug in the same place — read them before reporting`
        : `${matches.length} advisory(ies) about this kind of bug elsewhere in the project`;
  return { status: 'checked', sources: got.sources, total: got.advisories.length, matches, checkedAt, note };
}

export function formatAdvisories(r: AdvisoryResult, clean: (s: string, max?: number) => string = (s) => s): string[] {
  const out = [`  advisories: ${clean(r.note, 300)} (${r.status}, ${r.checkedAt.slice(0, 10)}; ${r.sources.join(' + ') || 'no source'})`];
  const tag: Record<AdvisoryLabel, string> = { 'likely-duplicate': 'LIKELY DUPLICATE', 'possible-incomplete-fix': 'POSSIBLE INCOMPLETE FIX', related: 'related' };
  for (const m of r.matches.slice(0, 5)) {
    out.push(`            ${tag[m.label]}: ${m.ghsa}${m.cve ? ` / ${m.cve}` : ''} [${clean(m.severity, 10)}] ${clean(m.summary, 100)}`);
    out.push(`              ${clean(m.why.join('; '), 200)}${m.versionNote ? ` — ${clean(m.versionNote, 200)}` : ''}`);
    out.push(`              ${clean(m.url, 120)}`);
  }
  if (r.matches.length > 5) out.push(`            … ${r.matches.length - 5} more`);
  return out;
}

export interface ProjectPackage {
  /** package.json path relative to the project root. */
  at: string;
  name?: string;
  version?: string;
}

/**
 * The package.json that owns a finding's file: the nearest one walking up from the file's folder to the
 * project root (some apps keep it in server/, monorepos in packages/*). `read` must be root-locked;
 * missing or unreadable files are skipped. "private": true is not a reason to skip the name:
 * a private package.json can still name a package that has published advisories.
 */
export async function projectPackage(file: string, read: (rel: string) => Promise<string>): Promise<ProjectPackage | null> {
  const parts = file.split(/[\\/]/).filter((s) => s && s !== '.');
  for (let n = parts.length - 1; n >= 0; n--) {
    const dir = parts.slice(0, n);
    if (dir.includes('node_modules')) continue;
    const at = [...dir, 'package.json'].join('/');
    let pj: any;
    try { pj = JSON.parse(await read(at)); } catch { continue; }
    if (!pj || typeof pj !== 'object') continue;
    return {
      at,
      ...(typeof pj.name === 'string' && pj.name ? { name: pj.name } : {}),
      ...(typeof pj.version === 'string' && pj.version ? { version: pj.version } : {})
    };
  }
  return null;
}
