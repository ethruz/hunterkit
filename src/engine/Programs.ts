import fs from 'fs/promises';
import path from 'path';
import crypto from 'crypto';
import { hostInScope } from './HarMap';

/**
 * A bug-bounty program profile: the scope, the out-of-scope list, the rate limit and the headers the
 * program requires on your traffic. HunterKit's own config (git-ignored), never written into a target.
 *
 * Today `/har --program <name>` uses `scope` to map and warns on any out-of-scope host in the capture.
 * The classifier `classifyHost` is the fail-closed gate the planned two-account replay will enforce
 * before it is allowed to send a single request: only `'in'` hosts, at the stored rate, with the headers.
 * Nothing here sends anything yet.
 */

export interface RateLimit { requests: number; perSeconds: number }

export interface Program {
  name: string;
  /** In-scope host patterns: `api.example.com` or `*.example.com`. */
  scope: string[];
  /** Explicitly out-of-scope hosts — always win over scope. */
  outOfScope: string[];
  rateLimit?: RateLimit;
  /** Headers the program requires on every request (e.g. X-Bounty-Username). Values stored as given. */
  headers: Record<string, string>;
  notes?: string;
  createdAt: string;
  updatedAt: string;
}

const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/i;
const HOST_RE = /^(\*\.)?[a-z0-9.-]+(:\d{1,5})?$/i;

export function isProgramName(s: string): boolean {
  return NAME_RE.test(s);
}

/** A host is 'out' if it matches the out-of-scope list (that always wins), 'in' if it matches scope, else 'unlisted'. */
export function classifyHost(host: string, p: Pick<Program, 'scope' | 'outOfScope'>): 'in' | 'out' | 'unlisted' {
  if (!host) return 'unlisted';
  if (p.outOfScope.length && hostInScope(host, p.outOfScope)) return 'out';
  if (p.scope.length && hostInScope(host, p.scope)) return 'in';
  return 'unlisted';
}

/** "45/60", "45/min", "5/sec", "1/s" → a rate limit, or throws. */
export function parseRate(s: string): RateLimit {
  const m = s.trim().match(/^(\d{1,6})\s*\/\s*(\d{1,6}|s|sec|second|m|min|minute|h|hour)$/i);
  if (!m) throw new Error(`rate looks wrong: "${s}" — use requests/seconds like 45/60, or 45/min, 5/sec`);
  const requests = Number(m[1]);
  const unit = m[2]!.toLowerCase();
  const perSeconds = /^\d+$/.test(unit) ? Number(unit) : /^h/.test(unit) ? 3600 : /^m/.test(unit) ? 60 : 1;
  if (requests < 1 || perSeconds < 1) throw new Error('rate must be positive');
  return { requests, perSeconds };
}

export const formatRate = (r: RateLimit): string => `${r.requests}/${r.perSeconds}s (~${(r.requests / r.perSeconds).toFixed(2)}/s)`;

/** Default: <hunterkit>/programs (git-ignored), or HUNTERKIT_PROGRAMS_DIR. */
export function defaultProgramsDir(env: NodeJS.ProcessEnv = process.env): string {
  const fromEnv = (env.HUNTERKIT_PROGRAMS_DIR ?? '').trim();
  return fromEnv ? path.resolve(fromEnv) : path.resolve(__dirname, '..', '..', 'programs');
}

export class ProgramStore {
  constructor(private readonly dir: string, private readonly now: () => Date = () => new Date()) {}

  private fileFor(name: string): string {
    if (!NAME_RE.test(name)) throw new Error(`Not a program name: ${JSON.stringify(name)} (letters, digits, - and _, up to 48 chars)`);
    return path.join(this.dir, `${name.toLowerCase()}.json`);
  }

  async list(): Promise<Program[]> {
    let names: string[];
    try { names = (await fs.readdir(this.dir)).filter((n) => n.endsWith('.json')).map((n) => n.slice(0, -5)); }
    catch { return []; }
    const out: Program[] = [];
    for (const n of names.filter((n) => NAME_RE.test(n)).sort()) {
      const p = await this.get(n);
      if (p) out.push(p);
    }
    return out;
  }

  async get(name: string): Promise<Program | null> {
    let raw: string;
    try { raw = await fs.readFile(this.fileFor(name), 'utf-8'); }
    catch (err: any) { if (err?.code === 'ENOENT') return null; throw err; }
    const p = JSON.parse(raw) as Program;
    // Tolerate older/partial files: fill the required arrays/objects.
    return { ...p, scope: p.scope ?? [], outOfScope: p.outOfScope ?? [], headers: p.headers ?? {} };
  }

  /** Create or update. Merges onto any existing profile; arrays/headers in `patch` replace, not append. */
  async save(name: string, patch: Partial<Omit<Program, 'name' | 'createdAt' | 'updatedAt'>>): Promise<Program> {
    if (!NAME_RE.test(name)) throw new Error(`Not a program name: ${JSON.stringify(name)}`);
    for (const h of [...(patch.scope ?? []), ...(patch.outOfScope ?? [])]) {
      if (!HOST_RE.test(h)) throw new Error(`"${h}" is not a host (use api.example.com or *.example.com, no https:// or path)`);
    }
    const now = this.now().toISOString();
    const existing = await this.get(name);
    const merged: Program = {
      name: name.toLowerCase(),
      scope: patch.scope ?? existing?.scope ?? [],
      outOfScope: patch.outOfScope ?? existing?.outOfScope ?? [],
      headers: patch.headers ?? existing?.headers ?? {},
      ...(patch.rateLimit ?? existing?.rateLimit ? { rateLimit: patch.rateLimit ?? existing?.rateLimit } : {}),
      ...(patch.notes ?? existing?.notes ? { notes: patch.notes ?? existing?.notes } : {}),
      createdAt: existing?.createdAt ?? now,
      updatedAt: now
    };
    await fs.mkdir(this.dir, { recursive: true, mode: 0o700 });
    const target = this.fileFor(name);
    const tmp = path.join(this.dir, `.${name.toLowerCase()}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`);
    try {
      await fs.writeFile(tmp, JSON.stringify(merged, null, 2) + '\n', { mode: 0o600 });
      await fs.rename(tmp, target);
    } catch (err) { await fs.rm(tmp, { force: true }); throw err; }
    return merged;
  }

  async delete(name: string): Promise<boolean> {
    try { await fs.rm(this.fileFor(name)); return true; }
    catch (err: any) { if (err?.code === 'ENOENT') return false; throw err; }
  }
}

/** Split a command line into words, keeping "quoted values with spaces" (a header value) as one word. */
export function tokenize(s: string): string[] {
  const out: string[] = [];
  let cur = '', q = '', had = false;
  for (const ch of s) {
    if (q) { if (ch === q) q = ''; else cur += ch; had = true; }
    else if (ch === '"' || ch === "'") { q = ch; had = true; }
    else if (/\s/.test(ch)) { if (had) out.push(cur); cur = ''; had = false; }
    else { cur += ch; had = true; }
  }
  if (had) out.push(cur);
  return out;
}

/** Parse `/program add <name> [--scope a,b] [--out c,d] [--rate 45/min] [--header "K: V"]... [--note ...]`. */
export function parseProgramAdd(words: string[]): { name: string; patch: Partial<Program> } {
  const name = words[0];
  if (!name || name.startsWith('--')) throw new Error('Usage: /program add <name> [--scope a,b] [--out c,d] [--rate 45/min] [--header "K: V"]');
  if (!NAME_RE.test(name)) throw new Error(`"${name}" is not a valid program name (letters, digits, - and _)`);
  const patch: Partial<Program> = {};
  const headers: Record<string, string> = {};
  let sawHeader = false;
  const hostList = (v: string) => v.split(',').map((x) => x.trim()).filter(Boolean);
  for (let i = 1; i < words.length; i++) {
    const w = words[i]!;
    const need = (): string => { const v = words[++i]; if (v === undefined || v.startsWith('--')) throw new Error(`${w} needs a value`); return v; };
    if (w === '--scope') patch.scope = hostList(need());
    else if (w === '--out' || w === '--out-of-scope') patch.outOfScope = hostList(need());
    else if (w === '--rate') patch.rateLimit = parseRate(need());
    else if (w === '--header') {
      const h = need(); const c = h.indexOf(':');
      if (c < 1) throw new Error(`--header wants "Name: value", got ${JSON.stringify(h)}`);
      headers[h.slice(0, c).trim()] = h.slice(c + 1).trim();
      sawHeader = true;
    } else if (w === '--note') patch.notes = need();
    else throw new Error(`Unknown option ${w}. Usage: /program add <name> [--scope a,b] [--out c,d] [--rate 45/min] [--header "K: V"] [--note ...]`);
  }
  if (sawHeader) patch.headers = headers;
  return { name, patch };
}

const clean = (s: string, max = 400) => s.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, max);

export function formatProgram(p: Program): string {
  const out = [`${p.name}`];
  out.push(`  scope       : ${p.scope.length ? p.scope.map((h) => clean(h, 80)).join(', ') : '(none — add with --scope)'}`);
  if (p.outOfScope.length) out.push(`  out of scope: ${p.outOfScope.map((h) => clean(h, 80)).join(', ')}`);
  if (p.rateLimit) out.push(`  rate limit  : ${formatRate(p.rateLimit)}`);
  const hk = Object.keys(p.headers);
  if (hk.length) out.push(`  headers     : ${hk.map((k) => `${clean(k, 40)}: ${clean(p.headers[k]!, 60)}`).join('  ·  ')}`);
  if (p.notes) out.push(`  notes       : ${clean(p.notes, 300)}`);
  out.push(`  (stored only — nothing is sent. Scope gates /har now and will gate replay later.)`);
  return out.join('\n');
}

export function formatProgramList(ps: Program[]): string {
  if (!ps.length) return 'No programs yet. Add one: /program add <name> --scope host[,host] [--out host] [--rate 45/min] [--header "K: V"]';
  const out = [`${ps.length} program(s):`];
  for (const p of ps) out.push(`  ${p.name.padEnd(20)} ${p.scope.length} in-scope${p.outOfScope.length ? `, ${p.outOfScope.length} out` : ''}${p.rateLimit ? `, ${formatRate(p.rateLimit)}` : ''}`);
  return out.join('\n');
}
