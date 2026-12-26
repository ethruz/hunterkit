import crypto from 'crypto';
import fs from 'fs/promises';
import path from 'path';
import type { Flow, ReviewReport } from './FileReviewer';
import { AdvisoryResult, formatAdvisories } from './AdvisoryCheck';
import { formatReach, Reach } from './CallerTrace';
import { formatSiblings, isStrongSiblingSignal, SiblingResult } from './SiblingGuards';
import { DisclosedResult, formatDisclosed } from './DisclosedReports';

/**
 * Findings pipeline: every grounded GAP that /audit reports is kept as findings/<id>.json and moves
 * through statuses by hand. The model only produced the lead; every status change is a human
 * decision, and code decides which changes are allowed.
 *
 *   lead → triaged → confirmed → reported
 *     ↘        ↘          ↘          ↘
 *                 rejected  (→ lead to reopen)
 *
 * Only HunterKit's own findings folder is written — never the audited project. Ids are hex hashes,
 * so a file name never comes from model or target text.
 */

export type FindingStatus = 'lead' | 'triaged' | 'confirmed' | 'reported' | 'rejected';
export const STATUSES: FindingStatus[] = ['lead', 'triaged', 'confirmed', 'reported', 'rejected'];

/** Allowed moves. Anything else is refused. */
const TRANSITIONS: Record<FindingStatus, FindingStatus[]> = {
  lead: ['triaged', 'rejected'],
  triaged: ['confirmed', 'rejected', 'lead'],
  confirmed: ['reported', 'rejected'],
  reported: ['rejected'], // e.g. closed as duplicate / N/A
  rejected: ['lead'] // reopen
};

/** Moves that must say why: what proved it, or why it is wrong. */
const NOTE_REQUIRED = new Set<FindingStatus>(['confirmed', 'rejected']);

export interface Finding {
  schema: 1;
  id: string;
  status: FindingStatus;
  /** Real path of the audited project root. */
  root: string;
  /** Path relative to root. */
  file: string;
  line: number;
  code: string;
  input: string;
  sink: string;
  checks: string[];
  reason: string;
  /** From the second pass, if it ran. 'disputed' GAPs are kept too — the second pass can be wrong. */
  verification?: Flow['verification'];
  verifyNote?: string;
  model?: string;
  /** False when a fallback model produced it. */
  trusted: boolean;
  /** Static call-chain search from the flagged function outward (code, not model). Refreshed every audit. */
  reach?: Reach;
  /** Other checks for the same kind of input elsewhere in the project that this file does not use. */
  siblings?: SiblingResult;
  /**
   * Why it is a lead in the latest audit. 'model': the model reported a GAP. 'sibling-check': the
   * model said HOLDS, but code found the file skips a shared check the project uses elsewhere.
   */
  origin?: 'model' | 'sibling-check' | 'authz' | 'route-siblings';
  /** Authorization leads (/authz, /siblings): the route the lead is about. */
  route?: { method: string; path: string };
  /** /authz: the code-decided verdict when it was saved (NO_AUTH / NO_OWNERSHIP_CHECK). */
  verdict?: string;
  /** Published GitHub advisories compared with this finding (/advisories). Kept across audits. */
  advisories?: AdvisoryResult;
  /** Publicly disclosed HackerOne reports on the program, same class (/advisories --program, via HexBrain). */
  disclosed?: DisclosedResult;
  firstSeen: string;
  lastSeen: string;
  /** Audits that reported it. */
  seen: number;
  history: { at: string; from: FindingStatus | null; to: FindingStatus; note?: string }[];
}

export interface SaveSummary {
  created: Finding[];
  /** Already known: line/reason/verification refreshed, status untouched. */
  updated: Finding[];
  /** Saving failed for these (disk error, unreadable existing file). Never silently dropped. */
  failed: { file: string; line: number; error: string }[];
  /** Open findings for routes reviewed again this run that were NOT flagged this time (status untouched). */
  cleared?: Finding[];
}

/**
 * An authorization lead from /authz or /siblings, in the shape the store saves. `key` makes the id:
 * stable across runs for the same route and reason, whatever line the handler moves to.
 */
export interface RouteLead {
  origin: 'authz' | 'route-siblings';
  file: string;
  line: number;
  route: { method: string; path: string };
  key: string;
  input: string;
  sink: string;
  checks: string[];
  reason: string;
  verdict?: string;
  model?: string;
  trusted: boolean;
}

const ID_RE = /^[a-f0-9]{12}$/;

/** Stable across audits: project + file + the flagged code (whitespace-insensitive). Line numbers shift; code rarely does. */
export function findingId(root: string, file: string, code: string): string {
  const norm = code.replace(/\s+/g, ' ').trim();
  return crypto.createHash('sha256').update(`${root}\0${file}\0${norm}`).digest('hex').slice(0, 12);
}

/** Flows worth keeping: grounded GAPs, plus GAPs a second pass disputed (now UNCLEAR). */
export function isLead(f: Flow): boolean {
  return f.grounded && (f.status === 'GAP' || f.verification === 'disputed');
}

/** Default: <hunterkit>/findings (git-ignored), or HUNTERKIT_FINDINGS_DIR. */
export function defaultFindingsDir(env: NodeJS.ProcessEnv = process.env): string {
  const fromEnv = (env.HUNTERKIT_FINDINGS_DIR ?? '').trim();
  return fromEnv ? path.resolve(fromEnv) : path.resolve(__dirname, '..', '..', 'findings');
}

export class FindingsStore {
  constructor(
    private readonly dir: string,
    private readonly now: () => Date = () => new Date()
  ) {}

  private fileFor(id: string): string {
    if (!ID_RE.test(id)) throw new Error(`Not a finding id: ${JSON.stringify(id)} (12 hex characters)`);
    return path.join(this.dir, `${id}.json`);
  }

  private async ensureDir(): Promise<void> {
    await fs.mkdir(this.dir, { recursive: true, mode: 0o700 });
  }

  /** Atomic: temp file + rename, owner-only permissions. */
  private async write(f: Finding): Promise<void> {
    await this.ensureDir();
    const target = this.fileFor(f.id);
    const tmp = path.join(this.dir, `.${f.id}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`);
    try {
      await fs.writeFile(tmp, JSON.stringify(f, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
      await fs.rename(tmp, target);
    } catch (err) {
      await fs.rm(tmp, { force: true });
      throw err;
    }
  }

  /** null if there is no such finding. Throws on a bad id or a corrupt file (never treated as absent). */
  async get(id: string): Promise<Finding | null> {
    let raw: string;
    try {
      raw = await fs.readFile(this.fileFor(id), 'utf-8');
    } catch (err: any) {
      if (err?.code === 'ENOENT') return null;
      throw err;
    }
    const f = JSON.parse(raw) as Finding;
    if (f?.schema !== 1 || f.id !== id || !STATUSES.includes(f.status)) throw new Error(`findings/${id}.json is not a valid finding`);
    return f;
  }

  /** Accepts a unique id prefix (≥ 4 chars), like git. */
  async resolve(idOrPrefix: string): Promise<string> {
    const p = idOrPrefix.trim().toLowerCase();
    if (!/^[a-f0-9]{4,12}$/.test(p)) throw new Error(`Not a finding id: ${JSON.stringify(idOrPrefix)}`);
    const ids = (await this.ids()).filter((id) => id.startsWith(p));
    if (ids.length === 1) return ids[0]!;
    throw new Error(ids.length ? `Ambiguous id ${p}: ${ids.join(', ')}` : `No finding ${p}`);
  }

  private async ids(): Promise<string[]> {
    try {
      return (await fs.readdir(this.dir)).filter((n) => n.endsWith('.json')).map((n) => n.slice(0, -5)).filter((id) => ID_RE.test(id)).sort();
    } catch (err: any) {
      if (err?.code === 'ENOENT') return [];
      throw err;
    }
  }

  /** Every finding, newest activity first. Unreadable files are reported, not hidden. */
  async list(status?: FindingStatus): Promise<{ findings: Finding[]; unreadable: string[] }> {
    const findings: Finding[] = [];
    const unreadable: string[] = [];
    for (const id of await this.ids()) {
      try {
        const f = await this.get(id);
        if (f && (!status || f.status === status)) findings.push(f);
      } catch {
        unreadable.push(id);
      }
    }
    findings.sort((a, b) => b.lastSeen.localeCompare(a.lastSeen) || a.id.localeCompare(b.id));
    return { findings, unreadable };
  }

  /** Saves the leads of one audit. root must be the real path the reviewer used. */
  async saveReport(
    root: string,
    report: ReviewReport,
    opts: {
      trace?: (file: string, line: number) => Promise<Reach>;
      siblings?: (file: string, flowText: string) => Promise<SiblingResult>;
      /** Also run the sibling check on HOLDS flows, and keep the ones with a strong signal as leads. */
      siblingsOnHolds?: boolean;
    } = {}
  ): Promise<SaveSummary> {
    const summary: SaveSummary = { created: [], updated: [], failed: [] };
    const at = this.now().toISOString();
    const seenThisAudit = new Set<string>();
    for (const fr of report.files) {
      // Model leads first, then HOLDS flows the sibling check may raise (code-only, no extra requests).
      const candidates = [
        ...fr.flows.filter(isLead).map((flow) => ({ flow, origin: 'model' as const })),
        ...(opts.siblings && opts.siblingsOnHolds
          ? fr.flows.filter((f) => f.grounded && f.status === 'HOLDS').map((flow) => ({ flow, origin: 'sibling-check' as const }))
          : [])
      ];
      for (const { flow, origin } of candidates) {
        const id = findingId(root, fr.file, flow.code);
        if (seenThisAudit.has(id)) continue; // two chunks, same line
        let siblings: SiblingResult | undefined;
        if (opts.siblings) {
          try {
            siblings = await opts.siblings(fr.file, [flow.code, flow.sink, flow.reason, ...flow.checks].join('\n'));
          } catch (err: any) {
            siblings = { topics: [], localGuards: [], siblings: [], note: `sibling-guard search failed: ${String(err?.message ?? err).slice(0, 160)}` };
          }
        }
        // A HOLDS flow becomes a lead only on a strong sibling signal; otherwise it is not saved.
        if (origin === 'sibling-check' && !isStrongSiblingSignal(siblings)) continue;
        seenThisAudit.add(id);
        const fresh = {
          line: flow.line, code: flow.code, input: flow.input, sink: flow.sink, checks: flow.checks, reason: flow.reason,
          ...(flow.verification ? { verification: flow.verification } : {}),
          ...(flow.verifyNote ? { verifyNote: flow.verifyNote } : {}),
          ...(fr.model ? { model: fr.model } : {}),
          trusted: fr.trusted,
          origin
        };
        let reach: Reach | undefined;
        if (opts.trace) {
          try {
            reach = await opts.trace(fr.file, flow.line);
          } catch (err: any) {
            reach = { status: 'unknown', function: null, chains: [], truncated: false, scanned: 0, note: `caller trace failed: ${String(err?.message ?? err).slice(0, 160)}` };
          }
        }
        try {
          const old = await this.get(id);
          if (old) {
            const { verification: _v, verifyNote: _n, model: _m, reach: _r, siblings: _s, ...keep } = old;
            // No trace this time (HUNTERKIT_TRACE=0): keep the last one rather than lose it.
            const keptReach = reach ?? old.reach;
            const keptSiblings = siblings ?? old.siblings;
            const f: Finding = {
              ...keep, ...fresh, ...(keptReach ? { reach: keptReach } : {}), ...(keptSiblings ? { siblings: keptSiblings } : {}),
              lastSeen: at, seen: old.seen + 1
            };
            await this.write(f);
            summary.updated.push(f);
          } else {
            const f: Finding = {
              schema: 1, id, status: 'lead', root, file: fr.file, ...fresh, ...(reach ? { reach } : {}), ...(siblings ? { siblings } : {}),
              firstSeen: at, lastSeen: at, seen: 1,
              history: [{ at, from: null, to: 'lead', note: origin === 'model' ? 'reported by /audit' : 'raised by the sibling check (model said HOLDS)' }]
            };
            await this.write(f);
            summary.created.push(f);
          }
        } catch (err: any) {
          summary.failed.push({ file: fr.file, line: flow.line, error: String(err?.message ?? err) });
        }
      }
    }
    return summary;
  }

  /**
   * Save authorization leads (/authz NO_AUTH / NO_OWNERSHIP_CHECK, /siblings gaps). Same rules as
   * /audit: new → lead; seen before → refreshed, status and history kept; a disk error is reported per
   * lead. `reviewedKeys` are the keys of every route this run looked at: an open finding among them that
   * was not flagged again is listed as cleared — reported, never moved (a human decides).
   */
  async saveRouteLeads(root: string, leads: RouteLead[], reviewedKeys: string[] = []): Promise<SaveSummary> {
    const summary: SaveSummary = { created: [], updated: [], failed: [], cleared: [] };
    const at = this.now().toISOString();
    const flagged = new Set<string>();
    for (const l of leads) {
      const id = findingId(root, l.file, l.key);
      if (flagged.has(id)) continue;
      flagged.add(id);
      const fresh = {
        line: l.line, code: l.key, input: l.input, sink: l.sink, checks: l.checks, reason: l.reason,
        route: l.route, ...(l.verdict ? { verdict: l.verdict } : {}), ...(l.model ? { model: l.model } : {}),
        trusted: l.trusted, origin: l.origin
      };
      try {
        const old = await this.get(id);
        if (old) {
          const { verdict: _v, model: _m, ...keep } = old;
          const f: Finding = { ...keep, ...fresh, lastSeen: at, seen: old.seen + 1 };
          await this.write(f);
          summary.updated.push(f);
        } else {
          const f: Finding = {
            schema: 1, id, status: 'lead', root, file: l.file, ...fresh,
            firstSeen: at, lastSeen: at, seen: 1,
            history: [{ at, from: null, to: 'lead', note: l.origin === 'authz' ? `reported by /authz (${l.verdict ?? 'lead'})` : 'reported by /siblings (skips a check its siblings make)' }]
          };
          await this.write(f);
          summary.created.push(f);
        }
      } catch (err: any) {
        summary.failed.push({ file: l.file, line: l.line, error: String(err?.message ?? err) });
      }
    }
    for (const k of reviewedKeys) {
      const [file, key] = k.split('\0') as [string, string];
      const id = findingId(root, file, key);
      if (flagged.has(id)) continue;
      try {
        const old = await this.get(id);
        if (old && (old.status === 'lead' || old.status === 'triaged')) summary.cleared!.push(old);
      } catch { /* an unreadable file is listed by /findings */ }
    }
    return summary;
  }

  /**
   * Writes report-drafter input next to the findings: <id>.draft-input.json (owner-only, atomic).
   * The name never matches a finding id, so it is not listed as a finding. Returns the path.
   */
  async writeDraftInput(idOrPrefix: string, input: unknown): Promise<string> {
    const id = await this.resolve(idOrPrefix);
    await this.ensureDir();
    const target = path.join(this.dir, `${id}.draft-input.json`);
    const tmp = path.join(this.dir, `.${id}.draft.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`);
    try {
      await fs.writeFile(tmp, JSON.stringify(input, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
      await fs.rename(tmp, target);
    } catch (err) {
      await fs.rm(tmp, { force: true });
      throw err;
    }
    return target;
  }

  /** Stores an advisory comparison. Status is untouched: that stays a human decision. */
  async setDisclosed(idOrPrefix: string, r: DisclosedResult): Promise<Finding> {
    const id = await this.resolve(idOrPrefix);
    const f = await this.get(id);
    if (!f) throw new Error(`No finding ${id}`);
    const next: Finding = { ...f, disclosed: r };
    await this.write(next);
    return next;
  }

  async setAdvisories(idOrPrefix: string, r: AdvisoryResult): Promise<Finding> {
    const id = await this.resolve(idOrPrefix);
    const f = await this.get(id);
    if (!f) throw new Error(`No finding ${id}`);
    const next: Finding = { ...f, advisories: r };
    await this.write(next);
    return next;
  }

  /** A human decision. Code checks the move is allowed and that confirm/reject say why. */
  async setStatus(idOrPrefix: string, to: FindingStatus, note?: string): Promise<Finding> {
    if (!STATUSES.includes(to)) throw new Error(`Unknown status ${JSON.stringify(to)}. Use one of: ${STATUSES.join(', ')}`);
    const id = await this.resolve(idOrPrefix);
    const f = await this.get(id);
    if (!f) throw new Error(`No finding ${id}`);
    if (f.status === to) throw new Error(`${id} is already ${to}`);
    if (!TRANSITIONS[f.status].includes(to)) {
      throw new Error(`${id}: ${f.status} → ${to} is not allowed. From ${f.status} you can go to: ${TRANSITIONS[f.status].join(', ')}`);
    }
    const why = (note ?? '').trim();
    if (NOTE_REQUIRED.has(to) && !why) {
      throw new Error(to === 'confirmed'
        ? `Confirming needs a note saying what proved it (e.g. "PoC in VM: request reached ::1").`
        : `Rejecting needs a note saying why (e.g. "input is server config, not attacker-controlled").`);
    }
    const next: Finding = { ...f, status: to, history: [...f.history, { at: this.now().toISOString(), from: f.status, to, ...(why ? { note: why } : {}) }] };
    await this.write(next);
    return next;
  }
}

/** Model and target text goes to a terminal: no control characters, bounded length. */
export function clean(s: string, max = 160): string {
  // eslint-disable-next-line no-control-regex
  const t = String(s ?? '').replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}

export function formatSaveSummary(s: SaveSummary, dir: string): string {
  const out: string[] = [];
  if (!s.created.length && !s.updated.length && !s.failed.length && !s.cleared?.length) return `Findings: no GAPs to save.`;
  out.push(`Findings (${dir}): ${s.created.length} new lead(s), ${s.updated.length} seen before.`);
  const reach = (f: Finding) =>
    (f.reach ? `  reach: ${f.reach.status}${f.reach.status === 'entry' ? ' ←' : ''}` : '') +
    (f.siblings?.siblings.length ? `  ⚑ other check: ${clean(f.siblings.siblings[0]!.file, 60)}` : '');
  const from = (f: Finding) => (f.origin === 'sibling-check' ? '  [code check — model said HOLDS]'
    : f.origin === 'authz' ? `  [/authz ${f.verdict ?? ''}]` : f.origin === 'route-siblings' ? '  [/siblings]' : '');
  const where = (f: Finding) => (f.route ? `${f.route.method} ${clean(f.route.path, 60)}  ` : '') + `${clean(f.file, 80)}:${f.line}`;
  for (const f of s.created) out.push(`  + ${f.id}  ${where(f)}${from(f)}${reach(f)}`);
  for (const f of s.updated) out.push(`  = ${f.id}  ${where(f)}  [${f.status}, seen ${f.seen}×]${from(f)}${reach(f)}`);
  for (const f of s.cleared ?? []) out.push(`  ~ ${f.id}  ${where(f)}  [${f.status}] — not flagged this run; status unchanged (models vary: check before rejecting)`);
  for (const x of s.failed) out.push(`  ✖ NOT SAVED ${clean(x.file, 80)}:${x.line} — ${clean(x.error)}`);
  out.push('  /findings to list, /finding <id> to show, /finding <id> <status> <note> to move it.');
  return out.join('\n');
}

export function formatList(findings: Finding[], unreadable: string[]): string {
  const out: string[] = [];
  if (!findings.length) out.push('No findings.');
  for (const f of findings) {
    const flags = [f.origin === 'sibling-check' ? 'code check, model said HOLDS' : f.origin === 'authz' ? `/authz ${f.verdict ?? ''}`.trim() : f.origin === 'route-siblings' ? '/siblings' : f.verification === 'confirmed' ? 'second look agreed' : f.verification ?? 'unchecked', ...(f.reach ? [`reach ${f.reach.status}`] : []), ...(f.siblings?.siblings.length ? ['⚑ other check exists'] : []),
      ...(f.advisories?.matches.some((m) => m.label === 'likely-duplicate') ? ['⚠ likely duplicate'] : f.advisories?.matches.some((m) => m.label === 'possible-incomplete-fix') ? ['⚠ possible incomplete fix'] : []),
      ...(f.disclosed?.matches.some((m) => m.label === 'similar') ? ['⚠ similar disclosed report'] : []), ...(f.trusted ? [] : ['fallback model'])].join(', ');
    out.push(`${f.id}  ${f.status.padEnd(9)} ${f.route ? `${f.route.method} ${clean(f.route.path, 50)}  ` : ''}${clean(`${f.file}:${f.line}`, 70)}  (${flags}; seen ${f.seen}×)`);
    out.push(`              ${clean(f.reason, 110)}`);
  }
  if (unreadable.length) out.push(`⚠ Unreadable finding files (not shown): ${unreadable.join(', ')}`);
  return out.join('\n');
}

export function formatFinding(f: Finding): string {
  const out = [
    `${f.id}  [${f.status}]  ${clean(f.file, 120)}:${f.line}`,
    `  project : ${clean(f.root, 200)}`,
    ...(f.route ? [`  route   : ${f.route.method} ${clean(f.route.path, 200)}`] : []),
    ...(f.origin === 'authz' ? [`  origin  : /authz — ${f.verdict ?? 'lead'} (model-judged, code-decided; verdicts can change between runs)`] : []),
    ...(f.origin === 'route-siblings' ? ['  origin  : /siblings — skips a check most routes on the same resource make (names, not proof)'] : []),
    `  code    : ${clean(f.code, 200)}`,
    `  input   : ${clean(f.input, 200)}`,
    `  sink    : ${clean(f.sink, 200)}`,
    `  checks  : ${f.checks.length ? f.checks.map((c) => clean(c, 120)).join('; ') : '(none)'}`,
    ...(f.origin === 'sibling-check'
      ? ['  origin  : sibling check — the model judged this flow HOLDS; it is listed because the file skips a shared check the project uses elsewhere']
      : []),
    `  why     : ${clean(f.reason, 400)}`,
    ...(f.origin === 'authz' || f.origin === 'route-siblings' ? [] : [`  2nd     : ${f.verification ?? 'not run'}${f.verifyNote ? ` — ${clean(f.verifyNote, 300)}` : ''}`]),
    `  model   : ${clean(f.model ?? 'unknown', 80)}${f.trusted ? '' : '  [fallback model — UNVERIFIED]'}`,
    ...(f.route ? [] : f.reach ? formatReach(f.reach, clean) : ['  reach   : not traced']),
    ...(f.route ? [] : f.siblings ? formatSiblings(f.siblings, clean) : ['  siblings: not searched']),
    ...(f.advisories ? formatAdvisories(f.advisories, clean) : [`  advisories: not checked — /advisories ${f.id.slice(0, 6)}`]),
    ...(f.disclosed ? formatDisclosed(f.disclosed, clean) : []),
    `  seen    : ${f.seen}× (first ${f.firstSeen}, last ${f.lastSeen})`,
    '  history :'
  ];
  for (const h of f.history) out.push(`    ${h.at}  ${h.from ?? '—'} → ${h.to}${h.note ? `: ${clean(h.note, 200)}` : ''}`);
  if (f.status === 'lead' || f.status === 'triaged') out.push('  A lead is not a proven bug. Confirm only with evidence.');
  return out.join('\n');
}
