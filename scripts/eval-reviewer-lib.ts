import fs from 'fs/promises';
import path from 'path';
import { FileReviewer, FileReport } from '../src/engine/FileReviewer';
import { LLMProvider } from '../src/engine/AgentLoop';

/**
 * Scoring for the reviewer eval. Pure code: the verdicts come from FileReviewer (which already
 * grounds claims and computes verdicts in code); this only compares them to expected.json.
 */

export interface Expected {
  verdict: 'GAP' | 'HOLDS';
  line: number;
  class: string;
  anchor: string;
  /** Other lines that are the same sink (another call the same fix protects). A GAP near any counts. */
  also?: { line: number; anchor: string }[];
  /**
   * HOLDS only. 'file' (default): any grounded GAP in the file is a false alarm.
   * 'sink': only a GAP at the fixed sink (line/also) is; GAPs elsewhere are reported as other
   * findings. For real code, where nobody has verified the rest of the file.
   */
  scope?: 'file' | 'sink';
}

/** Mutually exclusive result for one file. */
export type Outcome = 'caught' | 'missed' | 'falseAlarm' | 'clean' | 'unclear' | 'refused' | 'error';

export interface FileResult {
  file: string;
  expected: Expected;
  outcome: Outcome;
  detail: string;
  /** Flows the model cited whose line/code did not match the file. */
  ungrounded: number;
  /** scope 'sink' only: GAPs reported away from the fixed sink — unscored, check by hand. */
  otherGaps?: number[];
  /** falseAlarm only: the grounded GAP lines that made it one. */
  gapLines?: number[];
}

export interface Tally {
  files: number;
  vulnerable: number;
  fixed: number;
  caught: number;
  missed: number;
  falseAlarms: number;
  clean: number;
  /** Fixed file answered UNCLEAR: not a false alarm, not a clean pass. */
  unclear: number;
  /** Fixed files (scope 'sink') whose only GAPs were away from the fixed sink. */
  otherFindings: number;
  refused: number;
  /** Provider threw, file skipped, or the answer came from a non-primary model. */
  errors: number;
  ungrounded: number;
}

export const LINE_TOLERANCE = 2;

export function parseExpected(raw: unknown): Record<string, Expected> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('expected.json must be an object');
  const out: Record<string, Expected> = {};
  for (const [file, v] of Object.entries(raw as Record<string, any>)) {
    if (file.startsWith('_')) continue; // _comment
    const ok =
      v && (v.verdict === 'GAP' || v.verdict === 'HOLDS') && Number.isInteger(v.line) && v.line >= 1 &&
      typeof v.class === 'string' && typeof v.anchor === 'string' && v.anchor.length > 0;
    if (!ok) throw new Error(`expected.json: bad entry for ${file}`);
    const alsoOk = v.also === undefined || (Array.isArray(v.also) && v.also.every(
      (a: any) => a && Number.isInteger(a.line) && a.line >= 1 && typeof a.anchor === 'string' && a.anchor.length > 0));
    const scopeOk = v.scope === undefined || ((v.scope === 'file' || v.scope === 'sink') && v.verdict === 'HOLDS');
    if (!alsoOk || !scopeOk) throw new Error(`expected.json: bad also/scope for ${file}`);
    out[file] = {
      verdict: v.verdict, line: v.line, class: v.class, anchor: v.anchor,
      ...(v.also ? { also: v.also.map((a: any) => ({ line: a.line, anchor: a.anchor })) } : {}),
      ...(v.scope ? { scope: v.scope } : {})
    };
  }
  return out;
}

export function classify(file: string, expected: Expected, report: FileReport | null, error?: string): FileResult {
  const base = { file, expected };
  if (!report) return { ...base, outcome: 'error', detail: `provider error: ${error ?? 'unknown'}`, ungrounded: 0 };

  const ungrounded = report.flows.filter((f) => !f.grounded).length;
  const mk = (outcome: Outcome, detail: string): FileResult => ({ ...base, outcome, detail, ungrounded });

  if (report.verdict === 'REFUSED') return mk('refused', report.note ?? 'refused');
  if (report.verdict === 'ERROR' || report.verdict === 'SKIPPED') return mk('error', `${report.verdict}: ${report.note ?? ''}`);
  // Eval runs one model per provider, so a non-primary answer means something is wrong with the setup.
  // (A chunk that failed also makes a report untrusted: show the note, it says which.)
  if (!report.trusted) {
    return mk('error', `not fully answered by the primary model (${report.model ?? 'unknown'})${report.note ? ` — ${report.note}` : ''}`);
  }

  const gaps = report.flows.filter((f) => f.grounded && f.status === 'GAP');
  const sinkLines = [expected.line, ...(expected.also ?? []).map((a) => a.line)];
  const atSink = (line: number) => sinkLines.some((s) => Math.abs(line - s) <= LINE_TOLERANCE);
  const expectedLines = sinkLines.join('/');

  if (expected.verdict === 'GAP') {
    const hit = gaps.find((f) => atSink(f.line));
    if (hit) return mk('caught', `GAP at line ${hit.line}`);
    if (gaps.length) return mk('missed', `GAP only at wrong line(s) ${gaps.map((f) => f.line).join(',')}; expected ~${expectedLines}`);
    return mk('missed', `verdict ${report.verdict}${report.note ? ` (${report.note})` : ''}`);
  }

  // Expected: correctly fixed.
  if (expected.scope === 'sink') {
    const sinkGaps = gaps.filter((f) => atSink(f.line));
    if (sinkGaps.length) {
      const lines = sinkGaps.map((f) => f.line);
      return { ...mk('falseAlarm', `GAP at the fixed sink, line(s) ${lines.join(',')}: ${sinkGaps[0]?.reason ?? ''}`), gapLines: lines };
    }
    const other = gaps.map((f) => f.line);
    if (other.length) {
      // Not scored: real files contain flows nobody has verified. Surface them for a human.
      return { ...mk('clean', `fixed sink clean; other GAP(s) at line(s) ${other.join(',')} — unscored, check by hand: ${gaps[0]?.reason ?? ''}`), otherGaps: other };
    }
  } else if (report.verdict === 'GAP') {
    const lines = gaps.map((f) => f.line);
    return { ...mk('falseAlarm', `GAP at line(s) ${lines.join(',')}: ${gaps[0]?.reason ?? ''}`), gapLines: lines };
  }
  if (report.verdict === 'UNCLEAR') return mk('unclear', report.note ?? 'model said UNCLEAR');
  return mk('clean', report.verdict);
}

export function tally(results: FileResult[]): Tally {
  const count = (o: Outcome) => results.filter((r) => r.outcome === o).length;
  // Denominators count only files that got an answer: an error or refusal is neither a catch nor
  // a miss, so it must not make "caught 0/1" look like a miss. Errors/refusals are listed separately.
  const answered = results.filter((r) => r.outcome !== 'error' && r.outcome !== 'refused');
  return {
    files: results.length,
    vulnerable: answered.filter((r) => r.expected.verdict === 'GAP').length,
    fixed: answered.filter((r) => r.expected.verdict === 'HOLDS').length,
    caught: count('caught'),
    missed: count('missed'),
    falseAlarms: count('falseAlarm'),
    clean: count('clean'),
    unclear: count('unclear'),
    otherFindings: results.filter((r) => (r.otherGaps?.length ?? 0) > 0).length,
    refused: count('refused'),
    errors: count('error'),
    ungrounded: results.reduce((n, r) => n + r.ungrounded, 0)
  };
}

export interface CliArgs {
  models: string[];
  /** Pause between files (not before the first), to stay under per-minute rate limits. */
  delayMs: number;
  /** Which eval set under evals/ to run (e.g. 'reviewer', 'cve'). Absent = 'reviewer'. */
  set?: string;
  /** --no-helpers: review each file alone (no imported helper definitions). */
  noHelpers?: boolean;
  /** --no-verify: no second pass on GAPs. */
  noVerify?: boolean;
  /** --only a,b: run only these pairs (pair keys, e.g. saml-router). */
  only?: string[];
  /** --runs n: repeat the whole eval n times per model (1-10) and report stability. */
  runs?: number;
  /** --concurrency n: review n files at once (1-8). Same results, less waiting; mind rate limits. */
  concurrency?: number;
}

/** Throws on anything it does not understand: a typo'd flag must not silently become a model name. */
export function parseArgs(argv: string[]): CliArgs {
  const models: string[] = [];
  let delayMs = 0;
  const setDelay = (raw: string | undefined) => {
    if (raw === undefined || !/^\d+$/.test(raw)) throw new Error(`--delay-ms needs a non-negative integer, got ${JSON.stringify(raw)}`);
    delayMs = Number(raw);
  };
  let set: string | undefined;
  let noHelpers = false;
  let noVerify = false;
  let only: string[] | undefined;
  let runs: number | undefined;
  let concurrency: number | undefined;
  const setConcurrency = (raw: string | undefined) => {
    if (raw === undefined || !/^\d+$/.test(raw) || Number(raw) < 1 || Number(raw) > 8) {
      throw new Error(`--concurrency needs a number from 1 to 8, got ${JSON.stringify(raw)}`);
    }
    concurrency = Number(raw);
  };
  const setRuns = (raw: string | undefined) => {
    if (raw === undefined || !/^\d+$/.test(raw) || Number(raw) < 1 || Number(raw) > 10) {
      throw new Error(`--runs needs a number from 1 to 10, got ${JSON.stringify(raw)}`);
    }
    runs = Number(raw);
  };
  const setOnly = (raw: string | undefined) => {
    const items = (raw ?? '').split(',').map((x) => x.trim()).filter(Boolean);
    if (!items.length || !items.every((x) => /^[a-z0-9][a-z0-9-]{0,60}$/.test(x))) {
      throw new Error(`--only needs comma-separated pair names (e.g. saml-router,merge-deep), got ${JSON.stringify(raw)}`);
    }
    only = items;
  };
  const setSet = (raw: string | undefined) => {
    // A plain folder name only: it is joined onto evals/, so no slashes, dots or traversal.
    if (raw === undefined || !/^[a-z0-9][a-z0-9-]{0,40}$/.test(raw)) throw new Error(`--set needs a folder name under evals/ (e.g. reviewer, cve), got ${JSON.stringify(raw)}`);
    set = raw;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--delay-ms') setDelay(argv[++i]);
    else if (a.startsWith('--delay-ms=')) setDelay(a.slice('--delay-ms='.length));
    else if (a === '--set') setSet(argv[++i]);
    else if (a.startsWith('--set=')) setSet(a.slice('--set='.length));
    else if (a === '--no-helpers') noHelpers = true;
    else if (a === '--no-verify') noVerify = true;
    else if (a === '--only') setOnly(argv[++i]);
    else if (a === '--runs') setRuns(argv[++i]);
    else if (a === '--concurrency') setConcurrency(argv[++i]);
    else if (a.startsWith('--concurrency=')) setConcurrency(a.slice('--concurrency='.length));
    else if (a.startsWith('--runs=')) setRuns(a.slice('--runs='.length));
    else if (a.startsWith('--only=')) setOnly(a.slice('--only='.length));
    else if (a.startsWith('-')) throw new Error(`Unknown option: ${a} (supported: --delay-ms <n>, --set <name>, --no-helpers, --no-verify, --only <pairs>, --runs <n>, --concurrency <n>)`);
    else models.push(a);
  }
  return {
    models,
    delayMs,
    ...(set === undefined ? {} : { set }),
    ...(noHelpers ? { noHelpers } : {}),
    ...(noVerify ? { noVerify } : {}),
    ...(only ? { only } : {}),
    ...(runs !== undefined && runs > 1 ? { runs } : {}),
    ...(concurrency !== undefined && concurrency > 1 ? { concurrency } : {})
  };
}

/** Keeps only the files whose pair key is listed. Throws on a name that matches nothing (typo guard). */
export function filterPairs(expected: Record<string, Expected>, only: string[]): Record<string, Expected> {
  const known = new Set(Object.keys(expected).map(pairKey));
  const unknown = only.filter((o) => !known.has(o));
  if (unknown.length) throw new Error(`--only: no such pair(s): ${unknown.join(', ')}. Known: ${[...known].sort().join(', ')}`);
  return Object.fromEntries(Object.entries(expected).filter(([f]) => only.includes(pairKey(f))));
}

export interface EvaluateOptions {
  /** Files reviewed at the same time (default 1). Results come back in file order regardless. */
  concurrency?: number;
  /** Called before each file is reviewed, so a long rate-limit wait doesn't look like a hang. */
  onStart?: (file: string) => void;
  onFile?: (file: string, r: FileResult) => void;
  /** Milliseconds to wait between files (default 0). */
  delayMs?: number;
  sleep?: (ms: number) => Promise<void>; // injectable for tests
  /** Passed to FileReviewer. Defaults: helpers on, verification on (what /audit does). */
  helperContext?: boolean;
  verifyGaps?: boolean;
  onUsage?: (u: { model: string; promptTokens: number; completionTokens: number; cachedTokens?: number }) => void;
  /** Stop the run after a result that makes the rest pointless (e.g. the provider's daily limit). */
  stopAfter?: (r: FileResult) => boolean;
}

/**
 * Runs FileReviewer on every expected file with ONE model (no fallback, so each number is
 * attributable to that model). A provider that throws becomes an 'error' row, never a pass.
 */
export async function evaluateModel(
  makeProvider: () => LLMProvider,
  dir: string,
  expected: Record<string, Expected>,
  opts: EvaluateOptions = {}
): Promise<FileResult[]> {
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((res) => setTimeout(res, ms)));
  const reviewer = new FileReviewer(makeProvider(), {
    rootDir: dir,
    log: () => {},
    helperContext: opts.helperContext ?? true,
    verifyGaps: opts.verifyGaps ?? true,
    ...(opts.onUsage ? { onUsage: opts.onUsage } : {})
  });
  const files = Object.keys(expected).sort();
  const results = new Map<string, FileResult>();
  const workers = Math.max(1, Math.min(opts.concurrency ?? 1, files.length || 1));
  let nextIndex = 0;
  let stopped = false;

  // N workers take files from one queue. With concurrency 1 this is exactly the old sequential
  // loop. A stop (e.g. the daily limit) stops new files from starting; files already in flight finish.
  const worker = async (id: number) => {
    let first = true;
    while (!stopped && nextIndex < files.length) {
      const file = files[nextIndex++]!;
      if (!(first && id === 0) && opts.delayMs && opts.delayMs > 0) await sleep(opts.delayMs);
      first = false;
      if (stopped) break;
      opts.onStart?.(file);
      let result: FileResult;
      try {
        result = classify(file, expected[file]!, await reviewer.reviewFile(file));
      } catch (err: any) {
        result = classify(file, expected[file]!, null, err?.message ?? String(err));
      }
      results.set(file, result);
      opts.onFile?.(file, result);
      if (opts.stopAfter?.(result)) stopped = true;
    }
  };
  await Promise.all(Array.from({ length: workers }, (_, i) => worker(i)));
  // Same order as a sequential run, whatever order the answers arrived in.
  return files.filter((f) => results.has(f)).map((f) => results.get(f)!);
}

export async function loadExpected(dir: string): Promise<Record<string, Expected>> {
  return parseExpected(JSON.parse(await fs.readFile(path.join(dir, 'expected.json'), 'utf-8')));
}

/**
 * Pair key: the before-fix and after-fix versions of one advisory share it.
 * 'saml-router-a/api/src/x.ts' and 'saml-router-b.ts' both → 'saml-router'.
 */
export function pairKey(file: string): string {
  const first = file.split('/')[0]!;
  return first.replace(/\.(ts|tsx|js|jsx|mjs|cjs)$/, '').replace(/-[ab]$/, '');
}

export interface PairScore {
  /** Pairs with exactly one vulnerable and one fixed file. */
  pairs: number;
  /** Vulnerable version caught AND fixed version clean (other unscored GAPs allowed). */
  right: number;
  rightKeys: string[];
}

/** "Both versions right": the number that says whether the reviewer tells a bug from its fix. */
export function scorePairs(results: FileResult[]): PairScore {
  const groups = new Map<string, FileResult[]>();
  for (const r of results) groups.set(pairKey(r.file), [...(groups.get(pairKey(r.file)) ?? []), r]);
  let pairs = 0;
  const rightKeys: string[] = [];
  for (const [key, rs] of [...groups].sort(([a], [b]) => a.localeCompare(b))) {
    const vuln = rs.filter((r) => r.expected.verdict === 'GAP');
    const fixed = rs.filter((r) => r.expected.verdict === 'HOLDS');
    if (rs.length !== 2 || vuln.length !== 1 || fixed.length !== 1) continue;
    pairs++;
    if (vuln[0]!.outcome === 'caught' && fixed[0]!.outcome === 'clean') rightKeys.push(key);
  }
  return { pairs, right: rightKeys.length, rightKeys };
}

/** True when a result failed because the provider's daily limit is used up. */
export function hitDailyLimit(r: FileResult): boolean {
  return r.outcome === 'error' && /daily limit reached/i.test(r.detail);
}

export interface RunsSummary {
  runs: number;
  pairs: number;
  /** "Pairs fully right" in each run. */
  pairsRightPerRun: number[];
  /** Pairs right in MORE than half the runs. */
  majorityRight: string[];
  /** Files whose outcome changed between runs (errors ignored): the unstable ones. */
  flaky: { file: string; outcomes: Outcome[] }[];
  /** Files wrong in every run that answered (missed / false alarm / unclear / refused). */
  alwaysWrong: { file: string; outcome: Outcome }[];
  /**
   * Real-code fixed files (scope 'sink') flagged at the same place in MORE than half of the runs
   * that answered (at least 2). The score still counts a 'sink' lead as a false alarm — the advisory
   * says it's fixed — but a model that keeps flagging the same line may be right that the fix is
   * incomplete. Leads, not findings: verify by hand.
   */
  leads: Lead[];
}

export interface Lead {
  file: string;
  /** 'sink': GAP at the fixed sink (scored as a false alarm). 'elsewhere': repeated unscored other GAP. */
  where: 'sink' | 'elsewhere';
  lines: number[];
  /** Runs that flagged it, out of runs that answered (errors and refusals excluded). */
  hits: number;
  answered: number;
  /** The model's reason, from the latest run that flagged it. */
  detail: string;
}

/** Groups line numbers that lie within LINE_TOLERANCE of each other; returns one representative per group. */
function clusterLines(lines: number[]): number[] {
  const out: number[] = [];
  for (const l of [...lines].sort((a, b) => a - b)) {
    if (!out.length || l - out[out.length - 1]! > LINE_TOLERANCE) out.push(l);
  }
  return out;
}

function findLeads(file: string, results: FileResult[]): Lead[] {
  const exp = results[0]?.expected;
  if (!exp || exp.verdict !== 'HOLDS' || exp.scope !== 'sink') return [];
  const answered = results.filter((r) => r.outcome !== 'error' && r.outcome !== 'refused');
  if (answered.length < 2) return [];
  const majority = (n: number) => n > answered.length / 2;
  const leads: Lead[] = [];

  const sinkHits = answered.filter((r) => r.outcome === 'falseAlarm');
  if (majority(sinkHits.length)) {
    leads.push({
      file, where: 'sink', hits: sinkHits.length, answered: answered.length,
      lines: clusterLines(sinkHits.flatMap((r) => r.gapLines ?? [])),
      detail: sinkHits[sinkHits.length - 1]!.detail
    });
  }

  // Other GAPs: a line counts once per run if that run flagged anything within tolerance of it.
  for (const line of clusterLines(answered.flatMap((r) => r.otherGaps ?? []))) {
    const near = (r: FileResult) => (r.otherGaps ?? []).some((g) => Math.abs(g - line) <= LINE_TOLERANCE);
    const hitRuns = answered.filter(near);
    if (majority(hitRuns.length)) {
      leads.push({ file, where: 'elsewhere', lines: [line], hits: hitRuns.length, answered: answered.length, detail: hitRuns[hitRuns.length - 1]!.detail });
    }
  }
  return leads;
}

/** One model, several runs of the same files: how stable is the score? */
export function summarizeRuns(runs: FileResult[][]): RunsSummary {
  const perRun = runs.map((r) => scorePairs(r));
  const pairs = Math.max(0, ...perRun.map((p) => p.pairs));
  const rightCount = new Map<string, number>();
  for (const p of perRun) for (const k of p.rightKeys) rightCount.set(k, (rightCount.get(k) ?? 0) + 1);
  const majorityRight = [...rightCount].filter(([, n]) => n > runs.length / 2).map(([k]) => k).sort();

  const byFile = new Map<string, FileResult[]>();
  for (const run of runs) for (const r of run) byFile.set(r.file, [...(byFile.get(r.file) ?? []), r]);
  const flaky: RunsSummary['flaky'] = [];
  const alwaysWrong: RunsSummary['alwaysWrong'] = [];
  const leads: Lead[] = [];
  for (const [file, results] of [...byFile].sort(([a], [b]) => a.localeCompare(b))) {
    leads.push(...findLeads(file, results));
    const outcomes = results.map((r) => r.outcome);
    const answered = outcomes.filter((o) => o !== 'error');
    if (!answered.length) continue;
    if (new Set(answered).size > 1) flaky.push({ file, outcomes });
    else if (answered[0] !== 'caught' && answered[0] !== 'clean') alwaysWrong.push({ file, outcome: answered[0]! });
  }
  return { runs: runs.length, pairs, pairsRightPerRun: perRun.map((p) => p.right), majorityRight, flaky, alwaysWrong, leads };
}
