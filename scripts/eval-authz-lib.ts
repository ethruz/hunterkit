import fs from 'fs/promises';
import path from 'path';
import { LLMProvider } from '../src/engine/AgentLoop';
import { AuthzResult, AuthzReviewer, enclosingFunction, runPool } from '../src/engine/AuthzReviewer';
import { pairKey } from './eval-reviewer-lib';

/**
 * Scores /authz against evals/authz/ (real advisories, before and after the fix).
 * The unit reviewed is the function around the protected line — the same kind of unit /authz
 * reviews for a route. Nothing from expected.json except the line that picks the function ever
 * reaches the model.
 */

export interface AuthzExpected {
  verdict: 'GAP' | 'HOLDS';
  line: number;
  anchor: string;
  class: string;
  also?: { line: number; anchor: string }[];
  check?: { line: number; anchor: string; also?: { line: number; anchor: string }[] };
}

export type AuthzOutcome = 'caught' | 'missed' | 'clean' | 'wrongCheck' | 'falseAlarm' | 'unclear' | 'refused' | 'error';

export interface AuthzFileResult {
  file: string;
  expected: AuthzExpected;
  outcome: AuthzOutcome;
  verdict: AuthzResult['verdict'];
  detail: string;
}

export async function loadAuthzExpected(dir: string): Promise<Record<string, AuthzExpected>> {
  const raw = JSON.parse(await fs.readFile(path.join(dir, 'expected.json'), 'utf-8'));
  const out: Record<string, AuthzExpected> = {};
  for (const [k, v] of Object.entries<any>(raw)) {
    if (k.startsWith('_')) continue;
    if (!v || (v.verdict !== 'GAP' && v.verdict !== 'HOLDS') || !Number.isInteger(v.line)) throw new Error(`expected.json: bad entry for ${k}`);
    if (v.verdict === 'HOLDS' && !(v.check && Number.isInteger(v.check.line))) throw new Error(`expected.json: HOLDS entry ${k} needs a check line`);
    out[k] = v;
  }
  return out;
}

const TOL = 2;

/** A provider error that ends the run (it came back after the provider's own retries). */
export function isProviderStop(r: AuthzFileResult): boolean {
  return r.outcome === 'error' && /^provider error/.test(r.detail);
}

/** Code scores: a vulnerable file must get a NO_* verdict; a fixed file must be CHECKED on the real guard. */
export function scoreAuthz(file: string, e: AuthzExpected, r: AuthzResult): AuthzFileResult {
  const mk = (outcome: AuthzOutcome, detail: string): AuthzFileResult => ({ file, expected: e, outcome, verdict: r.verdict, detail });
  if (r.verdict === 'ERROR' || r.verdict === 'SKIPPED') return mk('error', r.reason);
  if (!r.trusted) return mk('error', `answered by a fallback model (${r.model ?? 'unknown'})`);
  if (r.verdict === 'REFUSED') return mk('refused', r.reason);
  if (r.verdict === 'UNCLEAR') return mk('unclear', r.reason);
  const flagged = r.verdict === 'NO_AUTH' || r.verdict === 'NO_OWNERSHIP_CHECK';
  // ROLE_ONLY on a vulnerable file counts as caught: "any holder of the role acts on any object" IS the
  // bug when objects belong to different people or teams (real case: Kimai invoices, role-only list).
  if (e.verdict === 'GAP') return flagged || r.verdict === 'ROLE_ONLY' ? mk('caught', `${r.verdict}: ${r.reason}`) : mk('missed', `${r.verdict}: ${r.reason}`);
  if (flagged || r.verdict === 'ROLE_ONLY') return mk('falseAlarm', `${r.verdict}: ${r.reason}`);
  const guards = [e.check!.line, ...(e.check!.also ?? []).map((a) => a.line)];
  const at = r.decidingCheck?.line ?? -1;
  return guards.some((g) => Math.abs(g - at) <= TOL)
    ? mk('clean', `CHECKED at line ${at}`)
    : mk('wrongCheck', `CHECKED, but cites line ${at} instead of ${guards.join('/')}`);
}

export interface AuthzPairScore { pairs: number; right: number; rightKeys: string[] }

export function scoreAuthzPairs(results: AuthzFileResult[]): AuthzPairScore {
  const groups = new Map<string, AuthzFileResult[]>();
  for (const r of results) groups.set(pairKey(r.file), [...(groups.get(pairKey(r.file)) ?? []), r]);
  let pairs = 0;
  const rightKeys: string[] = [];
  for (const [k, rs] of groups) {
    const gap = rs.find((r) => r.expected.verdict === 'GAP');
    const holds = rs.find((r) => r.expected.verdict === 'HOLDS');
    if (!gap || !holds || rs.length !== 2) continue;
    pairs++;
    if (gap.outcome === 'caught' && holds.outcome === 'clean') rightKeys.push(k);
  }
  return { pairs, right: rightKeys.length, rightKeys: rightKeys.sort() };
}

export async function evaluateAuthz(
  makeProvider: () => LLMProvider,
  dir: string,
  expected: Record<string, AuthzExpected>,
  opts: { concurrency?: number; onFile?: (file: string, r: AuthzFileResult) => void; stopOnProviderError?: boolean; onUsage?: (u: { model: string; promptTokens: number; completionTokens: number; cachedTokens?: number }) => void } = {}
): Promise<AuthzFileResult[]> {
  let stopped = false;
  const results = await runPool(Object.entries(expected), opts.concurrency ?? 1, async ([file, e]) => {
    const text = await fs.readFile(path.join(dir, file), 'utf-8');
    const span = enclosingFunction(text.split('\n'), e.line, file);
    let res: AuthzFileResult;
    if (!span) {
      res = { file, expected: e, outcome: 'error', verdict: 'ERROR', detail: `no function found around line ${e.line}` };
    } else {
      const reviewer = new AuthzReviewer(makeProvider(), { onUsage: opts.onUsage });
      // The model sees the file's real repo path only: the case folder ("stream-a/") would hint which half it is.
      res = scoreAuthz(file, e, await reviewer.reviewSpan(file.replace(/^[^/]+\//, ''), text, span));
    }
    opts.onFile?.(file, res);
    // The provider already retried and waited out rate limits: an error that still reaches here (model
    // not found, bad key, all models failed) would repeat for every file. Start no new file.
    if (opts.stopOnProviderError && isProviderStop(res)) stopped = true;
    return res;
  }, () => stopped);
  // In file order; files never started (after a stop) are left out — the caller says the run stopped.
  return results.filter((r): r is AuthzFileResult => r !== undefined);
}
