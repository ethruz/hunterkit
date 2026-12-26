import type { Finding } from './FindingsStore';
import { sinkTopics, GuardTopic } from './SiblingGuards';
import type { AdvisoryTopic } from './AdvisoryCheck';

/**
 * Turns a confirmed finding into input for the Python report drafter (`python hunterkit.py draft`).
 *
 * Only facts HunterKit has go in: where the bug is, the flow, the call chain, the stronger check the
 * project already has, related advisories, and the human's own evidence notes. Repro steps, HTTP
 * traffic and impact are left OUT on purpose — the drafter turns missing fields into [TODO] instead
 * of inventing them, and a report must not claim a reproduction nobody wrote down.
 */

/** Matches the Python `Finding` model (src/models.py). */
export interface DraftInput {
  asset: string;
  vuln_type: string;
  program?: string;
  title?: string;
  summary?: string;
  steps: string[];
  impact?: string;
  notes?: string;
}

const VULN_TYPE: Record<GuardTopic, string> = {
  ssrf: 'SSRF (Server-Side Request Forgery)',
  path: 'Path traversal',
  redirect: 'Open redirect',
  html: 'Cross-site scripting (XSS)',
  command: 'Command injection',
  sql: 'SQL / NoSQL injection'
};

/** Must match UNVERIFIED_MARKER in src/draft_check.py: the post-draft check keys on it. */
export const UNVERIFIED_MARKER = 'Tool analysis (UNVERIFIED';

/** Statuses with human evidence behind them. A lead or triaged finding is only a model's judgment. */
export const EXPORTABLE = new Set(['confirmed', 'reported']);

/**
 * The bug kind(s) of a finding, used by /export and by both /advisories lookups. Authorization leads
 * name their class by where they came from. Otherwise the flagged code and sink decide, then the
 * reason; sibling-guard topics describe OTHER files (a shared urlGuard.js also mentions redirects,
 * so SSRF findings were searched as Open Redirect too) and are only a last resort.
 */
export function findingTopics(f: Pick<Finding, 'origin' | 'code' | 'sink' | 'reason' | 'siblings'>): AdvisoryTopic[] {
  if (f.origin === 'authz' || f.origin === 'route-siblings') return ['access'];
  const fromSink = sinkTopics([f.code, f.sink].join('\n'));
  if (fromSink.length) return fromSink;
  const fromReason = sinkTopics(f.reason);
  if (fromReason.length) return fromReason;
  return f.siblings?.topics ?? [];
}

export function buildDraftInput(f: Finding, opts: { repo?: string; program?: string } = {}): DraftInput {
  if (!EXPORTABLE.has(f.status)) {
    throw new Error(`${f.id} is ${f.status}: only confirmed or reported findings can be drafted. Confirm it with your evidence first: /finding ${f.id.slice(0, 6)} confirmed <what proved it>`);
  }
  // Data-flow kinds only here: access-control findings are named by origin below.
  const topics = findingTopics(f).filter((t): t is GuardTopic => t !== 'access');
  // Authorization leads name their class by where they came from, not by words in the code.
  const accessControl = f.origin === 'authz' || f.origin === 'route-siblings';
  const where = `${f.route ? `${f.route.method} ${f.route.path} — ` : ''}${f.file}:${f.line}${f.reach?.function ? ` (${f.reach.function})` : ''}`;
  const asset = opts.repo ? `${opts.repo} — ${where}` : where;

  // Code facts only. The model's explanation of the gap is NOT the hunter's summary: it goes to the
  // notes under UNVERIFIED_MARKER, and the post-draft check treats details found only there as unbacked.
  const summary = [
    `In ${where}, ${f.input} reaches ${f.sink}.`,
    `Checks on the way: ${f.checks.length ? f.checks.join('; ') : 'none found'}.`
  ].join('\n');

  const notes: string[] = [];
  const evidence = f.history.filter((h) => h.note && (h.to === 'confirmed' || h.to === 'reported'));
  if (evidence.length) notes.push(`Hunter's evidence notes:\n${evidence.map((h) => `- ${h.to}: ${h.note}`).join('\n')}`);
  if (f.reach && f.reach.chains.length) {
    const strict = f.reach.chains.filter((c) => !c.some((s) => s.loose)).slice(0, 3);
    notes.push(`Call chain found by static search (${f.reach.status}; verify the value really travels along it):\n${strict
      .map((c) => `- ${[where, ...c.map((s) => `${s.file}:${s.line}${s.inFunction ? ` ${s.inFunction}()` : ''}${s.entry ? ` [${s.entry}]` : ''}`)].join(' <- ')}`)
      .join('\n')}`);
  }
  const sib = f.siblings?.siblings[0];
  if (sib) {
    notes.push(`Possible fix: the project already has ${sib.file} (${sib.guards.map((g) => `${g.name}()`).join(', ')}; used by ${sib.usedBy} file(s)), which this code does not use.`);
  }
  const adv = f.advisories?.status === 'checked' ? f.advisories.matches.filter((m) => m.label !== 'related') : [];
  if (adv.length) {
    notes.push(`Related advisories:\n${adv.map((m) => `- ${m.ghsa}${m.cve ? ` / ${m.cve}` : ''}: ${m.summary} — ${m.label === 'possible-incomplete-fix' ? 'this looks like an incomplete fix of it' : 'this may be a duplicate of it'}${m.versionNote ? ` (${m.versionNote})` : ''}`).join('\n')}`);
  } else if (!f.advisories) {
    notes.push('Published advisories were not checked (run /advisories before sending).');
  }
  const disc = f.disclosed?.status === 'checked' ? f.disclosed.matches.filter((m) => m.label === 'similar').slice(0, 5) : [];
  if (disc.length) {
    notes.push(`Publicly disclosed HackerOne reports on ${f.disclosed!.program} in this class that name this feature (titles only — read each before claiming this is new):\n${disc.map((m) => `- #${m.id}: ${m.title} (${m.url})`).join('\n')}`);
  }
  notes.push(`${UNVERIFIED_MARKER} — the model's explanation; a lead to check, not evidence. Do not state anything from it unless the hunter's evidence notes back it): ${f.reason}`);
  notes.push(`Source: HunterKit finding ${f.id}, model ${f.model ?? 'unknown'}${f.verification ? `, second pass ${f.verification}` : ''}${f.trusted ? '' : ', FALLBACK MODEL'}.`);

  return {
    asset,
    // Names chosen to match config/vuln_classes.yaml (idor → CWE-639, broken_access_control → CWE-284).
    vuln_type: accessControl ? (f.verdict === 'NO_OWNERSHIP_CHECK' ? 'IDOR' : 'Broken access control') : topics.length ? topics.map((t) => VULN_TYPE[t]).join(' / ') : 'Unclassified — set the vulnerability type',
    ...(opts.program ? { program: opts.program } : {}),
    summary,
    steps: [], // the drafter writes [TODO] — repro steps must come from the hunter, never from here
    notes: notes.join('\n\n')
  };
}
