import type { FileReport, Flow, ReviewReport } from '../engine/FileReviewer';
import type { SaveSummary } from '../engine/FindingsStore';

/**
 * The short view of a review: what was flagged, grouped, and what was not finished. The full report
 * (every flow, notes, helper lists) stays available with /details. Nothing is dropped silently:
 * whatever is folded away is counted.
 */

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const flat = (s: string, max: number) => {
  // eslint-disable-next-line no-control-regex
  const t = String(s ?? '').replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
};
const real = (f: FileReport, status: Flow['status']) => f.flows.filter((x) => x.grounded && x.status === status);

/** One line when a file is done. */
export function fileLine(f: FileReport): string {
  const gaps = real(f, 'GAP').length;
  const unclear = real(f, 'UNCLEAR').length;
  if (gaps) return `● ${f.file}  ${plural(gaps, 'possible gap')}`;
  if (f.verdict === 'ERROR') return `✖ ${f.file}  not reviewed: ${shortError(f.note)}`;
  if (f.verdict === 'REFUSED') return `✖ ${f.file}  not reviewed: the model refused`;
  if (f.verdict === 'SKIPPED') return `○ ${f.file}  skipped: ${flat(f.note ?? '', 80)}`;
  if (unclear) return `○ ${f.file}  nothing flagged, ${unclear} unclear`;
  if (f.verdict === 'UNCLEAR') return `○ ${f.file}  unclear: ${flat(f.note ?? '', 80)}`;
  return `○ ${f.file}  nothing flagged`;
}

/** A provider error in words. The raw text stays in /details. */
export function shortError(note = ''): string {
  const reset = /resets in ([\dhms ]+)/.exec(note)?.[1]?.trim();
  if (/daily limit|per-day/i.test(note)) return `the model's daily limit is used up${reset ? ` (resets in ${reset})` : ''}`;
  if (/key rejected/i.test(note)) return 'the API key was rejected';
  if (/HTTP 429|quota|rate limit/i.test(note)) return 'still rate limited after several tries';
  if (/too large|413|context length/i.test(note)) return 'too big for this model';
  if (/timeout/i.test(note)) return 'the model took too long (HUNTERKIT_TIMEOUT_MS raises the limit)';
  if (/empty content|empty choices/i.test(note)) return 'the model sent an empty reply';
  return flat(note.replace(/^All models failed\.\s*/, ''), 100) || 'unknown error';
}

interface Group { file: string; lines: number[]; first: Flow; agreed: number }

/** The same kind of gap several times in one file is one entry with several line numbers. */
export function groupGaps(files: FileReport[]): Group[] {
  const out: Group[] = [];
  for (const f of files) {
    const by = new Map<string, Group>();
    for (const x of real(f, 'GAP')) {
      const key = `${flat(x.sink, 200).toLowerCase()}|${x.checks.map((c) => flat(c, 80)).sort().join(';')}`;
      const g = by.get(key);
      if (g) { if (!g.lines.includes(x.line)) g.lines.push(x.line); if (x.verification === 'confirmed') g.agreed++; }
      else { const n: Group = { file: f.file, lines: [x.line], first: x, agreed: x.verification === 'confirmed' ? 1 : 0 }; by.set(key, n); out.push(n); }
    }
  }
  for (const g of out) g.lines.sort((a, b) => a - b);
  return out;
}

export function formatCompact(r: ReviewReport): string {
  const out: string[] = [];
  const groups = groupGaps(r.files);
  for (const g of groups) {
    const x = g.first;
    out.push(`▸ ${flat(x.sink, 90)}`);
    out.push(`    where  : ${g.file}:${g.lines[0]}${g.lines.length > 1 ? `  (also line ${g.lines.slice(1).join(', ')})` : ''}`);
    out.push(`    code   : ${flat(x.code, 110)}`);
    out.push(`    input  : ${flat(x.input, 110)}`);
    if (x.checks.length) out.push(`    checks : ${flat(x.checks.join('; '), 110)}`);
    out.push(`    why    : ${flat(x.reason, 200)}`);
    if (x.verification) out.push(`    again  : ${g.agreed === g.lines.length ? 'a second look agreed' : g.agreed ? `a second look agreed on ${g.agreed} of ${g.lines.length}` : 'a second look did not settle it'} (still not proof)`);
    out.push('');
  }
  const unclear = r.files.reduce((n, f) => n + real(f, 'UNCLEAR').length, 0);
  const made = r.files.reduce((n, f) => n + f.flows.filter((x) => !x.grounded).length, 0);
  const folded = [unclear && `${plural(unclear, 'unclear flow')}`, made && `${plural(made, 'claim')} about code that isn't there`].filter(Boolean);
  if (!groups.length) out.push('Nothing flagged. That is not proof there is nothing here.');
  if (folded.length) out.push(`… folded: ${folded.join(', ')} — /details shows everything`);
  return out.join('\n').replace(/\n+$/, '');
}

export function savedLine(s: SaveSummary): string {
  const bits: string[] = [];
  if (s.created.length) bits.push(`${plural(s.created.length, 'new lead')} saved`);
  if (s.updated.length) bits.push(`${s.updated.length} seen before`);
  const out = bits.length ? [`✔ ${bits.join(', ')} — /findings`] : [];
  if (s.failed.length) out.push(`✖ ${plural(s.failed.length, 'lead')} NOT SAVED: ${flat(s.failed[0]!.error, 120)}`);
  return out.join('\n');
}
