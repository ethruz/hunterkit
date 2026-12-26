/**
 * Scores FileReviewer, per model, against evals/reviewer/ (planted bugs + correctly fixed versions).
 * Uses the REAL API and costs tokens: ~15 requests per model. NOT part of `npm test`.
 *
 *   npx tsx scripts/eval-reviewer.ts                          # models from HUNTERKIT_MODELS, else Gemini defaults
 *   npx tsx scripts/eval-reviewer.ts gemini-2.5-pro gemini-3.8-flash
 *   npx tsx scripts/eval-reviewer.ts --delay-ms 4000 gemini-2.5-pro   # pause between files (default 0)
 *   npx tsx scripts/eval-reviewer.ts --set cve openai/gpt-oss-120b     # real npm advisories (evals/cve/)
 *   ... --no-helpers   review each file alone (no definitions of imported helpers)
 *   ... --no-verify    no second pass on GAPs (one request per file, like before)
 *   ... --only saml-router,merge-deep   run only these pairs (resume a run that was stopped)
 *   ... --runs 3       repeat each model 3 times: per-run scores, majority score, unstable files,
 *                      and leads (fixed real code flagged at the same line in most runs)
 *   ... --concurrency 4  review 4 files at once (same results, ~4x less waiting; not for Groq's free tier)
 *
 * Endpoint/keys are chosen exactly like the agent: HUNTERKIT_BASE_URL (+ HUNTERKIT_API_KEY) for an
 * OpenAI-compatible endpoint, otherwise GEMINI_API_KEY.
 *
 * Each model runs ALONE (no fallback chain) so every number belongs to that model.
 */
import path from 'path';
import { GeminiProvider, DEFAULT_MODELS } from '../src/engine/GeminiProvider';
import { describeEndpoint, OpenAICompatProvider, parseModels } from '../src/engine/OpenAICompatProvider';
import { evaluateModel, filterPairs, hitDailyLimit, loadExpected, pairKey, parseArgs, scorePairs, summarizeRuns, tally, FileResult, Tally } from './eval-reviewer-lib';

import fs from 'fs';

const EVALS_ROOT = path.resolve(__dirname, '..', 'evals');

// One model, no fallback: a rate limit must be waited out, not turned into a cooldown that makes
// the next files error. More attempts (each waits the delay the server states, capped at 90s), and
// no lockout after a model is rate-limited.
const EVAL_RETRY = { retriesPerModel: 5, rateLimitCooldownMs: 0 } as const;

// Show rate-limit waits and request failures (not every request), so a long wait is visible.
const waitLog = (m: string) => {
  if (/^(⏳|⚠️|⏸️|⛔)/u.test(m)) process.stdout.write(`\x1b[2K\x1b[90m      ${m}\x1b[0m\n`);
};

function fail(msg: string): never {
  console.error(`\x1b[31m✖ ${msg}\x1b[0m`);
  process.exit(1);
}

async function main() {
  const useCompat = Boolean(process.env.HUNTERKIT_BASE_URL);
  if (useCompat) {
    if (!(process.env.HUNTERKIT_API_KEY ?? '').trim()) fail('HUNTERKIT_BASE_URL is set but HUNTERKIT_API_KEY is not.');
  } else if (!process.env.GEMINI_API_KEY) {
    fail('GEMINI_API_KEY is not set (or set HUNTERKIT_BASE_URL + HUNTERKIT_API_KEY).');
  }

  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err: any) {
    fail(err.message);
  }
  const argModels = args.models;
  const envModels = parseModels(process.env.HUNTERKIT_MODELS);
  const models = argModels.length ? argModels : envModels.length ? envModels : useCompat ? [] : DEFAULT_MODELS;
  if (!models.length) fail('No models: pass them as arguments or set HUNTERKIT_MODELS.');

  const setName = args.set ?? 'reviewer';
  const EVAL_DIR = path.join(EVALS_ROOT, setName);
  if (!fs.existsSync(path.join(EVAL_DIR, 'expected.json'))) fail(`No eval set at evals/${setName}/ (missing expected.json).`);

  // Say where requests go, so a silent fallback to Gemini (missing HUNTERKIT_BASE_URL) is obvious.
  const ep = describeEndpoint(useCompat ? process.env.HUNTERKIT_BASE_URL : undefined);
  if (ep.error) fail(ep.error);
  console.log(`Endpoint: ${ep.label}`);
  if (ep.warning) console.log(`\x1b[33m⚠ ${ep.warning}\x1b[0m`);

  let expected = await loadExpected(EVAL_DIR);
  if (args.only) {
    try { expected = filterPairs(expected, args.only); } catch (err: any) { fail(err.message); }
    console.log(`Only: ${args.only.join(', ')}`);
  }
  const total = Object.keys(expected).length;
  const helperContext = !args.noHelpers;
  const verifyGaps = !args.noVerify;
  console.log(`Reviewer eval [${setName}]: ${total} files × ${models.length} model(s) → ${total * models.length} API calls` +
    `${verifyGaps ? ' + 1 per GAP (second pass)' : ''} (more on refusal retries)`);
  console.log(`Config: helpers ${helperContext ? 'ON' : 'OFF'}, GAP verification ${verifyGaps ? 'ON' : 'OFF'}\n`);

  const rows: Record<string, Tally & { model: string; pairs: string }> = {};
  const details: { model: string; results: FileResult[] }[] = [];

  const runCount = args.runs ?? 1;
  const concurrency = args.concurrency ?? 1;
  if (concurrency > 1) console.log(`Concurrency: ${concurrency} files at a time`);
  if (runCount > 1) console.log(`Runs: ${runCount} per model (cost × ${runCount})\n`);

  for (const model of models) {
    const makeProvider = () =>
      useCompat
        ? new OpenAICompatProvider({ models: [model], log: waitLog, ...EVAL_RETRY })
        : new GeminiProvider({ models: [model], log: waitLog, ...EVAL_RETRY });
    const tokens = { prompt: 0, cached: 0, reported: false };
    const allRuns: FileResult[][] = [];
    let stoppedForDay = false;

    for (let run = 1; run <= runCount && !stoppedForDay; run++) {
      console.log(`── ${model}${runCount > 1 ? `  (run ${run}/${runCount})` : ''}`);
      const results = await evaluateModel(makeProvider, EVAL_DIR, expected, {
        stopAfter: hitDailyLimit,
        onUsage: (u) => {
          tokens.prompt += u.promptTokens;
          if (u.cachedTokens !== undefined) { tokens.cached += u.cachedTokens; tokens.reported = true; }
        },
        // The "…" progress line only makes sense when one file is in flight at a time.
        ...(concurrency === 1 ? { onStart: (file: string) => process.stdout.write(`\x1b[90m   …          ${file}\x1b[0m\r`) } : {}),
        concurrency,
        delayMs: args.delayMs,
        helperContext,
        verifyGaps,
        onFile: (file, r) =>
          console.log(`\x1b[2K   ${r.outcome.padEnd(10)} ${file}${r.outcome === 'caught' || (r.outcome === 'clean' && !r.otherGaps) ? '' : `  — ${r.detail}`}`)
      });
      if (results.length && hitDailyLimit(results[results.length - 1]!)) {
        stoppedForDay = true;
        const done = new Set(results.filter((r) => !hitDailyLimit(r)).map((r) => pairKey(r.file)));
        const pairs = [...new Set(Object.keys(expected).map(pairKey))];
        const complete = pairs.filter((k) => done.has(k) && results.filter((r) => pairKey(r.file) === k && !hitDailyLimit(r)).length === 2);
        const left = pairs.filter((k) => !complete.includes(k));
        console.log(`\n   ⛔ Stopped: ${model} hit its DAILY limit. Results below cover only what finished.`);
        if (left.length) console.log(`   Resume after the reset with: --only ${left.join(',')}`);
      }
      const p = scorePairs(results);
      if (p.pairs) console.log(`   pairs fully right: ${p.right}/${p.pairs}${p.right ? ` (${p.rightKeys.join(', ')})` : ''}`);
      allRuns.push(results);
    }

    if (tokens.prompt) {
      console.log(`   prompt tokens: ${tokens.prompt}` + (tokens.reported
        ? `, from cache: ${tokens.cached} (${Math.round((100 * tokens.cached) / tokens.prompt)}%)`
        : ' (provider did not report cache hits)'));
    }
    const pooled = allRuns.flat();
    let pairsCol = '-';
    if (allRuns.length > 1) {
      const s = summarizeRuns(allRuns);
      pairsCol = s.pairs ? `${s.pairsRightPerRun.join(' / ')}  (majority ${s.majorityRight.length}/${s.pairs})` : '-';
      console.log(`\n   Stability over ${s.runs} runs — pairs right per run: ${s.pairsRightPerRun.join(', ')} of ${s.pairs}`);
      console.log(`   Right in most runs: ${s.majorityRight.length}/${s.pairs}${s.majorityRight.length ? ` (${s.majorityRight.join(', ')})` : ''}`);
      if (s.flaky.length) {
        console.log('   Changed between runs (unstable):');
        for (const f of s.flaky) console.log(`     ${f.outcomes.join(' → ').padEnd(34)} ${f.file}`);
      }
      if (s.alwaysWrong.length) {
        console.log('   Wrong in every run (consistent — check these by hand first):');
        for (const f of s.alwaysWrong) console.log(`     ${f.outcome.padEnd(10)} ${f.file}`);
      }
      if (s.leads.length) {
        console.log('\x1b[36m   Leads — fixed real code flagged at the same place in most runs. Maybe an incomplete fix; verify by hand:\x1b[0m');
        for (const l of s.leads) {
          const tag = l.where === 'sink' ? 'at fixed sink (scored as false alarm)' : 'elsewhere (unscored)';
          console.log(`     ${`${l.hits}/${l.answered} runs`.padEnd(10)} ${l.file}:${l.lines.join(',')}  ${tag}`);
          console.log(`\x1b[90m                ${l.detail}\x1b[0m`);
        }
      }
      console.log('');
    } else {
      const p = scorePairs(pooled);
      pairsCol = p.pairs ? `${p.right}/${p.pairs}` : '-';
    }
    rows[model] = { model, ...tally(pooled), pairs: pairsCol };
    details.push({ model, results: allRuns.length > 1 ? [] : pooled });
  }

  console.log('\nResults per model');
  console.table(
    Object.values(rows).map((t) => ({
      model: t.model,
      'pairs right': t.pairs,
      caught: `${t.caught}/${t.vulnerable}`,
      missed: t.missed,
      'false alarms': `${t.falseAlarms}/${t.fixed}`,
      refused: t.refused,
      ungrounded: t.ungrounded,
      'fixed→UNCLEAR': t.unclear,
      'other GAPs (unscored)': t.otherFindings,
      errors: t.errors
    }))
  );

  const bad = details.flatMap(({ model, results }) => results.filter((r) => !['caught', 'clean'].includes(r.outcome)).map((r) => ({ model, r })));
  if (bad.length) {
    console.log('Everything that was not a correct answer:');
    for (const { model, r } of bad) console.log(`  [${model}] ${r.outcome.toUpperCase()} ${r.file} (${r.expected.class}) — ${r.detail}`);
    console.log('');
  }

  const incomplete = Object.values(rows).filter((t) => t.errors > 0 || t.refused > 0).map((t) => t.model);
  console.log('How to read this:');
  console.log('  pairs right  = before-fix version caught AND after-fix version clean at the fixed sink. The headline number.');
  if (runCount > 1) {
    console.log('               With --runs: one number per run, then how many pairs were right in most runs. Other columns add up all runs.');
    console.log('  leads        = with --runs: real fixed files flagged at the same line in most runs. Still scored as the advisory says,');
    console.log('                 but a repeated flag can be an incomplete fix. Verify by hand.');
  }
  console.log('  caught       = vulnerable file, a grounded GAP within 2 lines of the sink (or another line of the same sink).');
  console.log('  missed       = planted bug, anything else (HOLDS, NO_FLOWS, UNCLEAR, GAP on the wrong line).');
  console.log('  false alarm  = fixed file that got a grounded GAP (real-CVE set: only at the fixed sink).');
  console.log('  other GAPs   = real-CVE set: GAPs in fixed files away from the fixed sink. Unscored — check them by hand.');
  console.log('  refused      = model refused twice. Counted separately; it is neither a catch nor a pass.');
  console.log('  ungrounded   = claims whose cited line/code did not match the file (ignored by the verdict).');
  console.log('  errors       = provider failure, skipped file, or non-primary answer. Not scored as either outcome.');
  console.log(setName === 'reviewer'
    ? `  ${total} small synthetic files: a sanity check for choosing between models, not a measure of real-world recall.`
    : `  ${total} files from real advisories: closer to real-world, but a small sample — compare runs, not single numbers.`);
  if (incomplete.length) {
    console.log(`\n\x1b[33m⚠ INCOMPLETE: ${incomplete.join(', ')} had refusals or errors — their caught/false-alarm numbers cover fewer files.\x1b[0m`);
  }
}

main().catch((err) => fail(err?.message ?? String(err)));
