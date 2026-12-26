/**
 * Scores /authz per model against evals/authz/ (10 real advisories × before/after fix).
 * Uses the REAL API and costs tokens: 20 requests per model per run. NOT part of `npm test`.
 *
 *   npx tsx scripts/eval-authz.ts                       # models from HUNTERKIT_MODELS
 *   npx tsx scripts/eval-authz.ts accounts/fireworks/models/deepseek-v4p1-flash
 *   npx tsx scripts/eval-authz.ts --runs 3 <model>      # repeat: per-run scores and a majority view
 *   npx tsx scripts/eval-authz.ts --only stream,register <model>
 *   npx tsx scripts/eval-authz.ts --concurrency 4 <model>     # 4 files in flight (results still in file order)
 *
 * Endpoint/keys exactly like the agent: HUNTERKIT_BASE_URL + HUNTERKIT_API_KEY, otherwise GEMINI_API_KEY.
 * Each model runs ALONE (no fallback) so every number belongs to that model.
 */
import path from 'path';
import { GeminiProvider } from '../src/engine/GeminiProvider';
import { describeEndpoint, OpenAICompatProvider, parseModels } from '../src/engine/OpenAICompatProvider';
import { AuthzFileResult, evaluateAuthz, isProviderStop, loadAuthzExpected, scoreAuthzPairs } from './eval-authz-lib';
import { pairKey } from './eval-reviewer-lib';

const DIR = path.resolve(__dirname, '..', 'evals', 'authz');
const RETRY = { retriesPerModel: 5, rateLimitCooldownMs: 0 } as const;
const waitLog = (m: string) => { if (/^(⏳|⚠️|⏸️|⛔)/u.test(m)) process.stdout.write(`\x1b[90m      ${m}\x1b[0m\n`); };

function fail(msg: string): never {
  console.error(`\x1b[31m✖ ${msg}\x1b[0m`);
  process.exit(1);
}

export function parseAuthzArgs(argv: string[]): { models: string[]; runs: number; concurrency: number; only?: string[] } {
  const models: string[] = [];
  let runs = 1;
  let concurrency = 1;
  let only: string[] | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const val = (name: string) => {
      const v = a.includes('=') ? a.slice(a.indexOf('=') + 1) : argv[++i];
      if (!v) throw new Error(`${name} needs a value`);
      return v;
    };
    if (a === '--runs' || a.startsWith('--runs=')) {
      runs = Number(val('--runs'));
      if (!Number.isInteger(runs) || runs < 1 || runs > 10) throw new Error('--runs needs a whole number from 1 to 10');
    } else if (a === '--concurrency' || a.startsWith('--concurrency=')) {
      concurrency = Number(val('--concurrency'));
      if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 8) throw new Error('--concurrency needs a whole number from 1 to 8');
    } else if (a === '--only' || a.startsWith('--only=')) {
      only = val('--only').split(',').map((s) => s.trim()).filter(Boolean);
    } else if (a.startsWith('--')) {
      throw new Error(`Unknown option ${a}`);
    } else models.push(a);
  }
  return { models, runs, concurrency, ...(only ? { only } : {}) };
}

async function main() {
  const useCompat = Boolean(process.env.HUNTERKIT_BASE_URL);
  if (useCompat && !(process.env.HUNTERKIT_API_KEY ?? '').trim()) fail('HUNTERKIT_BASE_URL is set but HUNTERKIT_API_KEY is not.');
  if (!useCompat && !process.env.GEMINI_API_KEY) fail('No model keys: set HUNTERKIT_BASE_URL + HUNTERKIT_API_KEY (or GEMINI_API_KEY).');
  let args: ReturnType<typeof parseAuthzArgs>;
  try { args = parseAuthzArgs(process.argv.slice(2)); } catch (err: any) { fail(err.message); }
  const models = args.models.length ? args.models : parseModels(process.env.HUNTERKIT_MODELS);
  if (!models.length) fail('No models: pass them as arguments or set HUNTERKIT_MODELS.');
  const ep = describeEndpoint(useCompat ? process.env.HUNTERKIT_BASE_URL : undefined);
  if (ep.error) fail(ep.error);
  console.log(`Endpoint: ${ep.label}  (model names must exist on this endpoint)`);

  let expected = await loadAuthzExpected(DIR);
  if (args.only) {
    const keys = new Set(Object.keys(expected).map(pairKey));
    const unknown = args.only.filter((o) => !keys.has(o));
    if (unknown.length) fail(`--only: unknown pair(s) ${unknown.join(', ')}. Known: ${[...keys].sort().join(', ')}`);
    expected = Object.fromEntries(Object.entries(expected).filter(([k]) => args.only!.includes(pairKey(k))));
  }
  console.log(`Authz eval: ${Object.keys(expected).length} files × ${models.length} model(s) × ${args.runs} run(s)${args.concurrency > 1 ? `, ${args.concurrency} at a time` : ''}\n`);

  for (const model of models) {
    const makeProvider = () => (useCompat
      ? new OpenAICompatProvider({ models: [model], log: waitLog, ...RETRY })
      : new GeminiProvider({ models: [model], log: waitLog, ...RETRY }));
    const runs: AuthzFileResult[][] = [];
    let prompt = 0;
    for (let run = 1; run <= args.runs; run++) {
      console.log(`── ${model}${args.runs > 1 ? `  (run ${run}/${args.runs})` : ''}`);
      const results = await evaluateAuthz(makeProvider, DIR, expected, {
        stopOnProviderError: true,
        concurrency: args.concurrency,
        onUsage: (u) => { prompt += u.promptTokens; },
        onFile: (file, r) => console.log(`   ${r.outcome.padEnd(10)} ${file}${r.outcome === 'caught' || r.outcome === 'clean' ? '' : `  — ${r.detail}`}`)
      });
      const last = results.find(isProviderStop);
      if (last) {
        console.log(`\n   ⛔ Stopped: ${model} failed at the provider (${last.detail.slice(0, 160)}).`);
        console.log(`   Nothing was scored. Check the model name against ${ep.label}, or point HUNTERKIT_BASE_URL at the endpoint that serves it.\n`);
        break;
      }
      const p = scoreAuthzPairs(results);
      const c = (o: string) => results.filter((r) => r.outcome === o).length;
      const gaps = results.filter((r) => r.expected.verdict === 'GAP').length;
      const holds = results.length - gaps;
      console.log(`   vulnerable caught ${c('caught')}/${gaps} · fixed right ${c('clean')}/${holds} (wrong guard ${c('wrongCheck')}, false alarm ${c('falseAlarm')}) · unclear ${c('unclear')} · refused/error ${c('refused') + c('error')}`);
      console.log(`   pairs fully right: ${p.right}/${p.pairs}${p.right ? ` (${p.rightKeys.join(', ')})` : ''}\n`);
      runs.push(results);
    }
    if (runs.length > 1) {
      const keys = [...new Set(runs[0]!.map((r) => pairKey(r.file)))].sort();
      const majority = keys.filter((k) => runs.filter((rs) => scoreAuthzPairs(rs).rightKeys.includes(k)).length * 2 > runs.length);
      console.log(`   majority over ${runs.length} runs: ${majority.length}/${keys.length} pairs fully right${majority.length ? ` (${majority.join(', ')})` : ''}`);
    }
    if (prompt) console.log(`   prompt tokens: ${prompt}\n`);
  }
}

if (require.main === module) main().catch((err) => fail(err?.stack ?? String(err)));
