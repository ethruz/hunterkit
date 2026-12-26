import fs from 'fs/promises';
import path from 'path';
import readline from 'readline/promises';
import { stdin as input, stdout as output } from 'process';
import { ToolManager } from './engine/ToolManager';
import { ContextManager } from './engine/ContextManager';
import { SkillManager } from './engine/SkillManager';
import { AgentLoop, DEFAULT_SYSTEM_PROMPT } from './engine/AgentLoop';
import { GeminiProvider, DEFAULT_MODELS } from './engine/GeminiProvider';
import { describeEndpoint, OpenAICompatProvider, parseModels } from './engine/OpenAICompatProvider';
import type { LLMProvider } from './engine/AgentLoop';
import { PermissionManager, Approver } from './engine/PermissionManager';
import { TokenTracker } from './engine/TokenTracker';
import { FileReviewer, formatReport, ROUTE_EXT } from './engine/FileReviewer';
import { TaintGraphEngine } from './engine/TaintGraphEngine';
import { LineQueue } from './engine/LineQueue';
import { formatHar, mapHar, parseHarCommand, readHar } from './engine/HarMap';
import { formatScriptSurface, scriptSurface } from './engine/HarScripts';
import { checkAdvisories, formatAdvisories, gitRemote, projectPackage } from './engine/AdvisoryCheck';
import { checkDisclosed, formatDisclosed } from './engine/DisclosedReports';
import { buildDraftInput, findingTopics } from './engine/DraftExport';
import { formatRoutes, mapRoutes, objectRefs } from './engine/RouteMap';
import { formatSiblings, routeChecks, siblingCandidates, siblingGaps, siblingLeads } from './engine/SiblingRoutes';
import { authzCandidates, authzLeads, AuthzResult, AuthzReviewer, codeAuthzLeads, codeOnlyAuthz, formatAuthz, formatCodeAuthz, noCandidatesMessage, parseAuthzCommand, reviewRoutes } from './engine/AuthzReviewer';
import { formatReach, traceCallers } from './engine/CallerTrace';
import { findSiblingGuards, sinkTopics } from './engine/SiblingGuards';
import { clean, defaultFindingsDir, FindingsStore, FindingStatus, formatFinding, formatList, formatSaveSummary, STATUSES } from './engine/FindingsStore';
import { classifyHost, defaultProgramsDir, formatProgram, formatProgramList, parseProgramAdd, ProgramStore, tokenize } from './engine/Programs';
import { FetchLike, formatPlan, formatResults, planReplay, redactHeaders, replayCandidates, replayLeads, runReplay } from './engine/ReplayEngine';
import { formatGraphQL, formatOpenApi, parseGraphQL, parseOpenApi, readJsonSpec } from './engine/ApiSpec';
import { formatCsp, readCspInput } from './engine/CspRecon';
import { buildChainGraph, chainsToMermaid, formatChains } from './engine/ChainGraph';
import { SemgrepTool } from './tools/SemgrepTool';
import { ProjectFileReader } from './tools/ProjectFileReader';
import { DirectoryListTool } from './tools/DirectoryListTool';
import { PatchTool } from './tools/PatchTool';

const dim = (s: string) => `\x1b[90m${s}\x1b[0m`;
const yellow = (s: string) => `\x1b[33m${s}\x1b[0m`;

/** Shows the human exactly what the model wants to run. Only the literal word "yes" approves. */
function makeApprover(lines: LineQueue): Approver {
  return async (toolName, args) => {
    const a: any = args ?? {};
    console.log(yellow(`\n⚠️  Approval required: ${toolName}`));
    if (toolName === 'patch_file') {
      const content = String(a.content ?? '');
      const lines = content.split('\n');
      console.log(`   file : ${a.filePath}`);
      console.log(`   size : ${Buffer.byteLength(content, 'utf-8')} bytes, ${lines.length} lines`);
      console.log(dim('   ── preview (first 20 lines) ──'));
      for (const l of lines.slice(0, 20)) console.log(dim(`   │ ${l}`));
      if (lines.length > 20) console.log(dim(`   │ … ${lines.length - 20} more lines`));
    } else {
      console.log(`   args : ${JSON.stringify(a).slice(0, 500)}`);
    }
    if (lines.pending) console.log(dim(`   (${lines.pending} queued command(s) wait until you answer — they never count as an answer)`));
    process.stdout.write(yellow('   Type "yes" to allow, anything else denies: '));
    // Only a line typed AFTER this question counts: a pasted/queued "yes" is not consent.
    const answer = ((await lines.nextFresh()) ?? '').trim();
    return answer === 'yes';
  };
}

async function runCLI() {
  console.clear();
  console.log('\x1b[36m⚡ HunterKit Security Agent\x1b[0m');
  console.log(dim('Commands:'));
  console.log(dim('  - Type any prompt for the main agent loop (writes need your approval)'));
  console.log(dim('  - /audit <path>  read-only per-file data-flow review (code reads files, model judges, code verifies)'));
  console.log(dim('  - /findings [status]                saved leads from /audit, /authz and /siblings (lead, triaged, confirmed, reported, rejected)'));
  console.log(dim('  - /finding <id> [<status> <note>]  show one, or move it (confirm/reject need a note)'));
  console.log(dim('  - /advisories <id> [--pkg name] [--repo owner/repo] [--program name]  GitHub advisories + (with HEXBRAIN_API_KEY) disclosed HackerOne reports: duplicate? incomplete fix?'));
  console.log(dim('  - /export <id> [--program name]     confirmed finding → input for `python hunterkit.py draft` (steps/impact left as TODO)'));
  console.log(dim('  - /routes [path] [--all]            HTTP routes: what the guard makes public, what it misses, id parameters (code only, many stacks)'));
  console.log(dim('  - /har <file.har> [--scope host[,host] | --program name] [--all] [--js]   route map from a HAR you saved in DevTools (offline; values never shown)'));
  console.log(dim('  - /csp <file.har|file.txt> [--program name]   domains the target trusts, from its Content-Security-Policy (offline; the attack surface subdomain enum misses)'));
  console.log(dim('  - /chains <file.har> [--program name] [--mermaid]   chain leads: an id one route returns that another route accepts (offline; low+low -> critical)'));
  console.log(dim('  - /programs | /program <name> | /program add <name> --scope a,b [--out c] [--rate 45/min] [--header "K: V"] | /program rm <name>   bug-bounty program scope, rate limit and required headers'));
  console.log(dim('  - /replay <file.har> --program <name> [--send] [--writes] [--step]   two-account replay: re-send A\'s id requests as account B (plan by default; --send sends; --writes opt-in state-changing; --step approve each)\n  - /openapi <file.json> | /graphql <introspection.json>   ingest an API spec (offline): every endpoint, which take an object id, what the spec calls public'));
  console.log(dim('  - /siblings [path]                   routes on the same resource: which one skips a check its siblings make (code only)'));
  console.log(dim('  - /authz [path] [--max N] [--parallel N] [--delay S] [--all]   per-route access check: does anything tie the object to the caller before it is used? (model judges, code decides)'));
  console.log(dim('  - /trace <file>:<line>              who calls the function at that line, up to request handlers (static, JS/TS)'));
  console.log(dim('  - /taint <path>  sink scanner (pattern match — flags candidates, not confirmed flows)'));
  console.log(dim('  - /cost          real token usage reported by the API'));
  console.log(dim('  - exit\n'));

  // HUNTERKIT_BASE_URL set => generic OpenAI-compatible endpoint; otherwise Gemini.
  // No usable model config is NOT fatal: /findings, /finding, /advisories, /export and /trace never
  // call a model. Only /audit and free-text prompts need one, and they say so instead of failing later.
  const useCompat = Boolean(process.env.HUNTERKIT_BASE_URL);
  let noModel: string | null = null;
  if (useCompat) {
    const missing = ['HUNTERKIT_API_KEY', 'HUNTERKIT_MODELS'].filter((k) => !(process.env[k] ?? '').trim());
    if (missing.length) noModel = `${missing.join(' and ')} not set (HUNTERKIT_BASE_URL needs both)`;
  } else if (!process.env.GEMINI_API_KEY) {
    noModel = 'no model keys in this shell (load your .env, or set HUNTERKIT_BASE_URL/API_KEY/MODELS)';
  }

  if (!noModel) {
    // Say where requests (and the key) go before anything is sent.
    const ep = describeEndpoint(useCompat ? process.env.HUNTERKIT_BASE_URL : undefined);
    if (ep.error) {
      console.error(`\x1b[31m✖ ${ep.error}\x1b[0m`);
      process.exitCode = 1;
      return;
    }
    console.log(dim(`Endpoint: ${ep.label}`));
    if (ep.warning) console.log(yellow(`⚠ ${ep.warning}`));
  } else {
    // Not an error: HunterKit is ready; only the model-backed commands are off.
    console.log(yellow(`ℹ Ready without a model — No model: ${noModel}.`));
    console.log(dim('  Works now: /routes, /openapi, /graphql, /har, /csp, /chains, /programs, /replay, /siblings, /authz (code-only), /findings, /finding, /advisories, /export, /trace, /taint. Off until you load keys and restart: /audit, /authz and free-text prompts.'));
  }

  const rl = readline.createInterface({ input, output });
  // Every typed or pasted line is queued; nothing is dropped while a command runs.
  const lines = new LineQueue(rl);
  const PROMPT = '\x1b[32mHunterKit>\x1b[0m ';
  rl.setPrompt(PROMPT);

  const tokenTracker = new TokenTracker();
  const onUsage = (u: { model: string; promptTokens: number; completionTokens: number; cachedTokens?: number }) =>
    tokenTracker.record(u);

  const permissionManager = new PermissionManager('default', makeApprover(lines));
  const toolManager = new ToolManager(permissionManager);
  toolManager.registerTool(new SemgrepTool());
  toolManager.registerTool(new ProjectFileReader());
  toolManager.registerTool(new DirectoryListTool());
  toolManager.registerTool(new PatchTool());

  const contextManager = new ContextManager(DEFAULT_SYSTEM_PROMPT);
  const skillManager = new SkillManager();
  const taintEngine = new TaintGraphEngine();

  // Strongest model first: models[0] is the only one trusted for security verdicts.
  const envModels = parseModels(process.env.HUNTERKIT_MODELS);
  const models = envModels.length ? envModels : DEFAULT_MODELS;
  // Without a model, a provider that always throws: nothing can silently pretend to have answered.
  const llmProvider: LLMProvider = noModel
    ? { generateCompletion: async () => { throw new Error(`no model configured — ${noModel}`); } }
    : useCompat
      ? new OpenAICompatProvider({ models: envModels })
      : new GeminiProvider({ models });
  console.log(dim(noModel ? '' : `Models: ${models.join(' → ')} (first = primary)\n`));

  // Permissions are enforced inside ToolManager — not passed to AgentLoop, to avoid double prompts.
  const agent = new AgentLoop(toolManager, contextManager, llmProvider, {
    securityMode: true,
    systemPrompt: DEFAULT_SYSTEM_PROMPT,
    onUsage
  });
  // /audit shows imported helper definitions and double-checks every GAP (one extra request each).
  // HUNTERKIT_HELPERS=0 / HUNTERKIT_VERIFY_GAPS=0 turn them off (e.g. to save tokens).
  const reviewer = new FileReviewer(llmProvider, {
    onUsage,
    helperContext: process.env.HUNTERKIT_HELPERS !== '0',
    verifyGaps: process.env.HUNTERKIT_VERIFY_GAPS !== '0'
  });

  // Leads from /audit are kept in HunterKit's own findings/ (git-ignored), never in the audited project.
  const findingsDir = defaultFindingsDir();
  const findings = new FindingsStore(findingsDir);
  const programs = new ProgramStore(defaultProgramsDir());
  // Caller tracing reads the project through the same root-locked reader as /audit.
  const traceReader = new ProjectFileReader(process.cwd());
  const projectFiles = async () => {
    const { files, truncated } = await reviewer.listFiles('.', 5000);
    if (truncated) console.log(dim('   (project has more than 5000 source files — searching the first 5000)'));
    return files;
  };
  const read = (p: string) => traceReader.execute({ filePath: p });
  const makeTracer = async (files?: string[]) => {
    const fs_ = files ?? (await projectFiles());
    return (file: string, line: number) => traceCallers(file, line, { files: fs_, read });
  };
  const makeSiblings = (files: string[]) => (file: string, flowText: string) => findSiblingGuards(file, flowText, { files, read });

  const taintSkill = await skillManager.loadSkill('code-auditing', 'taint-analysis');
  contextManager.appendHistory('user', `[Skill loaded: taint-analysis]\n${taintSkill}`);

  try {
    while (true) {
      const queuedBefore = lines.pending > 0;
      if (!queuedBefore) rl.prompt();
      const raw = await lines.next();
      if (raw === null) break; // input closed (Ctrl+D)
      const trimmed = raw.trim();
      if (!trimmed) continue;
      // A pasted line runs after the one before it finishes: show which one is running now.
      if (queuedBefore) console.log(`${PROMPT}${trimmed}  ${dim('(queued)')}`);
      const lower = trimmed.toLowerCase();
      const arg = trimmed.slice(trimmed.indexOf(' ') + 1).trim();
      const hasArg = trimmed.includes(' ') && arg.length > 0;

      if (lower === 'exit' || lower === 'quit') {
        console.log(yellow('\n📊 Session token usage:'));
        console.table(tokenTracker.getSummary());
        break;
      }

      if (lower === '/cost') {
        console.log(yellow('\n📊 Session token usage (from API responses):'));
        console.table(tokenTracker.getSummary());
        console.log('');
        continue;
      }

      if (lower.startsWith('/audit') && noModel) {
        console.log(`❌ /audit needs a model — ${noModel}.\n`);
        continue;
      }

      if (lower.startsWith('/audit')) {
        const target = hasArg ? arg : './src';
        console.log(`\n🛡️ [Review]: per-file data-flow review of '${target}' (read-only)...`);
        try {
          const report = await reviewer.review(target);
          console.log(formatReport(report));
          try {
            // Same root the reviewer resolved files against (its default rootDir is the cwd).
            const root = await fs.realpath(process.cwd());
            // Code-only context for each lead: who calls it, and which other checks the project has.
            // HOLDS flows get the sibling check too: it can raise a lead the model missed.
            const hasFlows = report.files.some((f) => f.flows.some((x) => x.grounded));
            const files = hasFlows && process.env.HUNTERKIT_TRACE !== '0' ? await projectFiles() : undefined;
            const annotate = files ? { trace: await makeTracer(files), siblings: makeSiblings(files), siblingsOnHolds: true } : {};
            console.log('\n' + formatSaveSummary(await findings.saveReport(root, report, annotate), findingsDir));
          } catch (err: any) {
            console.log(`❌ Findings NOT saved: ${err?.message ?? err}`);
          }
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}`);
        }
        console.log('');
        continue;
      }

      if (lower === '/findings' || lower.startsWith('/findings ')) {
        try {
          const st = hasArg ? arg.toLowerCase() : undefined;
          if (st && !STATUSES.includes(st as FindingStatus)) throw new Error(`Unknown status "${st}". Use one of: ${STATUSES.join(', ')}`);
          const { findings: list, unreadable } = await findings.list(st as FindingStatus | undefined);
          console.log('\n' + formatList(list, unreadable) + '\n');
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/finding' || lower.startsWith('/finding ')) {
        try {
          const [idArg, statusArg, ...noteWords] = hasArg ? arg.split(/\s+/) : [];
          if (!idArg) throw new Error('Usage: /finding <id> [<status> <note>]');
          if (!statusArg) {
            const f = await findings.get(await findings.resolve(idArg));
            console.log('\n' + (f ? formatFinding(f) : `No finding ${idArg}`) + '\n');
          } else {
            const f = await findings.setStatus(idArg, statusArg.toLowerCase() as FindingStatus, noteWords.join(' '));
            console.log(`\n✔ ${f.id} is now ${f.status}\n`);
          }
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/advisories' || lower.startsWith('/advisories ')) {
        try {
          const parts = hasArg ? arg.split(/\s+/) : [];
          const flag = (name: string) => { const i = parts.indexOf(name); return i >= 0 ? parts[i + 1] : undefined; };
          // A program name may have spaces ("U.S. Dept Of Defense"): everything up to the next --flag.
          const program = (() => { const i = parts.indexOf('--program'); return i >= 0 ? parts.slice(i + 1).join(' ').split(/\s--/)[0]!.trim() || undefined : undefined; })();
          const idArg = parts[0];
          if (!idArg || idArg.startsWith('--')) throw new Error('Usage: /advisories <id> [--pkg name] [--repo owner/repo] [--program "HackerOne program"]');
          const f = await findings.get(await findings.resolve(idArg));
          if (!f) throw new Error(`No finding ${idArg}`);
          // Package name/version from the package.json nearest the flagged file (server/, packages/*…), read root-locked like /audit.
          const reader = new ProjectFileReader(f.root);
          const pj = await projectPackage(f.file, (p) => reader.execute({ filePath: p }));
          const pkgName = pj?.name;
          const version = pj?.version;
          if (pj && pj.at !== 'package.json') console.log(dim(`\n   package.json: ${clean(pj.at, 120)} (nearest the flagged file)`));
          const pkg = flag('--pkg') ?? pkgName;
          const repo = flag('--repo') ?? (await gitRemote(f.root)) ?? undefined;
          console.log(dim(`\n   looking up: ${[pkg && `npm package ${pkg}`, repo && `repo ${repo}`].filter(Boolean).join(' + ') || 'nothing'}${version ? `, project version ${version}` : ''}`));
          // One answer for both lookups and /export: the flagged code decides the kind, not sibling files.
          const topics = findingTopics(f);
          const r = await checkAdvisories(
            { file: f.file, code: f.code, sink: f.sink, reason: f.reason, fn: f.reach?.function ?? null,
              callers: [...new Set((f.reach?.chains ?? []).flat().filter((c) => !c.loose).map((c) => c.inFunction).filter((n): n is string => Boolean(n)))],
              topics },
            { ...(pkg ? { pkg } : {}), ...(repo ? { repo } : {}), ...(version ? { version } : {}), ...(process.env.GITHUB_TOKEN ? { token: process.env.GITHUB_TOKEN } : {}) }
          );
          await findings.setAdvisories(f.id, r);
          // Second source, optional: publicly disclosed HackerOne reports on this program (HexBrain).
                    const d = await checkDisclosed(
            { file: f.file, fn: f.reach?.function ?? null, ...(f.route ? { routePath: f.route.path } : {}), topics },
            { ...(program ? { program } : {}), ...(process.env.HEXBRAIN_API_KEY ? { key: process.env.HEXBRAIN_API_KEY.trim() } : {}) }
          );
          await findings.setDisclosed(f.id, d);
          console.log(`\n${f.id}  ${f.route ? `${f.route.method} ${clean(f.route.path, 80)}  ` : ''}${clean(f.file, 100)}:${f.line}\n${formatAdvisories(r, clean).join('\n')}\n${formatDisclosed(d, clean).join('\n')}\n`);
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/export' || lower.startsWith('/export ')) {
        try {
          const parts = hasArg ? arg.split(/\s+/) : [];
          const idArg = parts[0];
          if (!idArg || idArg.startsWith('--')) throw new Error('Usage: /export <id> [--program name] [--repo owner/repo]');
          const flagValue = (name: string) => {
            const i = parts.indexOf(name);
            return i >= 0 ? parts.slice(i + 1).join(' ').split(/\s--/)[0]!.trim() || undefined : undefined;
          };
          const f = await findings.get(await findings.resolve(idArg));
          if (!f) throw new Error(`No finding ${idArg}`);
          const repo = flagValue('--repo') ?? (await gitRemote(f.root)) ?? undefined;
          const program = flagValue('--program');
          const input = buildDraftInput(f, { ...(repo ? { repo } : {}), ...(program ? { program } : {}) });
          const out = await findings.writeDraftInput(f.id, input);
          const rel = path.relative(process.cwd(), out);
          const py = path.resolve(__dirname, '..', 'hunterkit.py');
          console.log(`\n✔ Draft input written: ${out}`);
          console.log(dim('   Repro steps and impact are left empty on purpose: the drafter marks them [TODO]. Fill them from your own PoC.'));
          console.log(`   Next: python ${py} draft ${rel.startsWith('..') ? out : rel} -o ${out.replace(/\.draft-input\.json$/, '.report.md')}\n`);
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/har' || lower.startsWith('/har ')) {
        try {
          // The hunter's own capture: a path they typed, read once, nothing sent and nothing saved.
          const { file, scope: scopeArg, all, js, program } = parseHarCommand(hasArg ? arg : '');
          let scope = scopeArg;
          let prof = null as Awaited<ReturnType<typeof programs.get>>;
          if (program) {
            prof = await programs.get(program);
            if (!prof) throw new Error(`No program "${program}". Add it: /program add ${program} --scope host[,host]`);
            scope = [...new Set([...scopeArg, ...prof.scope])];
            if (!scope.length) throw new Error(`Program "${program}" has no scope yet. /program add ${program} --scope host[,host]`);
          }
          const har = await readHar(file);
          const m = mapHar(har, scope);
          let text = formatHar(m, clean, { all });
          if (js && scope.length) {
            const seen = new Set(m.routes.map((r) => r.path));
            text += '\n' + formatScriptSurface(scriptSurface(har, scope, seen), clean, { all });
          }
          if (prof && prof.outOfScope.length) {
            const bad = [...new Set(m.hosts.map((h) => h.host))].filter((h) => classifyHost(h, prof!) === 'out');
            if (bad.length) text += `\n  ⚠ OUT OF SCOPE in this capture — do not test: ${bad.map((h) => clean(h, 60)).join(', ')}`;
          }
          console.log('\n' + text + '\n');
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/csp' || lower.startsWith('/csp ')) {
        try {
          // Offline, like /har: read the CSP the hunter captured, list the domains the target trusts.
          const words = hasArg ? tokenize(arg) : [];
          let file: string | undefined, programName: string | undefined;
          for (let i = 0; i < words.length; i++) {
            const w = words[i]!;
            if (w === '--program') { const v = words[++i]; if (!v || v.startsWith('--')) throw new Error('--program needs a name'); programName = v; }
            else if (w.startsWith('--')) throw new Error(`Unknown option ${w}. Usage: /csp <file.har|file.txt> [--program <name>]`);
            else if (!file) file = w; else throw new Error(`Unexpected ${w}. Usage: /csp <file.har|file.txt> [--program <name>]`);
          }
          if (!file) throw new Error('Usage: /csp <file.har|file.txt> [--program <name>]   (a DevTools HAR, or a text file with the CSP header pasted in; offline, nothing sent)');
          let prof = null as Awaited<ReturnType<typeof programs.get>>;
          if (programName) {
            prof = await programs.get(programName);
            if (!prof) throw new Error(`No program "${programName}". Add it: /program add ${programName} --scope host[,host]`);
          }
          const rows = await readCspInput(file);
          console.log('\n' + formatCsp(rows, { ...(prof ? { program: prof } : {}), clean }) + '\n');
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/chains' || lower.startsWith('/chains ')) {
        try {
          // Offline, like /har: find where an id a route returns is accepted by another route (a chain lead).
          const words = hasArg ? tokenize(arg) : [];
          let file: string | undefined, programName: string | undefined, mermaid = false;
          for (let i = 0; i < words.length; i++) {
            const w = words[i]!;
            if (w === '--mermaid') mermaid = true;
            else if (w === '--program') { const v = words[++i]; if (!v || v.startsWith('--')) throw new Error('--program needs a name'); programName = v; }
            else if (w.startsWith('--')) throw new Error(`Unknown option ${w}. Usage: /chains <file.har> [--program <name>] [--mermaid]`);
            else if (!file) file = w; else throw new Error(`Unexpected ${w}. Usage: /chains <file.har> [--program <name>] [--mermaid]`);
          }
          if (!file) throw new Error('Usage: /chains <file.har> [--program <name>] [--mermaid]   (a DevTools HAR; offline — finds ids one route returns that another accepts)');
          let prof = null as Awaited<ReturnType<typeof programs.get>>;
          if (programName) {
            prof = await programs.get(programName);
            if (!prof) throw new Error(`No program "${programName}". Add it: /program add ${programName} --scope host[,host]`);
          }
          const har = await readHar(file);
          const g = buildChainGraph(har);
          console.log('\n' + (mermaid ? chainsToMermaid(g) : formatChains(g, { ...(prof ? { program: prof } : {}), clean })) + '\n');
          if (prof && prof.outOfScope.length) {
            const bad = [...new Set([...g.nodes.values()].map((n) => n.host))].filter((h) => classifyHost(h, prof!) === 'out');
            if (bad.length) console.log(`  ⚠ OUT OF SCOPE in this capture — do not test: ${bad.map((h) => clean(h, 60)).join(', ')}\n`);
          }
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/programs') {
        try { console.log('\n' + formatProgramList(await programs.list()) + '\n'); }
        catch (err: any) { console.log(`❌ ${err?.message ?? err}\n`); }
        continue;
      }

      if (lower === '/program' || lower.startsWith('/program ')) {
        try {
          const words = hasArg ? tokenize(arg) : [];
          const sub = words[0];
          if (!sub) { console.log('\n' + formatProgramList(await programs.list()) + '\n'); continue; }
          if (sub === 'add') {
            const { name, patch } = parseProgramAdd(words.slice(1));
            const saved = await programs.save(name, patch);
            console.log(`\nSaved program "${saved.name}".\n${formatProgram(saved)}\n`);
          } else if (sub === 'rm' || sub === 'remove' || sub === 'delete') {
            const name = words[1];
            if (!name) throw new Error('Usage: /program rm <name>');
            console.log(await programs.delete(name) ? `\nRemoved program "${name}".\n` : `\nNo program "${name}".\n`);
          } else {
            const prof = await programs.get(sub);
            console.log(prof ? `\n${formatProgram(prof)}\n` : `\nNo program "${clean(sub, 60)}". Add it: /program add ${clean(sub, 40)} --scope host[,host]\n`);
          }
        } catch (err: any) { console.log(`❌ ${err?.message ?? err}\n`); }
        continue;
      }

      if (lower === '/replay' || lower.startsWith('/replay ')) {
        try {
          // The one command that sends. Fail closed: a program (scope) is required; only GET + in-scope go.
          const words = hasArg ? tokenize(arg) : [];
          let file: string | undefined, programName: string | undefined, send = false, writes = false, step = false;
          for (let i = 0; i < words.length; i++) {
            const w = words[i]!;
            if (w === '--send') send = true;
            else if (w === '--writes') writes = true;
            else if (w === '--step') step = true;
            else if (w === '--program') { const v = words[++i]; if (!v || v.startsWith('--')) throw new Error('--program needs a name'); programName = v; }
            else if (w.startsWith('--')) throw new Error(`Unknown option ${w}. Usage: /replay <file.har> --program <name> [--send] [--writes] [--step]`);
            else if (!file) file = w; else throw new Error(`Unexpected ${w}. Usage: /replay <file.har> --program <name> [--send] [--writes] [--step]`);
          }
          if (!file) throw new Error('Usage: /replay <file.har> --program <name> [--send] [--writes] [--step]   (capture the HAR as account A; B\'s session from $HUNTERKIT_REPLAY_SESSION)');
          if (!programName) throw new Error('--program is required: /replay needs a scope so it can fail closed. /program add <name> --scope host[,host]');
          const prof = await programs.get(programName);
          if (!prof) throw new Error(`No program "${programName}". Add it: /program add ${programName} --scope host[,host]`);
          if (!prof.scope.length) throw new Error(`Program "${programName}" has no scope. /program add ${programName} --scope host[,host]`);
          const har = await readHar(file);
          const plan = planReplay(replayCandidates(har), prof, { writes });
          console.log('\n' + formatPlan(plan, prof.name, clean));
          const sendable = plan.filter((p) => p.send);
          if (!send) { console.log(''); continue; }
          if (!sendable.length) { console.log('\n   Nothing in scope to send. Add the host to the program scope, or capture in-scope requests.\n'); continue; }
          const session = (process.env.HUNTERKIT_REPLAY_SESSION ?? '').trim();
          if (!session) { console.log('\n❌ --send needs account B\'s session in $HUNTERKIT_REPLAY_SESSION (never the command line). In a shell: read -rs HUNTERKIT_REPLAY_SESSION && export HUNTERKIT_REPLAY_SESSION  — then type e.g.  Cookie: session=...\n'); continue; }
          const writeN = sendable.filter((p) => p.candidate.method !== 'GET').length;
          const hostList = [...new Set(sendable.map((p) => p.candidate.host))].join(', ');
          console.log(yellow(`\n⚠️  This SENDS ${sendable.length} request(s) to ${clean(hostList, 80)} as account B, plus one no-session each, paced to ${prof.rateLimit ? `${prof.rateLimit.requests}/${prof.rateLimit.perSeconds}s` : 'no stored limit'}.`));
          if (writeN) console.log(yellow(`   ${writeN} of them CHANGE STATE (writes) — they can modify or delete account A's data. Only with test accounts you own.`));
          if (step) console.log(dim('   --step: you will approve each request individually.'));
          console.log(yellow('   Only do this on a program you are authorised for, with test accounts you own.'));
          process.stdout.write(yellow(`   Type "${writeN ? 'yes write' : 'yes'}" to send: `));
          const ok = ((await lines.nextFresh()) ?? '').trim() === (writeN ? 'yes write' : 'yes');
          if (!ok) { console.log('   Cancelled — nothing sent.\n'); continue; }
          const realFetch: FetchLike = (url, init) => fetch(url, { method: init.method, headers: init.headers, ...(init.body ? { body: init.body } : {}), signal: AbortSignal.timeout(20000) }) as any;
          const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
          const logLines: string[] = [`# replay ${prof.name} ${new Date().toISOString()} — sessions redacted`];
          const approve = step ? async (c: typeof plan[number]['candidate'], i: number, total: number) => {
            process.stdout.write(yellow(`   [${i + 1}/${total}] send ${c.method} ${clean(c.host + c.path, 70)} ? ("yes" to send, anything else skips): `));
            return ((await lines.nextFresh()) ?? '').trim() === 'yes';
          } : undefined;
          const results = await runReplay(plan, { fetchFn: realFetch, sleep, session, required: prof.headers, ...(prof.rateLimit ? { rate: prof.rateLimit } : {}), ...(approve ? { approve } : {}),
            onStep: (r) => {
              if (r.verdict !== 'SKIPPED' || r.detail.includes('declined')) console.log(`   ${r.verdict.padEnd(10)} ${r.candidate.method} ${clean(r.candidate.host + r.candidate.path, 70)}${r.detail.includes('declined') ? ' (skipped)' : ''}`);
              logLines.push(`${r.verdict}\t${r.candidate.method} ${r.candidate.host + r.candidate.path}\t${r.detail}\t[sent: ${redactHeaders(r.candidate.headers)}]`);
            } });
          console.log('\n' + formatResults(results, clean));
          // Auto-save the hits (IDOR / NO_AUTH) as findings, keyed like authz so a replay confirms an existing lead.
          const hits = replayLeads(results);
          if (hits.length) {
            try {
              const saveRoot = await fs.realpath(process.cwd());
              console.log('\n' + formatSaveSummary(await findings.saveRouteLeads(saveRoot, hits), findingsDir));
            } catch (err: any) { console.log(dim(`   (findings not saved: ${err?.message ?? err})`)); }
          }
          try {
            await fs.mkdir(findingsDir, { recursive: true, mode: 0o700 });
            const logPath = `${findingsDir}/replay-${Date.now()}.log`;
            await fs.writeFile(logPath, logLines.join('\n') + '\n', { mode: 0o600 });
            console.log(dim(`   log (redacted): ${logPath}`));
          } catch (err: any) { console.log(dim(`   (could not write log: ${err?.message ?? err})`)); }
          console.log('');
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/openapi' || lower.startsWith('/openapi ')) {
        try {
          if (!hasArg) throw new Error('Usage: /openapi <file.json>   (OpenAPI 3 or Swagger 2 JSON; convert YAML to JSON first)');
          const doc = await readJsonSpec(arg.trim());
          console.log('\n' + formatOpenApi(parseOpenApi(doc), clean) + '\n');
        } catch (err: any) { console.log(`❌ ${err?.message ?? err}\n`); }
        continue;
      }

      if (lower === '/graphql' || lower.startsWith('/graphql ')) {
        try {
          if (!hasArg) throw new Error('Usage: /graphql <introspection.json>   (save the result of a GraphQL introspection query)');
          const doc = await readJsonSpec(arg.trim());
          console.log('\n' + formatGraphQL(parseGraphQL(doc), clean) + '\n');
        } catch (err: any) { console.log(`❌ ${err?.message ?? err}\n`); }
        continue;
      }

      if (lower === '/routes' || lower.startsWith('/routes ')) {
        try {
          const words = hasArg ? arg.split(/\s+/) : [];
          const all = words.includes('--all');
          const target = words.filter((w) => w !== '--all')[0] ?? '.';
          const { files, truncated } = await reviewer.listFiles(target, 8000, ROUTE_EXT);
          if (truncated) console.log(dim('   (more than 8000 files — searching the first 8000)'));
          const r = await mapRoutes({ files, read: (p) => traceReader.execute({ filePath: p }) });
          console.log('\n' + formatRoutes(r, clean, { all }) + '\n');
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/siblings' || lower.startsWith('/siblings ')) {
        try {
          const words = hasArg ? arg.split(/\s+/) : [];
          const bad = words.find((w) => w.startsWith('-'));
          if (bad) throw new Error(`Unknown option ${bad}. Usage: /siblings [path]`);
          const target = words[0] ?? '.';
          const { files } = await reviewer.listFiles(target, 8000, ROUTE_EXT);
          const map = await mapRoutes({ files, read });
          const routes = siblingCandidates(map.routes);
          if (!routes.length) {
            console.log(`\n⚠ Nothing compared: ${map.routes.length} route(s) found under ${target === '.' ? 'the start folder' : target} (${process.cwd()}), none take an object id.\n`);
            continue;
          }
          // Many routes call the same services: read each file once.
          const memo = new Map<string, Promise<string>>();
          const cached = (p: string) => { if (!memo.has(p)) memo.set(p, read(p)); return memo.get(p)!; };
          const checks = await Promise.all(routes.map((r) => routeChecks(r, cached)));
          const gaps = siblingGaps(checks);
          console.log('\n' + formatSiblings(checks, gaps, clean));
          const { leads, reviewed } = siblingLeads(checks, gaps);
          const saveRoot = await fs.realpath(process.cwd());
          console.log(formatSaveSummary(await findings.saveRouteLeads(saveRoot, leads, reviewed), findingsDir) + '\n');
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if ((lower === '/authz' || lower.startsWith('/authz ')) && noModel) {
        try {
          const { target, all } = parseAuthzCommand(hasArg ? arg : '');
          const { files } = await reviewer.listFiles(target, 8000, ROUTE_EXT);
          const map = await mapRoutes({ files, read });
          const picked = authzCandidates(map.routes, { all });
          const none = noCandidatesMessage({ routes: map.routes.length, scanned: map.scanned, withId: map.routes.filter((x) => objectRefs(x).length).length, all, root: process.cwd(), target });
          if (none) { console.log(`\n⚠ ${none}\n`); continue; }
          console.log(`\n🛡️ [Authz — code only, no model]: ${picked.length} route(s) that take an object id. Flags handlers with NO access check; load keys for the full CHECKED / NO_OWNERSHIP judgement.`);
          const results = await codeOnlyAuthz(picked, read);
          console.log('\n' + formatCodeAuthz(results, clean));
          const { leads, reviewed } = codeAuthzLeads(results);
          const saveRoot = await fs.realpath(process.cwd());
          console.log(formatSaveSummary(await findings.saveRouteLeads(saveRoot, leads, reviewed), findingsDir) + '\n');
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/authz' || lower.startsWith('/authz ')) {
        try {
          const { target, max, all, delay, parallel } = parseAuthzCommand(hasArg ? arg : '');
          const { files } = await reviewer.listFiles(target, 8000, ROUTE_EXT);
          const map = await mapRoutes({ files, read });
          const picked = authzCandidates(map.routes, { all });
          const none = noCandidatesMessage({ routes: map.routes.length, scanned: map.scanned, withId: map.routes.filter((x) => objectRefs(x).length).length, all, root: process.cwd(), target });
          if (none) { console.log(`\n⚠ ${none}\n`); continue; }
          const todo = picked.slice(0, max);
          console.log(`\n🛡️ [Authz]: ${todo.length} of ${picked.length} route(s)${all ? '' : ' that take an object id (path, query or body)'} — one request each (login-only routes first, admin-only last)` +
            (picked.length > max ? `; the rest: --max ${picked.length}` : ''));
          const authz = new AuthzReviewer(llmProvider, { onUsage, log: (m) => console.log(dim(m)) });
          const results: AuthzResult[] = await reviewRoutes(authz, todo, read, {
            concurrency: parallel,
            delayMs: delay * 1000,
            onRoute: (k, route) => console.log(dim(`   ${k + 1}/${todo.length} ${route.method} ${clean(route.path, 70)}`)),
            log: (m) => console.log(dim(m))
          });
          console.log('\n' + formatAuthz(results, clean));
          const { leads, reviewed } = authzLeads(results);
          const saveRoot = await fs.realpath(process.cwd());
          console.log(formatSaveSummary(await findings.saveRouteLeads(saveRoot, leads, reviewed), findingsDir) + '\n');
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/trace' || lower.startsWith('/trace ')) {
        try {
          const m = hasArg ? arg.match(/^(.+):(\d+)$/) : null;
          if (!m) throw new Error('Usage: /trace <file>:<line>   e.g. /trace src/image.js:90');
          const r = await (await makeTracer())(m[1]!, Number(m[2]));
          console.log(`\n${clean(m[1]!, 120)}:${m[2]}\n${formatReach(r, clean).join('\n')}\n`);
        } catch (err: any) {
          console.log(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower.startsWith('/taint')) {
        const target = hasArg ? arg : './src/tools/ProjectFileReader.ts';
        console.log(`\n🔍 [Sink Scanner]: pattern-matching '${target}' for dangerous sinks...`);
        const results = await taintEngine.scanFile(target);
        if (results.length === 0) {
          console.log(`✅ No known sink patterns in '${target}' (this does not mean the file is safe).\n`);
        } else {
          console.log(`🚨 ${results.length} candidate sink(s) — unverified:`);
          console.table(results);
          contextManager.appendHistory(
            'user',
            `[Sink scanner candidates for ${target} — pattern matches, not confirmed flows]:\n${JSON.stringify(results, null, 2)}`
          );
        }
        continue;
      }

      if (noModel) {
        console.log(`❌ Prompts need a model — ${noModel}. Type a /command, or exit and load your keys.\n`);
        continue;
      }
      contextManager.appendHistory('user', trimmed);
      console.log(dim('\n🔄 Running main agent loop...'));
      await agent.runAutonomousLoop(6);
      console.log('');
    }
  } finally {
    rl.close();
  }
}

runCLI().catch((err) => {
  console.error('Fatal:', err?.message ?? err);
  process.exitCode = 1;
});
