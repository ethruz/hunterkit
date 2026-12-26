import fs from 'fs/promises';
import path from 'path';
import readline from 'readline/promises';
import { stdin as input, stdout as output } from 'process';
import { ToolManager } from './engine/ToolManager';
import { ContextManager } from './engine/ContextManager';
import { SkillManager } from './engine/SkillManager';
import { AgentLoop, DEFAULT_SYSTEM_PROMPT } from './engine/AgentLoop';
import type { ProviderStatus } from './engine/ChatCompletionsProvider';
import { GeminiProvider, DEFAULT_MODELS } from './engine/GeminiProvider';
import { describeEndpoint, OpenAICompatProvider, parseModels } from './engine/OpenAICompatProvider';
import type { LLMProvider } from './engine/AgentLoop';
import { PermissionManager, Approver } from './engine/PermissionManager';
import { TokenTracker } from './engine/TokenTracker';
import { FileReport, FileReviewer, formatReport, ReviewReport, ROUTE_EXT, STOPPED_BY_USER } from './engine/FileReviewer';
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
import { clean, defaultFindingsDir, FindingsStore, FindingStatus, formatFinding, formatList, formatSaveSummary, SaveSummary, STATUSES } from './engine/FindingsStore';
import { classifyHost, defaultProgramsDir, formatProgram, formatProgramList, parseProgramAdd, ProgramStore, tokenize } from './engine/Programs';
import { FetchLike, formatPlan, formatResults, planReplay, redactHeaders, replayCandidates, replayLeads, runReplay } from './engine/ReplayEngine';
import { formatGraphQL, formatOpenApi, parseGraphQL, parseOpenApi, readJsonSpec } from './engine/ApiSpec';
import { formatCsp, readCspInput } from './engine/CspRecon';
import { buildChainGraph, chainsToMermaid, formatChains } from './engine/ChainGraph';
import { defaultStateDir, formatCoverage, formatScan, nextFiles, parseScanCommand, REVIEWED, SCAN_MAX_BYTES, scanProject, ScanStore } from './engine/ProjectScan';
import { duration, Progress } from './ui/progress';
import { fileLine, formatCompact, savedLine, shortError } from './ui/results';
import { findCommand, formatCommandHelp, formatHelp, suggest } from './ui/help';
import { colorSupported, isThemeName, loadTheme, saveTheme, stripControl, Theme, THEME_NAMES } from './ui/theme';
import { SemgrepTool } from './tools/SemgrepTool';
import { ProjectFileReader } from './tools/ProjectFileReader';
import { DirectoryListTool } from './tools/DirectoryListTool';
import { PatchTool } from './tools/PatchTool';

const stateDir = defaultStateDir();
const chosenTheme = loadTheme(stateDir);
const theme = new Theme(chosenTheme.name);
const dim = (s: string) => theme.paint('dim', s);
const yellow = (s: string) => theme.paint('warn', s);
/** Prints plain text from the engine: control characters removed, then coloured. */
const say = (s = '') => console.log(theme.text(s));

/** HUNTERKIT_VERBOSE=1 brings back every request, wait and chunk line. */
const verbose = (process.env.HUNTERKIT_VERBOSE ?? '') !== '' && process.env.HUNTERKIT_VERBOSE !== '0';
const progress = new Progress(theme);
const note = (s: string) => progress.note(theme.text(s));
/** Engine chatter: shown only in verbose mode, except what needs the user to act. */
const engineLog = (m: string) => {
  if (verbose) progress.note(dim(m));
  else if (/^⛔/u.test(m.trim()) || /model not found/i.test(m)) note(`⚠ ${stripControl(m).replace(/^\s*\S+\s*/u, '')}`);
};
const onStatus = (s: ProviderStatus) => { if (s.kind === 'wait') progress.wait(s.ms, 'waiting for the rate limit'); else progress.wait(0, ''); };

/** Files per save during /scan --audit. */
const SCAN_BATCH = 5;

const costLines = (s: ReturnType<TokenTracker['getSummary']>) =>
  [`  requests : ${s.totalRequests}`, `  input    : ${s.promptTokens} tokens (${s.cachedPromptTokens} from cache)`, `  output   : ${s.completionTokens} tokens`, `  cost     : about ${s.estimatedCostUSD} at small-model prices`].join('\n');

/** Shows the human exactly what the model wants to run. Only the literal word "yes" approves. */
function makeApprover(lines: LineQueue): Approver {
  return async (toolName, args) => {
    const a: any = args ?? {};
    progress.pause();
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
    progress.resume();
    return answer === 'yes';
  };
}

async function runCLI() {
  console.clear();
  const bar = theme.paint('accent', '│');
  console.log(`\n  ${bar} ${theme.paint('title', '⚡ HunterKit')}  ${dim('finds leads; you prove them')}`);
  console.log(`  ${bar} ${dim('project')}  ${theme.paint('path', stripControl(process.cwd()))}`);
  console.log(`  ${bar} ${dim('start')}    ${['/scan', '/routes', '/siblings'].map((x) => theme.paint('accent', x)).join('  ')}   ${dim('all commands:')} ${theme.paint('accent', '/help')}\n`);
  if (chosenTheme.note) say(`⚠ ${chosenTheme.note}`);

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
      console.error(theme.text(`✖ ${ep.error}`));
      process.exitCode = 1;
      return;
    }
    console.log(dim(`Endpoint: ${ep.label}`));
    if (ep.warning) console.log(yellow(`⚠ ${ep.warning}`));
  } else {
    // Not an error: HunterKit is ready; only the model-backed commands are off.
    console.log(yellow(`ℹ Ready without a model — No model: ${noModel}.`));
    console.log(dim('  Works now: /routes, /siblings, /scan and everything in /help not marked [model].'));
  }

  const rl = readline.createInterface({ input, output });
  // Every typed or pasted line is queued; nothing is dropped while a command runs.
  const lines = new LineQueue(rl);
  const PROMPT = () => `${theme.paint('prompt', 'HunterKit>')} `;
  rl.setPrompt(PROMPT());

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
      ? new OpenAICompatProvider({ models: envModels, log: engineLog, onStatus })
      : new GeminiProvider({ models, log: engineLog, onStatus });
  // A long /scan --audit waits for the strongest model instead of switching: a fallback's answer
  // would not count as a review anyway.
  const patient = { models: models.slice(0, 1), retriesPerModel: 8, rateLimitCooldownMs: 0, log: engineLog, onStatus };
  const patientProvider: LLMProvider = noModel ? llmProvider : useCompat ? new OpenAICompatProvider(patient) : new GeminiProvider(patient);
  console.log(dim(noModel ? '' : `Models: ${models.join(' → ')} (first = primary)\n`));

  /** The agent's own log, shortened: what it opens, and its answer. */
  const agentLog = (m: string) => {
    if (verbose) return progress.note(m);
    const t = m.trim();
    const tool = /^🤖 \[Tool Executing\]: (\S+) (.*)$/su.exec(t);
    if (tool) {
      const what = clean(tool[2]!.replace(/["{}]/g, '').replace(/^\w+:/, ''), 70);
      progress.set(`${tool[1]!.replace(/_/g, ' ')} ${what}`);
      return note(`  · ${tool[1]!.replace(/_/g, ' ')} ${what}`);
    }
    if (/^── Step/u.test(t)) return progress.set('Thinking');
    note(t.replace(/^🎯 \[Final Response\] /u, '\n').replace(/^[↩↪]️?\s+.*$/su, ''));
  };

  // Permissions are enforced inside ToolManager — not passed to AgentLoop, to avoid double prompts.
  const agent = new AgentLoop(toolManager, contextManager, llmProvider, {
    securityMode: true,
    systemPrompt: DEFAULT_SYSTEM_PROMPT,
    onUsage,
    log: agentLog
  });
  // /audit shows imported helper definitions and double-checks every GAP (one extra request each).
  // HUNTERKIT_HELPERS=0 / HUNTERKIT_VERIFY_GAPS=0 turn them off (e.g. to save tokens).
  const reviewOptions = {
    onUsage,
    helperContext: process.env.HUNTERKIT_HELPERS !== '0',
    verifyGaps: process.env.HUNTERKIT_VERIFY_GAPS !== '0',
    maxFileBytes: SCAN_MAX_BYTES,
    log: engineLog
  };
  const reviewer = new FileReviewer(llmProvider, reviewOptions);
  const patientReviewer = new FileReviewer(patientProvider, reviewOptions);

  // Leads from /audit are kept in HunterKit's own findings/ (git-ignored), never in the audited project.
  const findingsDir = defaultFindingsDir();
  const findings = new FindingsStore(findingsDir);
  const scans = new ScanStore(stateDir);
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

  /** Full reports of the last review, for /details. */
  let lastReports: ReviewReport[] = [];

  /** Saves a review's leads with code-only context. Returns the summary, or null if saving failed. */
  const saveReview = async (report: ReviewReport) => {
    try {
      // Same root the reviewer resolved files against (its default rootDir is the cwd).
      const root = await fs.realpath(process.cwd());
      // Code-only context for each lead: who calls it, and which other checks the project has.
      // HOLDS flows get the sibling check too: it can raise a lead the model missed.
      const hasFlows = report.files.some((f) => f.flows.some((x) => x.grounded));
      const files = hasFlows && process.env.HUNTERKIT_TRACE !== '0' ? await projectFiles() : undefined;
      const annotate = files ? { trace: await makeTracer(files), siblings: makeSiblings(files), siblingsOnHolds: true } : {};
      const summary = await findings.saveReport(root, report, annotate);
      if (summary.failed.length) note(savedLine(summary));
      return summary;
    } catch (err: any) {
      note(`❌ Findings NOT saved: ${err?.message ?? err}`);
      return null;
    }
  };

  /** Ctrl+C during a review: stop after the current file. A second one quits. */
  let stopAsked = false;
  const reviewHooks = (from: number, total: number) => ({
    onStart: (file: string, i: number) => progress.set(`Reviewing ${file}  ${from + i + 1}/${total}`),
    onDone: (r: FileReport) => note(`  ${fileLine(r)}`),
    shouldStop: () => stopAsked
  });
  /** What a finished run prints: grouped gaps, what was saved, time and requests. */
  const showResults = (reports: ReviewReport[], saved: (SaveSummary | null)[], before: number, took: number) => {
    lastReports = reports;
    const all: ReviewReport = { target: '', files: reports.flatMap((r) => r.files), truncated: false, complete: true };
    say('\n' + formatCompact(all));
    const ok = saved.filter((x): x is SaveSummary => x !== null);
    const line = savedLine({ created: ok.flatMap((x) => x.created), updated: ok.flatMap((x) => x.updated), failed: [] });
    if (line) say(line);
    const s = tokenTracker.getSummary();
    console.log(dim(`  ${duration(took)} · ${s.totalRequests - before} request(s)`));
  };

  const taintSkill = await skillManager.loadSkill('code-auditing', 'taint-analysis');
  contextManager.appendHistory('user', `[Skill loaded: taint-analysis]\n${taintSkill}`);

  rl.on('SIGINT', () => {
    if (progress.running && !stopAsked) {
      stopAsked = true;
      note('⚠ Stopping after the current file. Ctrl+C again quits now; files already saved are kept.');
    } else if (progress.running) {
      progress.stop();
      process.exit(130);
    } else rl.close();
  });

  try {
    while (true) {
      const queuedBefore = lines.pending > 0;
      if (!queuedBefore) rl.prompt();
      const raw = await lines.next();
      if (raw === null) break; // input closed (Ctrl+D)
      const trimmed = raw.trim();
      if (!trimmed) continue;
      // A pasted line runs after the one before it finishes: show which one is running now.
      if (queuedBefore) console.log(`${PROMPT()}${trimmed}  ${dim('(queued)')}`);
      const lower = trimmed.toLowerCase();
      const arg = trimmed.slice(trimmed.indexOf(' ') + 1).trim();
      const hasArg = trimmed.includes(' ') && arg.length > 0;

      // A typo must not be sent to the model as a prompt.
      const word = trimmed.split(/\s+/)[0]!;
      if (/^\/[a-z][\w-]*$/i.test(word) && !findCommand(word)) {
        const near = suggest(word);
        say(`❌ Unknown command ${word}.${near ? ` Did you mean /${near}?` : ''} /help lists them all.\n`);
        continue;
      }

      if (lower === 'help' || lower === '?' || lower === '/help' || lower.startsWith('/help ')) {
        const topic = lower.startsWith('/help ') && hasArg ? arg : '';
        const x = topic ? findCommand(topic) : undefined;
        if (topic && !x) say(`❌ No command "${clean(topic, 40)}".${suggest(topic) ? ` Did you mean /${suggest(topic)}?` : ''}\n`);
        else console.log('\n' + (x ? formatCommandHelp(x, theme) : formatHelp(theme)) + '\n');
        continue;
      }

      if (lower === '/theme' || lower.startsWith('/theme ')) {
        const name = arg.toLowerCase();
        if (!hasArg) {
          console.log('');
          for (const n of THEME_NAMES) {
            const t = new Theme(n, theme.on || theme.name === 'plain' ? colorSupported() : false);
            console.log(`  ${n === theme.name ? '●' : '○'} ${t.paint('title', n.padEnd(8))} ${t.paint('bad', 'GAP')}  ${t.paint('warn', 'UNCLEAR')}  ${t.paint('ok', 'HOLDS')}  ${t.paint('accent', '/scan')}  ${t.paint('path', 'src/app.ts:42')}  ${t.paint('dim', 'quiet text')}`);
          }
          console.log(dim('\n  /theme <name> to switch. It is remembered.\n'));
        } else if (!isThemeName(name)) {
          say(`❌ No theme "${clean(name, 30)}". Themes: ${THEME_NAMES.join(', ')}\n`);
        } else {
          theme.use(name);
          rl.setPrompt(PROMPT());
          try { saveTheme(stateDir, name); say(`✔ Theme: ${name}\n`); }
          catch (err: any) { say(`⚠ Theme ${name} is on for this session only: ${err?.message ?? err}\n`); }
        }
        continue;
      }

      if (lower === '/scan' || lower.startsWith('/scan ')) {
        try {
          const o = parseScanCommand(hasArg ? arg : '');
          const root = await fs.realpath(process.cwd());
          if (o.reset) {
            await scans.reset(root);
            say('✔ Scan progress for this project cleared. Saved findings are untouched.\n');
            continue;
          }
          if (o.audit && noModel) throw new Error(`/scan --audit needs a model — ${noModel}. Plain /scan works without one`);
          const { files, truncated } = await reviewer.listFiles(o.target, 30000, ROUTE_EXT);
          if (!files.length) throw new Error(`No source files under ${o.target}`);
          if (truncated) say('⚠ More than 30000 source files: only the first 30000 are ranked. Point /scan at a subfolder.');
          progress.start(`Reading ${files.length} files`);
          const scan = await scanProject({ files, read });
          let state = await scans.load(root);
          const next = o.audit ? nextFiles(scan, state, o.audit) : [];
          if (!next.length) {
            progress.stop();
            say('\n' + formatScan(scan, state, { target: o.target, top: o.top, clean }) + '\n');
            if (o.audit) say('✔ Every reviewable file here has been reviewed, and none has changed since.\n');
            continue;
          }
          note(`\nReviewing the ${next.length} riskiest file(s) not reviewed yet — Ctrl+C stops after the current one.\n`);
          const before = tokenTracker.getSummary().totalRequests;
          const reports: ReviewReport[] = [];
          const saves: (SaveSummary | null)[] = [];
          stopAsked = false;
          // In small batches: findings first, then progress, so stopping a long run loses at most one batch.
          for (let i = 0; i < next.length && !stopAsked; i += SCAN_BATCH) {
            const batch = next.slice(i, i + SCAN_BATCH);
            const report = await patientReviewer.reviewFiles(`files ${i + 1}-${i + batch.length} of ${next.length}, by risk`, batch.map((f) => f.file), false, reviewHooks(i, next.length));
            reports.push(report);
            progress.set('Tracing callers and saving');
            const saved = await saveReview(report);
            saves.push(saved);
            const shas = new Map(batch.map((f) => [f.file, f.sha]));
            // Leads that could not be saved are not a review: those files stay in the queue.
            const done = report.files.filter((f) => f.trusted && REVIEWED.has(f.verdict));
            if (saved && !saved.failed.length) state = await scans.record(root, done.map((f) => ({ file: f.file, sha: shas.get(f.file)!, verdict: f.verdict, ...(f.model ? { model: f.model } : {}) })));
            if (!saved || saved.failed.length || report.files.some((f) => f.note === 'stopped after provider error' || f.note === STOPPED_BY_USER) || report.files.every((f) => f.verdict === 'ERROR')) break;
          }
          showResults(reports, saves, before, progress.stop());
          const tried = reports.flatMap((r) => r.files).filter((f) => f.verdict !== 'SKIPPED').length;
          if (tried < next.length) say(`⚠ ${next.length - tried} file(s) of this run left. /scan --audit carries on from here.`);
          say('\n' + formatCoverage(scan, state) + '\n');
        } catch (err: any) {
          progress.stop();
          say(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/details') {
        if (!lastReports.length) say('Nothing to show yet: /details has the full report of the last /audit or /scan --audit.\n');
        else say(lastReports.map((r) => formatReport(r)).join('\n') + '\n');
        continue;
      }

      if (lower === 'exit' || lower === 'quit') {
        console.log(yellow('\n📊 Session token usage:'));
        say(costLines(tokenTracker.getSummary()));
        break;
      }

      if (lower === '/cost') {
        console.log(yellow('\n📊 Session token usage (from API responses):'));
        say(costLines(tokenTracker.getSummary()));
        say('');
        continue;
      }

      if (lower.startsWith('/audit') && noModel) {
        say(`❌ /audit needs a model — ${noModel}.\n`);
        continue;
      }

      if (lower.startsWith('/audit')) {
        const target = hasArg ? arg : './src';
        const before = tokenTracker.getSummary().totalRequests;
        stopAsked = false;
        progress.start(`Reviewing ${target}`);
        try {
          const { files, truncated } = await reviewer.listFiles(target);
          const report = await reviewer.reviewFiles(target, files, truncated, reviewHooks(0, files.length));
          progress.set('Tracing callers and saving');
          const saved = await saveReview(report);
          showResults([report], [saved], before, progress.stop());
          if (truncated) say('⚠ Only the first 20 files were reviewed. /scan --audit works through a whole project.');
          else if (!report.complete) say('⚠ Not everything was reviewed by your main model — /details says what is missing.');
        } catch (err: any) {
          progress.stop();
          say(`❌ ${shortError(String(err?.message ?? err))}`);
        }
        console.log('');
        continue;
      }

      if (lower === '/findings' || lower.startsWith('/findings ')) {
        try {
          const st = hasArg ? arg.toLowerCase() : undefined;
          if (st && !STATUSES.includes(st as FindingStatus)) throw new Error(`Unknown status "${st}". Use one of: ${STATUSES.join(', ')}`);
          const { findings: list, unreadable } = await findings.list(st as FindingStatus | undefined);
          say('\n' + formatList(list, unreadable) + '\n');
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/finding' || lower.startsWith('/finding ')) {
        try {
          const [idArg, statusArg, ...noteWords] = hasArg ? arg.split(/\s+/) : [];
          if (!idArg) throw new Error('Usage: /finding <id> [<status> <note>]');
          if (!statusArg) {
            const f = await findings.get(await findings.resolve(idArg));
            say('\n' + (f ? formatFinding(f) : `No finding ${idArg}`) + '\n');
          } else {
            const f = await findings.setStatus(idArg, statusArg.toLowerCase() as FindingStatus, noteWords.join(' '));
            say(`\n✔ ${f.id} is now ${f.status}\n`);
          }
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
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
          say(`\n${f.id}  ${f.route ? `${f.route.method} ${clean(f.route.path, 80)}  ` : ''}${clean(f.file, 100)}:${f.line}\n${formatAdvisories(r, clean).join('\n')}\n${formatDisclosed(d, clean).join('\n')}\n`);
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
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
          say(`\n✔ Draft input written: ${out}`);
          console.log(dim('   Repro steps and impact are left empty on purpose: the drafter marks them [TODO]. Fill them from your own PoC.'));
          say(`   Next: python ${py} draft ${rel.startsWith('..') ? out : rel} -o ${out.replace(/\.draft-input\.json$/, '.report.md')}\n`);
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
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
          say('\n' + text + '\n');
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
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
          say('\n' + formatCsp(rows, { ...(prof ? { program: prof } : {}), clean }) + '\n');
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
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
          say('\n' + (mermaid ? chainsToMermaid(g) : formatChains(g, { ...(prof ? { program: prof } : {}), clean })) + '\n');
          if (prof && prof.outOfScope.length) {
            const bad = [...new Set([...g.nodes.values()].map((n) => n.host))].filter((h) => classifyHost(h, prof!) === 'out');
            if (bad.length) say(`  ⚠ OUT OF SCOPE in this capture — do not test: ${bad.map((h) => clean(h, 60)).join(', ')}\n`);
          }
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/programs') {
        try { say('\n' + formatProgramList(await programs.list()) + '\n'); }
        catch (err: any) { say(`❌ ${err?.message ?? err}\n`); }
        continue;
      }

      if (lower === '/program' || lower.startsWith('/program ')) {
        try {
          const words = hasArg ? tokenize(arg) : [];
          const sub = words[0];
          if (!sub) { say('\n' + formatProgramList(await programs.list()) + '\n'); continue; }
          if (sub === 'add') {
            const { name, patch } = parseProgramAdd(words.slice(1));
            const saved = await programs.save(name, patch);
            say(`\nSaved program "${saved.name}".\n${formatProgram(saved)}\n`);
          } else if (sub === 'rm' || sub === 'remove' || sub === 'delete') {
            const name = words[1];
            if (!name) throw new Error('Usage: /program rm <name>');
            say(await programs.delete(name) ? `\nRemoved program "${name}".\n` : `\nNo program "${name}".\n`);
          } else {
            const prof = await programs.get(sub);
            say(prof ? `\n${formatProgram(prof)}\n` : `\nNo program "${clean(sub, 60)}". Add it: /program add ${clean(sub, 40)} --scope host[,host]\n`);
          }
        } catch (err: any) { say(`❌ ${err?.message ?? err}\n`); }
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
          say('\n' + formatPlan(plan, prof.name, clean));
          const sendable = plan.filter((p) => p.send);
          if (!send) { say(''); continue; }
          if (!sendable.length) { say('\n   Nothing in scope to send. Add the host to the program scope, or capture in-scope requests.\n'); continue; }
          const session = (process.env.HUNTERKIT_REPLAY_SESSION ?? '').trim();
          if (!session) { say('\n❌ --send needs account B\'s session in $HUNTERKIT_REPLAY_SESSION (never the command line). In a shell: read -rs HUNTERKIT_REPLAY_SESSION && export HUNTERKIT_REPLAY_SESSION  — then type e.g.  Cookie: session=...\n'); continue; }
          const writeN = sendable.filter((p) => p.candidate.method !== 'GET').length;
          const hostList = [...new Set(sendable.map((p) => p.candidate.host))].join(', ');
          console.log(yellow(`\n⚠️  This SENDS ${sendable.length} request(s) to ${clean(hostList, 80)} as account B, plus one no-session each, paced to ${prof.rateLimit ? `${prof.rateLimit.requests}/${prof.rateLimit.perSeconds}s` : 'no stored limit'}.`));
          if (writeN) console.log(yellow(`   ${writeN} of them CHANGE STATE (writes) — they can modify or delete account A's data. Only with test accounts you own.`));
          if (step) console.log(dim('   --step: you will approve each request individually.'));
          console.log(yellow('   Only do this on a program you are authorised for, with test accounts you own.'));
          process.stdout.write(yellow(`   Type "${writeN ? 'yes write' : 'yes'}" to send: `));
          const ok = ((await lines.nextFresh()) ?? '').trim() === (writeN ? 'yes write' : 'yes');
          if (!ok) { say('   Cancelled — nothing sent.\n'); continue; }
          const realFetch: FetchLike = (url, init) => fetch(url, { method: init.method, headers: init.headers, ...(init.body ? { body: init.body } : {}), signal: AbortSignal.timeout(20000) }) as any;
          const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
          const logLines: string[] = [`# replay ${prof.name} ${new Date().toISOString()} — sessions redacted`];
          const approve = step ? async (c: typeof plan[number]['candidate'], i: number, total: number) => {
            process.stdout.write(yellow(`   [${i + 1}/${total}] send ${c.method} ${clean(c.host + c.path, 70)} ? ("yes" to send, anything else skips): `));
            return ((await lines.nextFresh()) ?? '').trim() === 'yes';
          } : undefined;
          const results = await runReplay(plan, { fetchFn: realFetch, sleep, session, required: prof.headers, ...(prof.rateLimit ? { rate: prof.rateLimit } : {}), ...(approve ? { approve } : {}),
            onStep: (r) => {
              if (r.verdict !== 'SKIPPED' || r.detail.includes('declined')) say(`   ${r.verdict.padEnd(10)} ${r.candidate.method} ${clean(r.candidate.host + r.candidate.path, 70)}${r.detail.includes('declined') ? ' (skipped)' : ''}`);
              logLines.push(`${r.verdict}\t${r.candidate.method} ${r.candidate.host + r.candidate.path}\t${r.detail}\t[sent: ${redactHeaders(r.candidate.headers)}]`);
            } });
          say('\n' + formatResults(results, clean));
          // Auto-save the hits (IDOR / NO_AUTH) as findings, keyed like authz so a replay confirms an existing lead.
          const hits = replayLeads(results);
          if (hits.length) {
            try {
              const saveRoot = await fs.realpath(process.cwd());
              say('\n' + formatSaveSummary(await findings.saveRouteLeads(saveRoot, hits), findingsDir));
            } catch (err: any) { console.log(dim(`   (findings not saved: ${err?.message ?? err})`)); }
          }
          try {
            await fs.mkdir(findingsDir, { recursive: true, mode: 0o700 });
            const logPath = `${findingsDir}/replay-${Date.now()}.log`;
            await fs.writeFile(logPath, logLines.join('\n') + '\n', { mode: 0o600 });
            console.log(dim(`   log (redacted): ${logPath}`));
          } catch (err: any) { console.log(dim(`   (could not write log: ${err?.message ?? err})`)); }
          say('');
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/openapi' || lower.startsWith('/openapi ')) {
        try {
          if (!hasArg) throw new Error('Usage: /openapi <file.json>   (OpenAPI 3 or Swagger 2 JSON; convert YAML to JSON first)');
          const doc = await readJsonSpec(arg.trim());
          say('\n' + formatOpenApi(parseOpenApi(doc), clean) + '\n');
        } catch (err: any) { say(`❌ ${err?.message ?? err}\n`); }
        continue;
      }

      if (lower === '/graphql' || lower.startsWith('/graphql ')) {
        try {
          if (!hasArg) throw new Error('Usage: /graphql <introspection.json>   (save the result of a GraphQL introspection query)');
          const doc = await readJsonSpec(arg.trim());
          say('\n' + formatGraphQL(parseGraphQL(doc), clean) + '\n');
        } catch (err: any) { say(`❌ ${err?.message ?? err}\n`); }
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
          say('\n' + formatRoutes(r, clean, { all }) + '\n');
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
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
            say(`\n⚠ Nothing compared: ${map.routes.length} route(s) found under ${target === '.' ? 'the start folder' : target} (${process.cwd()}), none take an object id.\n`);
            continue;
          }
          // Many routes call the same services: read each file once.
          const memo = new Map<string, Promise<string>>();
          const cached = (p: string) => { if (!memo.has(p)) memo.set(p, read(p)); return memo.get(p)!; };
          const checks = await Promise.all(routes.map((r) => routeChecks(r, cached)));
          const gaps = siblingGaps(checks);
          say('\n' + formatSiblings(checks, gaps, clean));
          const { leads, reviewed } = siblingLeads(checks, gaps);
          const saveRoot = await fs.realpath(process.cwd());
          say(formatSaveSummary(await findings.saveRouteLeads(saveRoot, leads, reviewed), findingsDir) + '\n');
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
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
          if (none) { say(`\n⚠ ${none}\n`); continue; }
          say(`\n🛡️ [Authz — code only, no model]: ${picked.length} route(s) that take an object id. Flags handlers with NO access check; load keys for the full CHECKED / NO_OWNERSHIP judgement.`);
          const results = await codeOnlyAuthz(picked, read);
          say('\n' + formatCodeAuthz(results, clean));
          const { leads, reviewed } = codeAuthzLeads(results);
          const saveRoot = await fs.realpath(process.cwd());
          say(formatSaveSummary(await findings.saveRouteLeads(saveRoot, leads, reviewed), findingsDir) + '\n');
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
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
          if (none) { say(`\n⚠ ${none}\n`); continue; }
          const todo = picked.slice(0, max);
          say(`\n🛡️ [Authz]: ${todo.length} of ${picked.length} route(s)${all ? '' : ' that take an object id (path, query or body)'} — one request each (login-only routes first, admin-only last)` +
            (picked.length > max ? `; the rest: --max ${picked.length}` : ''));
          const authz = new AuthzReviewer(llmProvider, { onUsage, log: engineLog });
          progress.start(`Checking ${todo.length} route(s)`);
          const results: AuthzResult[] = await reviewRoutes(authz, todo, read, {
            concurrency: parallel,
            delayMs: delay * 1000,
            onRoute: (k, route) => progress.set(`Checking ${route.method} ${clean(route.path, 60)}  ${k + 1}/${todo.length}`),
            log: engineLog
          });
          progress.stop();
          say('\n' + formatAuthz(results, clean));
          const { leads, reviewed } = authzLeads(results);
          const saveRoot = await fs.realpath(process.cwd());
          say(formatSaveSummary(await findings.saveRouteLeads(saveRoot, leads, reviewed), findingsDir) + '\n');
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower === '/trace' || lower.startsWith('/trace ')) {
        try {
          const m = hasArg ? arg.match(/^(.+):(\d+)$/) : null;
          if (!m) throw new Error('Usage: /trace <file>:<line>   e.g. /trace src/image.js:90');
          const r = await (await makeTracer())(m[1]!, Number(m[2]));
          say(`\n${clean(m[1]!, 120)}:${m[2]}\n${formatReach(r, clean).join('\n')}\n`);
        } catch (err: any) {
          say(`❌ ${err?.message ?? err}\n`);
        }
        continue;
      }

      if (lower.startsWith('/taint')) {
        if (!hasArg) { say('❌ Usage: /taint <file>   e.g. /taint src/server.js\n'); continue; }
        const target = arg;
        say(`\n🔍 [Sink Scanner]: pattern-matching '${target}' for dangerous sinks...`);
        const results = await taintEngine.scanFile(target);
        if (results.length === 0) {
          say(`✅ No known sink patterns in '${target}' (this does not mean the file is safe).\n`);
        } else {
          say(`🚨 ${results.length} candidate sink(s) — unverified:`);
          say(results.map((x) => `  ${x.severity.padEnd(6)} ${x.file}:${x.line}  ${clean(x.sink, 20)}  ${clean(x.snippet, 100)}`).join('\n'));
          contextManager.appendHistory(
            'user',
            `[Sink scanner candidates for ${target} — pattern matches, not confirmed flows]:\n${JSON.stringify(results, null, 2)}`
          );
        }
        continue;
      }

      if (noModel) {
        say(`❌ Prompts need a model — ${noModel}. Type a /command (/help lists them), or exit and load your keys.\n`);
        continue;
      }
      contextManager.appendHistory('user', trimmed);
      console.log('');
      progress.start('Thinking');
      try { await agent.runAutonomousLoop(6); } finally { progress.stop(); }
      console.log('');
    }
  } finally {
    progress.stop();
    rl.close();
  }
}

const flag = process.argv[2];
if (flag === '--help' || flag === '-h') console.log(formatHelp(theme));
else runCLI().catch((err) => {
  console.error('Fatal:', err?.message ?? err);
  process.exitCode = 1;
});
