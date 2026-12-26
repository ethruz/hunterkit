import crypto from 'crypto';
import fs from 'fs/promises';
import path from 'path';
import { isTestFile } from './CallerTrace';
import { candidatePaths, parseLocalImports, ReadFn } from './HelperContext';
import { mapRoutes, maskComments, objectRefs } from './RouteMap';

/**
 * /scan — which files are worth reading first?
 *
 * Code reads every source file and scores it on plain signals: does it take request input, does a
 * route take an object id, does it reach something dangerous, is it called from a file that does?
 * No model, same answer every run. The score is an ORDER, not a verdict: a low score never means a
 * file is fine, and the report always says how much of the project has been reviewed.
 */

/** Languages /audit can review. Other ranked files are for reading by hand. */
const REVIEWABLE = /\.(ts|tsx|js|jsx|mjs|cjs|py)$/;
/** Bigger than this, a file is ranked but /audit skips it. Must match the CLI reviewer's limit. */
export const SCAN_MAX_BYTES = 400 * 1024;

/** Values an outsider controls, by the usual framework names. */
const INPUT = new RegExp([
  String.raw`\b(?:req|request|ctx|c|event)\??\.(?:body|query|params|headers|cookies|files?|nextUrl|url|rawBody|queryStringParameters|pathParameters|request\.(?:body|query|files?)|req\.(?:param|query|json|header|formData|parseBody)\w*|args|form|json|values|data|GET|POST|FILES|META|query_params|path_params|get_json|input|all)\b`,
  String.raw`\bsearchParams\b|\bgetQuery\(|\breadBody\(|\bgetRouterParams?\(|\bformData\(\)`,
  String.raw`\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\$request->|\bRequest::`,
  String.raw`\bparams\[|\bparams\.(?:require|permit|expect)\b|\brequest\.(?:raw_post|headers)\b`,
  String.raw`\br\.(?:URL|Body|Form|FormValue|PostFormValue|Header|PathValue|ParseForm)\b|\bmux\.Vars\(|\bc\.(?:Param|Query|PostForm|ShouldBind\w*|Bind\w*)\(`,
  String.raw`@(?:RequestBody|RequestParam|PathVariable|RequestHeader|Body|Query|Param|Headers)\s*\(|\[From(?:Body|Query|Route|Form|Header)\]`,
  String.raw`\b(?:Query|Path|Body|Form|File|Header|Cookie|Depends)\(\s*(?:\.\.\.|None|get_)`,
  String.raw`\b(?:parsedInput|clientInput)\b|['"]use server['"]`,
  // Handlers by shape: tRPC procedures, Symfony/Spring route attributes, controller classes, Go handlers.
  String.raw`\b\w*[pP]rocedure\w*\s*\.\s*(?:input|query|mutation)\(|\.input\(\s*z\.`,
  String.raw`#\[Route\(|@Route\(|\bclass\s+[\w:]*Controller\b|\*http\.Request\b`
].join('|'));

interface Sink { name: string; points: number; re: RegExp }
const SINKS: Sink[] = [
  { name: 'runs commands', points: 6, re: /\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|execa|shell_exec|passthru|popen|proc_open)\s*\(|\bsubprocess\.\w+\(|\bos\.(?:system|popen)\(|\bexec\.Command(?:Context)?\(|\bRuntime\.getRuntime\(\)|%x\{/ },
  { name: 'runs code from a string', points: 6, re: /(?<![\w.$])eval\s*\(|\bnew Function\s*\(|\bvm\.(?:runIn\w+|Script)\b|\binstance_eval\b|(?<![\w.])exec\(\s*compile\b/ },
  { name: 'unpacks untrusted objects', points: 5, re: /\bpickle\.loads?\(|\byaml\.(?:load|unsafe_load)\(|\bunserialize\(|\bMarshal\.load\b|\bObjectInputStream\b|\bnode-serialize\b/ },
  { name: 'builds raw queries', points: 5, re: /\b(?:\$queryRawUnsafe|\$executeRawUnsafe|\$queryRaw|\$executeRaw|createNativeQuery|find_by_sql|whereRaw|orderByRaw|selectRaw|DB::raw)\b|\bsequelize\.query\(|\b(?:execute|query|raw|Exec|Query|QueryRow)\s*\(\s*(?:f['"]|[`'"])\s*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WITH)\b|\$where\b/i },
  { name: 'reads or writes files', points: 4, re: /\b(?:fs|fsp|fsPromises|promises)\.(?:read|write|append|create|unlink|rm|rename|copy|open|cp)\w*\(|\b(?:readFile|writeFile|createReadStream|createWriteStream|outputFile|sendFile|sendfile|send_file|send_from_directory|FileResponse|file_get_contents|file_put_contents|move_uploaded_file|extractall|extractAllTo|unzip)\w*\(|(?<![\w.])open\(\s*\w|\bos\.(?:Open|Create|ReadFile|WriteFile)\w*\(|\bshutil\.\w+\(|\bFile\.(?:read|open|write|join)\b/ },
  { name: 'makes outgoing requests', points: 4, re: /(?<![\w.$])fetch\s*\(|\b(?:axios|got|ky|superagent|undici|needle)(?:\.\w+)?\s*\(|\bhttps?\.(?:get|request)\(|\b(?:requests|httpx|aiohttp|session|client)\.(?:get|post|put|request|head|stream)\(\s*(?:f?['"]?\w*url|\w+)|\burlopen\(|\bcurl_exec\(|\bhttp\.(?:Get|Post|NewRequest)\w*\(|\bNet::HTTP\b/i },
  { name: 'redirects', points: 4, re: /\bredirect(?:_to|Back)?\s*\(|\bRedirectResponse\b|\bsendRedirect\(|['"]location['"]\s*[,:\]]|\bhttp\.Redirect\(/i },
  { name: 'queries by an object filter', points: 3, re: /\.(?:findOne|find|updateOne|updateMany|replaceOne|deleteOne|deleteMany|findOneAndUpdate|findOneAndDelete|findOneAndReplace|countDocuments|aggregate)\(\s*(?:\{|\[|filter\b|query\b|where\b)/ },
  { name: 'writes raw HTML', points: 3, re: /\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\bv-html\b|\bhtml_safe\b|\bmark_safe\(|\braw\s*\(\s*params|\btemplate\.HTML\(/ },
  { name: 'merges objects by key', points: 3, re: /\b(?:mergeDeep|deepMerge|merge_deep|defaultsDeep|deepExtend|setByPath|setIn)\b|\b(?:lodash|_)\.(?:merge|set|defaultsDeep)\(|\b(?:output|target|result|obj|dest\w*|acc)\[\s*(?:key|k|prop|name|path\w*)\s*\]\s*=/ }
];

/** Loads, changes or deletes a stored record. Only interesting next to an id the caller picks. */
const RECORD_OP = /\b(?:find(?:One|ById|Unique|First|Many|ByPk|_by_id|_by|OrFail)?|findBy\w*|get_\w+_by_\w*id\w*|update(?:One|ById|Many|_\w+_by_\w*)?|delete(?:One|ById|Many|_\w+_by_\w*)?|destroy(?:_all)?|remove(?:One|ById)?|findByIdAnd\w+|upsert|save|softDelete)\s*\(/;

/** Access control and trust boundaries by file or folder name. */
const SENSITIVE_NAME = /(?:^|[\\/_.\-]|(?<=[a-z])(?=[A-Z]))(?:auth|authn|authz|authenticat\w*|login|register|signup|session|token|oauth2?|oidc|saml|sso|password|permission|rbac|acl|access|admin|invite|invitation|member|upload|download|attachment|webhook|proxy|import|export|share|impersonat\w*)/i;

/** Not shipped, or not reachable from outside: read these last. */
const SIDE_FOLDER = /(?:^|[\\/])(?:docs?|documentation|examples?|samples?|demos?|playgrounds?|benchmarks?|bench|scripts?|tools?|stories|storybook|\.storybook|migrations?|seeds?|seeders?|locales?|i18n|translations?|types|typings|vendor|third[_-]party|public[\\/]assets|dev[\\/])(?:[\\/]|$)/i;
const SIDE_FILE = /(?:\.(?:config|stories|story|d|test|spec|bench|e2e)\.[cm]?[jt]sx?$)|(?:^|[\\/])(?:setup|conftest|jest|vite|webpack|rollup|gulpfile|gruntfile|eslint\w*)[\w.\-]*\.[cm]?[jt]s$|_test\.(?:go|py|rb)$|(?:^|[\\/])test_\w+\.py$/i;
/** Browser code: an outsider already controls it. */
const BROWSER = /^\s*['"]use client['"]|\bfrom ['"](?:react-dom|vue|svelte)['"]|\b(?:useState|useEffect|useCallback|useMemo)\(/m;
const GENERATED = /(?:\.min\.[cm]?js$)|(?:[\\/](?:generated|__generated__)[\\/])|(?:\.(?:generated|gen|pb)\.\w+$)|(?:_pb2?\.\w+$)/i;

export interface ScanFile {
  file: string;
  score: number;
  /** Why it scored: short, plain, in order of weight. */
  reasons: string[];
  sha: string;
  bytes: number;
  /** /audit can read it (language and size). */
  reviewable: boolean;
}

export interface ScanResult {
  /** Highest score first; ties by path, so the order is stable. */
  files: ScanFile[];
  tests: number;
  generated: number;
  unreadable: number;
  routes: number;
}

interface Facts { text: string; input: boolean; sinks: Sink[]; browser: boolean; imports: string[] }

const posix = (f: string) => f.split(path.sep).join('/');

export async function scanProject(opts: { files: string[]; read: ReadFn; maxHops?: number }): Promise<ScanResult> {
  const facts = new Map<string, Facts>();
  const texts = new Map<string, string>();
  let tests = 0, generated = 0, unreadable = 0;

  const known = new Set(opts.files.map((f) => path.normalize(f)));
  for (const file of opts.files) {
    if (isTestFile(file)) { tests++; continue; }
    if (GENERATED.test(file)) { generated++; continue; }
    let raw: string;
    try { raw = await opts.read(file); } catch { unreadable++; continue; }
    texts.set(file, raw);
    const code = maskComments(raw, file);
    facts.set(file, {
      text: code,
      input: INPUT.test(code),
      sinks: SINKS.filter((s) => s.re.test(code)).sort((a, b) => b.points - a.points),
      browser: BROWSER.test(code),
      imports: [...new Set(parseLocalImports(raw).map((i) => candidatePaths(file, i.specifier).map((p) => path.normalize(p)).find((p) => known.has(p))).filter((p): p is string => Boolean(p)))]
    });
  }

  const map = await mapRoutes({ files: [...facts.keys()], read: async (f) => texts.get(f)! });
  const byFile = new Map<string, { total: number; ids: number; open: number }>();
  for (const r of map.routes) {
    const e = byFile.get(posix(r.file)) ?? { total: 0, ids: 0, open: 0 };
    e.total++;
    if (objectRefs(r).length) e.ids++;
    if (r.auth.kind === 'none' || r.auth.kind === 'anonymous') e.open++;
    byFile.set(posix(r.file), e);
  }

  // How far is each file from one that takes input? (imports only; JS/TS)
  const hops = new Map<string, number>();
  let edge = [...facts].filter(([f, x]) => !x.browser && (x.input || byFile.has(posix(f)))).map(([f]) => path.normalize(f));
  for (const f of edge) hops.set(f, 0);
  const byNorm = new Map([...facts].map(([f, x]) => [path.normalize(f), x]));
  for (let h = 1; h <= (opts.maxHops ?? 3) && edge.length; h++) {
    const next: string[] = [];
    for (const f of edge) for (const dep of byNorm.get(f)?.imports ?? []) if (!hops.has(dep)) { hops.set(dep, h); next.push(dep); }
    edge = next;
  }

  const files: ScanFile[] = [];
  for (const [file, x] of facts) {
    const why: [number, string][] = [];
    const add = (points: number, reason: string) => why.push([points, reason]);
    const r = byFile.get(posix(file));
    const h = hops.get(path.normalize(file));

    if (x.input) add(3, 'takes request input');
    if (r) add(2, `${r.total} route${r.total === 1 ? '' : 's'}`);
    if (r?.ids) add(Math.min(5, 3 + Math.floor(Math.log2(r.ids))), `${r.ids} take${r.ids === 1 ? 's' : ''} an object id`);
    if (r?.open) add(1, `${r.open} with no auth-like name`);
    x.sinks.forEach((s, i) => { if (i < 4) add(i === 0 ? s.points : 1, s.name); });
    if (x.sinks.length && x.input) add(3, 'input and sink in one file');
    else if (x.sinks.length && h !== undefined && h > 0) add(h === 1 ? 3 : 2, `${h} import${h === 1 ? '' : 's'} away from request input`);
    if ((r?.ids || x.input) && RECORD_OP.test(x.text)) add(2, 'loads or changes records');
    if (SENSITIVE_NAME.test(file)) add(2, 'security-sensitive name');

    let score = why.reduce((n, [p]) => n + p, 0);
    if (SIDE_FOLDER.test(file) || SIDE_FILE.test(file)) score = Math.floor(score / 3);
    if (x.browser) score = Math.floor(score / 2);
    const raw = texts.get(file)!;
    const bytes = Buffer.byteLength(raw, 'utf-8');
    files.push({
      file, score, bytes,
      reasons: why.sort((a, b) => b[0] - a[0]).map(([, t]) => t),
      sha: sha(raw),
      reviewable: REVIEWABLE.test(file) && bytes <= SCAN_MAX_BYTES
    });
  }
  files.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file));
  return { files, tests, generated, unreadable, routes: map.routes.length };
}

const sha = (s: string) => crypto.createHash('sha256').update(s).digest('hex').slice(0, 32);

// ── progress: what has been reviewed, so the next run carries on ───────────────────────────────

export interface ScanEntry { sha: string; verdict: string; model?: string; at: string }
export interface ScanState { root: string; files: Record<string, ScanEntry> }

/** HunterKit's own state folder (git-ignored), never the audited project. */
export function defaultStateDir(env: NodeJS.ProcessEnv = process.env): string {
  const fromEnv = (env.HUNTERKIT_STATE_DIR ?? '').trim();
  return fromEnv ? path.resolve(fromEnv) : path.resolve(__dirname, '..', '..', '.hunterkit');
}

export class ScanStore {
  constructor(private readonly dir: string, private readonly now: () => Date = () => new Date()) {}

  private fileFor(root: string): string {
    return path.join(this.dir, 'scans', `${sha(root)}.json`);
  }

  /** Empty when there is no progress yet. A corrupt file throws: it is not the same as "nothing reviewed". */
  async load(root: string): Promise<ScanState> {
    let text: string;
    try { text = await fs.readFile(this.fileFor(root), 'utf-8'); }
    catch (err: any) { if (err?.code === 'ENOENT') return { root, files: {} }; throw err; }
    let s: any;
    try { s = JSON.parse(text); } catch { s = null; }
    if (!s || s.root !== root || typeof s.files !== 'object' || s.files === null) {
      throw new Error('scan progress file is damaged — /scan --reset starts over');
    }
    return s;
  }

  async record(root: string, done: { file: string; sha: string; verdict: string; model?: string }[]): Promise<ScanState> {
    const state = await this.load(root);
    const at = this.now().toISOString();
    for (const d of done) state.files[posix(d.file)] = { sha: d.sha, verdict: d.verdict, ...(d.model ? { model: d.model } : {}), at };
    const target = this.fileFor(root);
    await fs.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
    const tmp = `${target}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    try {
      await fs.writeFile(tmp, JSON.stringify(state, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
      await fs.rename(tmp, target);
    } catch (err) { await fs.rm(tmp, { force: true }); throw err; }
    return state;
  }

  async reset(root: string): Promise<void> {
    await fs.rm(this.fileFor(root), { force: true });
  }
}

/** Only a real answer counts as reviewed. Refusals, errors and skips stay in the queue. */
export const REVIEWED = new Set(['GAP', 'UNCLEAR', 'HOLDS', 'NO_FLOWS']);

export type FileState = 'reviewed' | 'changed' | 'pending' | 'by-hand';
export function fileState(f: ScanFile, state: ScanState): FileState {
  const e = state.files[posix(f.file)];
  if (e && REVIEWED.has(e.verdict)) return e.sha === f.sha ? 'reviewed' : 'changed';
  return f.reviewable ? 'pending' : 'by-hand';
}

/** The next files to review: highest score first, skipping what is reviewed and unchanged. */
export function nextFiles(scan: ScanResult, state: ScanState, n: number): ScanFile[] {
  return scan.files.filter((f) => f.reviewable && fileState(f, state) !== 'reviewed').slice(0, n);
}

export interface ScanArgs { target: string; top: number; audit: number; reset: boolean }
export function parseScanCommand(arg: string): ScanArgs {
  const usage = 'Usage: /scan [path] [--top N] [--audit [N]] [--reset]';
  const out: ScanArgs = { target: '.', top: 20, audit: 0, reset: false };
  const words = arg.split(/\s+/).filter(Boolean);
  let target: string | undefined;
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    const n = /^\d+$/.test(words[i + 1] ?? '') ? Number(words[i + 1]) : undefined;
    if (w === '--top') {
      if (n === undefined || n < 1 || n > 500) throw new Error(`--top needs a number from 1 to 500. ${usage}`);
      out.top = n; i++;
    } else if (w === '--audit') {
      if (n !== undefined && (n < 1 || n > 200)) throw new Error(`--audit takes 1 to 200 files per run. ${usage}`);
      out.audit = n ?? 10; if (n !== undefined) i++;
    } else if (w === '--reset') out.reset = true;
    else if (w.startsWith('-')) throw new Error(`Unknown option ${w}. ${usage}`);
    else if (target) throw new Error(`Unexpected ${w}. ${usage}`);
    else target = w;
  }
  if (target) out.target = target;
  return out;
}

export function formatScan(scan: ScanResult, state: ScanState, opts: { target?: string; top?: number; clean?: (s: string, max?: number) => string } = {}): string {
  const clean = opts.clean ?? ((s: string) => s);
  const top = opts.top ?? 20;
  const signal = scan.files.filter((f) => f.score > 0).length;
  const out: string[] = [];
  out.push(`Scan of ${opts.target ?? '.'}: ${scan.files.length} source file(s) ranked, ${scan.routes} route(s) found — riskiest first`);
  const left = [scan.tests && `${scan.tests} test file(s)`, scan.generated && `${scan.generated} generated`, scan.unreadable && `${scan.unreadable} unreadable`].filter(Boolean);
  if (left.length) out.push(`  not ranked: ${left.join(', ')}`);
  out.push('');
  const mark: Record<FileState, string> = { reviewed: 'reviewed', changed: 'CHANGED', pending: 'to do', 'by-hand': 'by hand' };
  for (const f of scan.files.slice(0, top)) {
    const e = state.files[posix(f.file)];
    const st = fileState(f, state);
    out.push(`  ${String(f.score).padStart(3)}  ${mark[st].padEnd(8)}  ${clean(f.file, 110)}${st === 'reviewed' ? `  ${e!.verdict}` : ''}`);
    out.push(`                 ${f.reasons.slice(0, 4).join(' · ') || 'no signal found'}`);
  }
  if (scan.files.length > top) out.push(`  … ${scan.files.length - top} more (--top ${Math.min(500, scan.files.length)})`);
  out.push('');
  out.push(formatCoverage(scan, state, 0));
  out.push(`  note: the score is a reading order, not a verdict. ${scan.files.length - signal} file(s) showed no signal; that does not mean they are fine.`);
  return out.join('\n');
}

/** What is done and what comes next, in one or two lines. */
export function formatCoverage(scan: ScanResult, state: ScanState, upNext = 3): string {
  const count = (s: FileState) => scan.files.filter((f) => fileState(f, state) === s).length;
  const can = scan.files.filter((f) => f.reviewable).length;
  const reviewed = scan.files.filter((f) => f.reviewable && fileState(f, state) === 'reviewed').length;
  const extra = [count('changed') && `${count('changed')} changed since review`, scan.files.length - can && `${scan.files.length - can} to read by hand (other language or too big)`].filter(Boolean);
  const out = [`Coverage: ${reviewed} of ${can} file(s) reviewed${can ? ` (${Math.floor((reviewed / can) * 100)}%)` : ''}, ${count('pending')} to do${extra.length ? `, ${extra.join(', ')}` : ''}`];
  const next = nextFiles(scan, state, upNext);
  if (next.length) out.push(`  next: ${next.map((f) => f.file).join(', ')}`);
  return out.join('\n');
}
