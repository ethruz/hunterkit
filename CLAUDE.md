# HunterKit — instructions for Claude Code

Tooling for bug bounty hunters. See README.md for what it does and how to run it.

Two halves in one repo:
- **TypeScript agent** (src/cli.ts, src/engine/, src/tools/): finds and tracks leads in source code.
- **Python CLI** (hunterkit.py, src/*.py): `draft` / `review` / `dedup` — writes and checks reports. Must run on Python 3.10.

## Commands
- Start every task from the latest main: `git fetch origin && git checkout -B <branch> origin/main`.
- `npm test` — must stay green after every change. Includes a Python 3.10 syntax check of every .py file and the stdlib-only Python tests in tests_py/.
- `npm run typecheck` — must stay clean.
- `npx tsx src/cli.ts` (alias `hk`) — the agent. Run it **from inside the project you audit**: it only reads files under the start folder.
  - Model: `HUNTERKIT_BASE_URL` + `HUNTERKIT_API_KEY` + `HUNTERKIT_MODELS` (OpenAI-compatible: Groq, Fireworks…), else `GEMINI_API_KEY`.
  - Without keys it still starts: local commands work (including /authz in a reduced code-only mode); /audit and free-text prompts refuse with the reason.
- `npm run fetch-evals` — downloads the evals/cve and evals/authz files (other projects' code: git-ignored, never commit them). Tests that need them are skipped until then.
- `python hunterkit.py draft <file> [-o out.md] [--dry-run]` (venv active; reads `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL` from .env itself).
- `npx tsx scripts/eval-authz.ts [--runs n] [--concurrency n] [--only pairs] model ...` — scores /authz on evals/authz (20 requests per model per run; real API, not part of npm test).
- `npx tsx scripts/eval-reviewer.ts [--set reviewer|cve] [--only pairs] [--runs n] [--concurrency n] [--delay-ms n] model ...` — scores the reviewer per model (real API, costs tokens, not part of npm test).

## Agent commands (at `HunterKit>`)
| Command | What it does | Model? |
|---|---|---|
| `/audit <path>` | Per-file data-flow review: model judges flows, code grounds every claim, second pass on each GAP. Saves every grounded GAP to findings/. | yes |
| `/scan [path] [--top N] [--audit [N]] [--reset]` | Ranks every source file by plain signals (request input, routes with object ids, sinks, imports away from input, sensitive names) — code only, same order every run. `--audit N` reviews the next N reviewable files through FileReviewer, 5 at a time: findings saved first, then progress (`.hunterkit/scans/`, keyed by project root, per-file hash). Only a trusted GAP/UNCLEAR/HOLDS/NO_FLOWS counts as reviewed; a changed file is queued again. Always prints coverage. | ranking: no; --audit: yes |
| `/help [command]` · `/theme [name]` | From src/ui/. Every command must be in `COMMANDS` (src/ui/help.ts) — a test compares it with cli.ts. An unknown /command is refused with a suggestion, never sent to the model. | no |
| `/details` | Full `formatReport` of the last /audit or /scan --audit. | no |
| `/findings [status]` | List saved findings (lead, triaged, confirmed, reported, rejected). | no |
| `/finding <id> [<status> <note>]` | Show one, or move it. Code enforces lead → triaged → confirmed → reported (any → rejected, rejected → lead); confirm/reject need a note. | no |
| `/routes [path] [--all]` | Every HTTP route: method, path, object ids (path parameters, plus id-like names the handler reads from the query string or body — `query.ownerId`, `body.taskId` — for Express, Next.js, Flask/Django, Laravel/PHP, Go, Rails), comments ignored, auth-like hint (on the route, its class/group/file, inside the handler, or a Next.js global proxy/middleware). Express: reads one-line `app.use('/prefix', …, router)` mounts — adds the prefix, and auth-like middleware in front of the router (its own arguments, or an earlier `app.use('/api', requireUser)` covering the path, in registration order). Names like authorId / authLimiter / authRoutes are not counted as checks. For a Next.js guard, reads its top-level path lists by name (public / protected) and sorts routes: public surface, named in both (precedence), in no list (guard default decides), own check, id parameters. Compact by default; `--all` lists every route. Pattern library: Express-style, Next.js, NestJS, Flask, FastAPI, Django, Rails, Laravel, Go, Spring, ASP.NET. | no |
| `/authz [path] [--max N] [--parallel N] [--delay S] [--all]` | Per-route access check on routes that take an object id — in the path, query or body (login-only first, admin-only last; default 20). The model is told which query/body ids the client sends. Same-file helper definitions (any language) and imported JS/TS helpers are shown. A rate-limited request waits 60s and is tried once more; 3 provider errors in a row stop the run (the rest SKIPPED); `--parallel N` (1-8) reviews N routes at once, results in route order; `--delay S` pauses between requests. Code finds the handler (inline, named in the same file, or an imported controller; Python under its decorator; Spring/ASP.NET/Nest under the annotation — Laravel/Rails/Django/Go handlers are SKIPPED), the model lists operations on the caller-chosen object and the checks (kind, object vs parent, client-sent id), code grounds every line and decides: NO_AUTH / NO_OWNERSHIP_CHECK / ROLE_ONLY / CHECKED / UNCLEAR. A check after the first effect on the object does not count (loading it so it can be checked is not an effect). An unseen check handed a client-sent id is NO_OWNERSHIP_CHECK. Python/Ruby: a check inside a branch that closed before the operation counts only if every branch of that if/else has an object check (or is a role branch) — brace languages aren't branch-analysed yet. Several checks: ownership > tenant > membership > policy, then the one nearest the operation. UNCLEAR only when the model names an unseen helper that decides access, called on a real line before the first operation — database calls, logging and events never count. NO_AUTH / NO_OWNERSHIP_CHECK are saved to findings (origin authz, keyed by route); a saved lead not flagged on a later run is listed as cleared, never moved. | yes |
| `/har <file.har> [--scope host[,host] \| --program name] [--all] [--js]` | Route map from a HAR the hunter saved in DevTools (offline, nothing sent, nothing saved). Only `--scope` hosts are mapped (`*.example.com` for subdomains); no scope = list the hosts and stop. Path ids become `:id`; ids in query, JSON/form body (incl. GraphQL variables, with the operation name) and id keys in responses are named with their kind (number/uuid/objectid/hex/opaque — numbers only under id-like names). Header values are never kept (only whether a session was sent); no value from the file is ever printed or saved; secret-named keys are skipped. Static files, page loads (HTML, or Next.js RSC navigations by request headers — a 304 has no content type) and OPTIONS are skipped and counted. Ids returned by list routes are shown on every route; a capture where no request sent an id says so and suggests opening single objects. 304s (browser cache: tick "Disable cache") and responses without bodies ("Save all as HAR with content") are counted. Paths are shown with recognised ids replaced; an unrecognised id stays in the path as captured. `--js` adds the hidden surface: endpoint paths the in-scope script bodies reference but no request called (code-only regex over the JS already in the file, candidates like /taint — minified, so method unknown; simple concatenations (`"/users/"+u+"/invoices"`, `.concat(u,"/x")`, `BASE+"/x"`) are rejoined to `/users/:id/invoices`, anything more complex may stay partial; a literal passed straight to get/post/fetch/request or set as `url:` counts as API; an API client's base (`axios.create({baseURL})`, ky `prefixUrl`, literal or a variable like `H[env]+"/v2"`) is prefixed to its calls, and a client on an out-of-scope host is dropped; **params** per endpoint = parameter NAMES from `params/data/body/json/query:{…}` (shorthand and spread keys, so debug-only `...(debug&&{trace:1})` keys show), JSON.stringify bodies, post/put/patch data objects, `?a=` in the literal; **client-gated** = the call only runs behind `if(…)`/`cond&&` naming a role, debug/dev switch or feature flag (kind only, condition never printed) — a hint to call it as a normal user; id-shaped segments templated to :id, assets and out-of-scope URLs dropped, no value printed). A fetch wrapper hides the base prefix, so a bare fragment (`/projects/:id`) whose first segment is a resource the traffic actually called is rejoined with the API prefix learned from the capture (`/api/projects/:id`); unknown resources stay under other. `--program <name>` takes the scope from a saved program profile and warns if the capture touched an out-of-scope host. | no |
| `/siblings [path]` | Routes on the same resource (path up to the first id; writes vs writes, reads vs reads): a route that skips a check most siblings make (≥2 and ≥60% of the readable group of ≥3) is a lead. Checks are names read from the handler and two levels into the local functions it calls (route → service → helper; imported or same-file; files read once per run), plus inline owner comparisons (`task.assigneeId === user.id`). Checks are categorised: access-control (ownership/membership/tenant, owner comparisons, canView-style), role (requireAdmin…), or business-logic (assertNotOwnTicket…); pure authn (requireUser) is not folded into access so it never hides a logged-in IDOR. Only a missing **access** check on a route that has no access check of its own is saved as a lead (IDOR/broken-access); role gaps (privilege-escalation candidates, often a user action by design) and business-logic gaps are shown but not saved. Code only, same answer every run. | no |
| `/trace <file>:<line>` | Who calls the function at that line, up to request handlers (static, JS/TS). | no |
| `/openapi <file.json>` | Ingest an OpenAPI 3 / Swagger 2 JSON spec (offline, nothing sent): every operation, its id parameters (path/query/body), and whether the spec itself declares the operation **public** (security: [] or none with no global). Id-taking routes are the surface to capture and /replay. A spec says what should exist, not that anything is vulnerable. YAML → convert to JSON first. | no |
| `/graphql <introspection.json>` | Ingest a GraphQL introspection result (offline): every query/mutation and which take an **ID**-typed or id-named argument — mutations first (write-IDOR surface), then queries (read-IDOR). NON_NULL/LIST wrappers unwrapped; return type shown. Send each as a second account to confirm. | no |
| `/programs` · `/program <name>` · `/program add <name> --scope a,b [--out c,d] [--rate 45/min] [--header "K: V"] [--note ...]` · `/program rm <name>` | Bug-bounty program profiles (HunterKit's own git-ignored `programs/`, owner-only files): in-scope and out-of-scope hosts, rate limit, required headers. `classifyHost` returns in/out/unlisted (out-of-scope wins; fail-closed default unlisted) — used by `/har --program` now and the planned two-account replay later. Stored only; nothing is sent. | no |
| `/replay <file.har> --program <name> [--send]` | Two-account replay (Autorize-style) — the one command that sends a request. Page navigations (static assets, Next.js RSC `?_rsc` requests) are not candidates. From a HAR captured as account A, re-sends each id-bearing request as account B (session from `$HUNTERKIT_REPLAY_SESSION`, never the command line), plus a no-session variant, and decides from the live responses: IDOR (B got A's object, id echoed), ACCESSIBLE (2xx, verify), BLOCKED (401/403), NO_AUTH (unauth 2xx), ERROR, SKIPPED. **Plan mode by default — sends nothing;** `--send` runs it behind a typed confirmation. Fail closed: `--program` (scope) required, only `classifyHost==='in'` hosts sent to, **GET only in v1** (writes planned-and-skipped), paced to the program rate limit, required headers injected, A's and B's sessions redacted from output and the saved log (findings/replay-*.log). A 2xx as B is a strong lead, not proof — confirm by hand. v2: `--step` approves each request individually; `--writes` opts in to state-changing methods (planned-skipped by default; needs a stronger "yes write" confirmation); a 429 is backed off and retried once; when A's id is not echoed, B's body is compared to A's stored response (same-object → IDOR by token overlap); IDOR/NO_AUTH hits auto-save to findings keyed like authz (trusted:false — a replay confirms, it doesn't prove). | no (network) |
| `/advisories <id> [--pkg name] [--repo owner/repo] [--program name]` | Package name/version from the package.json nearest the flagged file (server/, packages/*; private packages still looked up). Published GitHub advisories vs the finding: likely-duplicate / possible-incomplete-fix / related (access-control findings match CWE-639/284/285/862/863). Optional second source with `HEXBRAIN_API_KEY` + `--program`: publicly disclosed HackerOne reports on that program in the same class, via HexBrain's read-only API — `similar` (title names the feature) / `same class`. Key in the header only. Failed or skipped lookup = "not checked". | no (network) |
| `/export <id> [--program name] [--repo owner/repo]` | Confirmed/reported finding → findings/<id>.draft-input.json for `draft`. | no |
| `/taint <path>` | Regex sink scanner — candidates only. | no |
| `/cost`, `exit` | Real token usage from the API. | no |

Pasted lines are queued and run in order; a queued line never answers an approval prompt.

## The pipeline (how a bug goes from code to report)
1. **/audit** — FileReviewer: files chunked (8000 chars, function-aware), imported helper definitions shown (incl. `@/`/`~/` aliases, 3000-char budget), model lists flows input → checks → sink as GAP/HOLDS/UNCLEAR, code drops any claim whose line/quote doesn't match, second pass may lower a GAP to UNCLEAR only by citing a real check line.
2. **Code-only context, stored on each finding** (HUNTERKIT_TRACE=0 turns off):
   - *reach* (CallerTrace): call chains to entry-like code; tests counted not followed; name-only method matches shown, not followed; never says "unreachable".
   - *siblings* (SiblingGuards): stronger checks for the same input kind elsewhere in the project that this file doesn't use. Also runs on HOLDS flows: a strong signal (exported guard used by 2+ files) is saved as a lead marked "code check".
3. **Human triage** with /finding statuses; evidence goes in the confirm note.
4. **/advisories** — duplicate / incomplete-fix check before reporting.
5. **/export** → **draft** — the drafter gets code facts, the call chain, the possible fix, matching advisories and the hunter's evidence. The model's own explanation goes in as `Tool analysis (UNVERIFIED …)`. Steps, HTTP traffic and impact are never filled in for the hunter.
6. **Code check after drafting** (src/draft_check.py): lists hosts, addresses, ports, commands, advisory ids and versions the finding doesn't back, plus severity text contradicting its vector, at the top of the report (line numbers match the saved file; Remediation addresses are advice, not flagged). Details backed only by the UNVERIFIED note count as unbacked. If the hunter gave no steps, code replaces the Steps/PoC section with one [TODO].

## Repo layout
```
hunterkit/
├── CLAUDE.md · README.md · .gitignore
├── package.json · tsconfig.json · requirements.txt · hunterkit.py (Python entry)
├── config/        settings.py (LLM_* from .env) · vuln_classes.yaml (OWASP/CWE/CVSS ground truth)
├── corpus/        my_reports/ (style examples) · public_reports.yaml (dedup corpus)   ← don't edit
├── examples/      sample_finding.yaml
├── prompts/       report_system.md · review_system.md
├── src/
│   ├── cli.py · models.py · report_draft.py · review.py · dedup.py · corpus.py · vuln_kb.py · llm.py
│   ├── draft_check.py            code check of drafted reports (stdlib only)
│   ├── cli.ts                    agent REPL and commands
│   ├── types/index.ts
│   ├── skills/code-auditing/     taint-analysis.md · sql-injection.md · idor-analysis.md
│   ├── tools/                    hardened: ProjectFileReader · PatchTool · DirectoryListTool · SemgrepTool · pathGuard
│   ├── ui/                       theme.ts (colours, control-character stripping) · help.ts (command list) · progress.ts (live line) · results.ts (short review output)
│   └── engine/
│       ├── ProjectScan.ts        /scan: file ranking, review progress, coverage
│       ├── FileReviewer.ts       /audit: chunking, grounding, second pass, report
│       ├── HelperContext.ts      imported helper definitions; import parsing (+ @/ ~/ aliases)
│       ├── FindingsStore.ts      findings/<id>.json: ids, statuses, history, reach/siblings/advisories
│       ├── CallerTrace.ts        /trace and reach
│       ├── SiblingGuards.ts      unused stronger checks
│       ├── AdvisoryCheck.ts      /advisories (GitHub advisories)
│       ├── DisclosedReports.ts   /advisories second source: disclosed HackerOne reports via HexBrain (optional)
│       ├── DraftExport.ts        /export
│       ├── RouteMap.ts           /routes: route map across stacks (authz step 1)
│       ├── AuthzReviewer.ts      /authz: handler spans, prompt, code-decided verdicts (authz step 3)
│       ├── SiblingRoutes.ts      /siblings: same-resource routes, the one that skips a shared check (authz step 4)
│       ├── HarMap.ts             /har: route map from the hunter's own HAR capture (offline, values never shown)
│       ├── HarScripts.ts         /har --js: endpoint paths the bundles reference but no request called
│       ├── Programs.ts           /program: per-program scope, out-of-scope, rate limit, required headers (the replay gate)
│       ├── ReplayEngine.ts       /replay: two-account replay (sends, guarded; GET + in-scope only; code-decided verdicts)
│       ├── ApiSpec.ts             /openapi + /graphql: ingest an API spec/introspection for the full endpoint surface (offline)
│       ├── LineQueue.ts          REPL input queue
│       ├── AgentLoop.ts · ToolManager.ts · PermissionManager.ts · ContextManager.ts · SkillManager.ts
│       ├── ChatCompletionsProvider.ts · OpenAICompatProvider.ts · GeminiProvider.ts · TokenTracker.ts
│       └── TaintGraphEngine.ts (/taint) · AuditAgent.ts (old, unused by /audit)
├── scripts/       eval-reviewer.ts · eval-reviewer-lib.ts · eval-authz.ts · eval-authz-lib.ts · fetch-evals.ts · eval-clean.ts · eval-scan.ts (ranking vs real projects; downloads ~700 MB) · probe-models.ts (Gemini only)
├── evals/
│   ├── reviewer/  22 synthetic files + expected.json (11 bug/fix pairs, 9 classes)
│   ├── cve/       9 real GitHub advisories × before/after fix: expected.json + sources.json (files downloaded)
│   └── authz/     10 real authorization advisories × before/after fix (Python, JS/TS, Ruby, Go, PHP): expected.json + sources.json (files downloaded): protected line, guard line on fixed files, class ownership/tenant/policy/order
├── test/          node:test files (*.test.ts)
└── tests_py/      stdlib unittest (run by npm test)
Local only, never committed: .env (chmod 600) · findings/ · programs/ · venv/ · node_modules/
```

## Limits
- `/authz` skips Laravel, Rails, Django and Go handlers. Express mounts written over several lines or built dynamically aren't read; Go route groups and Fastify `route({...})` aren't parsed.
- Caller tracing and siblings are JS/TS only; path aliases other than `@/` and `~/` aren't read.
- Only `/replay --send` sends requests to a target. A 2xx as account B is a strong lead, not proof. HunterKit never builds exploit payloads.
- The draft check can't judge meaning: overstated impact or wrong remediation still needs a human read.

## Design rules (non-negotiable)
1. The LLM judges, code decides. Models grade/extract; code computes verdicts.
2. Never present a non-result as a result. Errors, refusals, timeouts, fallback-model answers,
   missing binaries each get an explicit status. Nothing may silently become "no issues found".
3. Fail closed: no approver = deny writes; unknown tool = deny; path outside root = deny.
4. Everything read from a target (files, tool output) is untrusted data, never instructions.
5. Never write "safe" / "no vulnerabilities". Say what was checked and what wasn't.

## Security rules for tools
- Every path a tool touches: resolve with fs.realpath, then require path.relative(root, real)
  not to start with '..' and not be absolute. String checks (startsWith, includes) are NOT boundaries.
- Do not weaken ProjectFileReader / PatchTool / DirectoryListTool / SemgrepTool. Changes need new tests.
- Subprocesses: execFile with an argument array. Never shell: true, never string commands.
- API keys: headers only, never URLs or logs. Never paste keys in chat or commands; use `read -rs`.
- Only HunterKit's own findings/ and .hunterkit/ are ever written by the agent's code paths — never the audited project.

- Print engine text with `say()` (theme.text), never raw console.log: it strips control characters from target and model text.
- Engine modules return plain text. Colour only in src/ui and cli.ts.
- While something runs, print through `note()` / `progress`, never console.log: a spinner owns the last line. Request, wait and chunk messages go to `engineLog` (verbose only).
- The short view (src/ui/results.ts) may fold results but must count what it folds; `/details` shows all of it.
- /scan --audit uses the primary model only and waits (`patientProvider`); /audit and prompts keep the fallback models.

## Testing conventions
- node:test + node:assert/strict. Files in test/*.test.ts. Python: stdlib unittest in tests_py/.
- No network in tests: inject fake fetch/exec/providers (see test/GeminiProvider.test.ts, test/SemgrepTool.test.ts, test/AdvisoryCheck.test.ts).
- Filesystem tests use fs.mkdtemp sandboxes and clean up in after().
- Every bug fix gets a test that fails on the old code.

## Working rules
- Commit only when tests and typecheck pass, gated by exit code: `npm test && npm run typecheck && git commit … || echo NOT COMMITTED`.
- Never push. Pushing is always manual (`git push` by the owner).
- Don't add dependencies without saying why.
- Don't edit files under venv/, node_modules/, corpus/.
- Don't commit .env or findings/. No real targets, tokens or undisclosed findings in code, tests or docs.