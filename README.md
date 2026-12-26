# HunterKit

Tooling for bug bounty hunters. It maps an app's routes, points at access-control and injection leads in source code, and turns a finding you've confirmed into a clean report.

**The model judges, code decides.** A model may say "this line looks unchecked". Code then checks that the line exists, works out the verdict, and says so plainly when something wasn't checked. Everything HunterKit reports is a lead until you prove it by hand.

> Only use HunterKit on code you may review and on programs that authorise testing. You are responsible for staying in scope.

![HunterKit ranking a small demo project and flagging a route that skips an owner check](docs/screenshot.svg)

> Early version (0.x). Commands and output may change.

## What's inside

| Part | Language | What it does |
|---|---|---|
| **Agent** | TypeScript | Interactive prompt: route maps, access-control leads, data-flow review, two-account replay, duplicate checks |
| **Report CLI** | Python | `draft` a report, `review` how a triager may close it, `dedup` against common bug classes |

Many agent commands need no model or API key.

## Quick start: agent

Needs Node.js 20 or newer.

```bash
git clone https://github.com/ethruz/hunterkit.git
cd hunterkit
npm ci
```

Run it **from inside the project you want to look at**, because it only reads files under the folder it starts in:

```bash
cd ~/code/some-project
~/path/to/hunterkit/node_modules/.bin/tsx ~/path/to/hunterkit/src/cli.ts
```

Then try:

```
HunterKit> /scan
HunterKit> /siblings
HunterKit> /help
```

Commands that use a model need `HUNTERKIT_BASE_URL`, `HUNTERKIT_API_KEY` and `HUNTERKIT_MODELS` (any OpenAI-compatible endpoint), or `GEMINI_API_KEY`. See [.env.example](.env.example).

### Commands

| Command | What it does | Model |
|---|---|---|
| `/scan [path] [--audit [N]]` | Rank every source file, riskiest first. `--audit` reviews the next N with your model and remembers where it stopped | optional |
| `/routes [path]` | Map HTTP routes, the ids they take and any auth hint. Reads Express, Next.js, NestJS, Flask, FastAPI, Django, Rails, Laravel, Go, Spring and ASP.NET patterns | no |
| `/siblings [path]` | Find the route that skips a check its neighbours make | no |
| `/authz [path]` | Per-route access check: who may touch the object the client picked | optional |
| `/audit <path>` | Data-flow review per file, with every claim tied to a real line | yes |
| `/details` | Full report of the last review: every flow, note and unclear result | no |
| `/trace <file>:<line>` | Who calls this function, up to request handlers (JS/TS) | no |
| `/har <file.har> --scope host [--js]` | Route map from your own browser capture, plus endpoints hidden in the JS | no |
| `/chains <file.har>` | Ids one route returns that another accepts | no |
| `/openapi`, `/graphql` | Endpoint list from an API spec or introspection result | no |
| `/csp <file.har\|file.txt>` | Domains a target trusts, from its Content-Security-Policy | no |
| `/program add <name> --scope a,b` | Save a program's scope, rate limit and required headers | no |
| `/replay <file.har> --program <name>` | Two-account replay. Plans only, unless you add `--send` | no |
| `/findings`, `/finding <id>` | Track leads: lead → triaged → confirmed → reported | no |
| `/advisories <id>` | Has this been reported already? Checks published GitHub advisories | no |
| `/export <id>` | Turn a confirmed finding into input for `draft` | no |
| `/help [command]` | All commands, or options and examples for one | no |
| `/theme [name]` | Colours: ocean, ember, matrix, violet, light, plain | no |

`NO_COLOR=1` turns colour off, and it's off automatically when output isn't a terminal.

### Working through a big project

```
HunterKit> /scan                 rank everything (free, no model)
HunterKit> /scan --audit 10      review the 10 riskiest files
HunterKit> /scan --audit 10      carry on with the next 10
```

While it works you see one live line, and only the files with something to look at stand out. It waits out rate limits by itself. Ctrl+C stops after the current file and keeps what's done. `/details` shows everything that was folded away, and `HUNTERKIT_VERBOSE=1` brings back every request.

The report shows what has been reviewed, what is left and what changed since its review. Reviews cover JS, TS and Python; other languages are ranked for you to read.

**How good is the ranking?** We ran it on 16 real open-source projects, at 19 fixes for published advisories, and checked where the affected file landed. After tuning on 9 of them, 6 of the other 10 landed in the top 10% on the first try. We then added framework patterns those misses showed were lacking, and now 18 of 19 land in the top 10% and 11 of 19 in the first 50 files. Those 10 are no longer unseen, so expect results on a new project to be closer to the first number. `npx tsx scripts/eval-scan.ts` repeats the test (about 700 MB of downloads).

### What touches the network

- Model commands (`/audit`, `/scan --audit`, `/authz` and plain prompts) send code from the project you're reviewing to the model provider you set.
- `/advisories` queries GitHub, and HexBrain if you set its key.
- `/replay --send` is the only command that sends requests to a target. It needs a saved program scope and a typed confirmation, sticks to in-scope hosts and the program's rate limit, and is GET-only unless you add `--writes`.

## Quick start: report CLI

Needs Python 3.10 or newer.

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # then fill in the LLM_* lines
```

```bash
python hunterkit.py draft examples/sample_finding.yaml --dry-run   # show the prompt, no API call
python hunterkit.py draft examples/sample_finding.yaml -o report.md
python hunterkit.py review examples/sample_finding.yaml
python hunterkit.py dedup examples/sample_finding.yaml             # offline
```

The drafter doesn't fill gaps with guesses: missing details become `[TODO]`. After drafting, code lists every host, command, version and id in the report that your finding doesn't back up. Still read every line before you submit.

## Limits

- Leads can be wrong in both directions. No output means "nothing flagged", never "safe".
- `/scan` gives a reading order. A low score doesn't mean a file is fine.
- Results from `/audit` and `/authz` depend heavily on the model you use.
- **"A second look agreed" is weak evidence.** The same model checks its own claim, and it usually agrees with itself. In a test on [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) it agreed with all 11 leads from three files; reading the code by hand, two of those were wrong and one was a duplicate.
- `/audit` sees one file plus short pieces of the code it imports. It can miss a check done in another file, or a project setting such as automatic HTML escaping.
- Caller tracing and sibling guards read JS/TS only.
- `/taint` is a pattern search, not real taint analysis.
- HunterKit doesn't write exploits.

### Before you trust a lead

1. **Where does the value come from?** The request, or the session, the server or a config file?
2. **What happens to it on the way?** Open the function being called. A cast such as `parseInt`, or a check there, can settle it.
3. **Do the project's settings already protect it?** Look for template escaping, body parsing and middleware.
4. **Can you show it?** Reproduce it on your own copy or with your own test accounts, within the program's rules.

Then record what you found: `/finding <id> confirmed <what you saw>` or `/finding <id> rejected <why>`.

## Development

```bash
npm test               # TypeScript and Python tests
npm run typecheck
npm run fetch-evals    # optional: download the real-advisory eval files
```

`evals/cve` and `evals/authz` measure the reviewers on real published advisories, before and after the fix. That code belongs to other projects under their own licences, so it isn't in this repo. `fetch-evals` downloads it from fixed commits, removes comments and verifies checksums. Tests that need it are skipped until you do.

Bug reports and pull requests are welcome. Please add a test that fails without your change, and leave real targets, tokens and undisclosed findings out of issues and fixtures.

## Licence

[MIT](LICENSE). Files downloaded by `fetch-evals` keep their original licences.
