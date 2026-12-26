import type { Theme } from './theme';

/** Every command, once. /help, "did you mean" and the unknown-command check all read this list. */
export interface Command {
  name: string;
  usage: string;
  /** One line for the overview. */
  what: string;
  /** Extra lines for /help <command>. */
  more?: string[];
  examples?: string[];
  model?: 'yes' | 'optional';
  group: Group;
}

const GROUPS = ['Find leads in source code', 'Map a live app (from your own capture)', 'Track and report', 'HunterKit'] as const;
type Group = (typeof GROUPS)[number];
const [CODE, LIVE, TRACK, SELF] = GROUPS;

export const COMMANDS: Command[] = [
  { name: 'scan', group: CODE, model: 'optional', usage: '/scan [path] [--top N] [--audit [N]] [--reset]', what: 'Rank the whole project, riskiest files first',
    more: ['Ranking reads every source file and needs no model.', '--audit N reviews the next N files from the top with your model (default 10) and remembers them, so the next run carries on.', 'A file that changed after its review goes back in the queue.', 'It waits out rate limits. Ctrl+C stops after the current file and keeps what is done.', '--reset forgets which files were reviewed.'],
    examples: ['/scan', '/scan server --top 50', '/scan --audit 10'] },
  { name: 'routes', group: CODE, usage: '/routes [path] [--all]', what: 'Every HTTP route: ids it takes, auth hints, what the guard misses', examples: ['/routes', '/routes server/src --all'] },
  { name: 'siblings', group: CODE, usage: '/siblings [path]', what: 'The route that skips a check its neighbours make', examples: ['/siblings'] },
  { name: 'authz', group: CODE, model: 'optional', usage: '/authz [path] [--max N] [--parallel N] [--delay S] [--all]', what: 'Per route: is the object tied to the caller before it is used?',
    more: ['Without a model it only flags handlers with no access check at all.'], examples: ['/authz --max 10', '/authz server --parallel 4'] },
  { name: 'audit', group: CODE, model: 'yes', usage: '/audit <path>', what: 'Data-flow review of a file or small folder (20 files at most)',
    more: ['For a whole project use /scan --audit.'], examples: ['/audit src/routes', '/audit src/upload.ts'] },
  { name: 'details', group: CODE, usage: '/details', what: 'Full report of the last review: every flow, note and unclear result', more: ['Set HUNTERKIT_VERBOSE=1 before starting to see every request and wait as well.'] },
  { name: 'trace', group: CODE, usage: '/trace <file>:<line>', what: 'Who calls this function, up to request handlers (JS/TS)', examples: ['/trace src/image.js:90'] },
  { name: 'taint', group: CODE, usage: '/taint <file>', what: 'Quick pattern search for dangerous calls in one file', examples: ['/taint src/server.js'] },

  { name: 'har', group: LIVE, usage: '/har <file.har> [--scope host[,host] | --program name] [--all] [--js]', what: 'Route map from a HAR you saved in DevTools',
    more: ['Offline: nothing is sent, and no value from the file is shown.', '--js also lists endpoints the scripts mention but the page never called.'], examples: ['/har app.har --scope api.example.com --js'] },
  { name: 'chains', group: LIVE, usage: '/chains <file.har> [--program name] [--mermaid]', what: 'Ids one route returns that another accepts', examples: ['/chains app.har'] },
  { name: 'csp', group: LIVE, usage: '/csp <file.har|file.txt> [--program name]', what: 'Domains the target trusts, from its Content-Security-Policy', examples: ['/csp app.har'] },
  { name: 'openapi', group: LIVE, usage: '/openapi <file.json>', what: 'Endpoints from an OpenAPI or Swagger file', examples: ['/openapi swagger.json'] },
  { name: 'graphql', group: LIVE, usage: '/graphql <introspection.json>', what: 'Queries and mutations that take an id', examples: ['/graphql schema.json'] },
  { name: 'program', group: LIVE, usage: '/program <name> | add <name> --scope a,b [--out c] [--rate 45/min] [--header "K: V"] | rm <name>', what: 'Save a bounty program: scope, rate limit, headers', examples: ['/program add acme --scope *.acme.com --out blog.acme.com --rate 45/min'] },
  { name: 'programs', group: LIVE, usage: '/programs', what: 'List saved programs' },
  { name: 'replay', group: LIVE, usage: '/replay <file.har> --program <name> [--send] [--step] [--writes]', what: "Re-send account A's id requests as account B",
    more: ['Shows the plan only. --send is the one thing in HunterKit that contacts a target, and it asks first.', 'Stays on in-scope hosts at the stored rate. GET only unless you add --writes.', "Account B's session comes from $HUNTERKIT_REPLAY_SESSION. Use test accounts you own."], examples: ['/replay a.har --program acme', '/replay a.har --program acme --send --step'] },

  { name: 'findings', group: TRACK, usage: '/findings [status]', what: 'Saved leads: lead, triaged, confirmed, reported, rejected', examples: ['/findings', '/findings confirmed'] },
  { name: 'finding', group: TRACK, usage: '/finding <id> [<status> <note>]', what: 'Show one, or move it along', more: ['The first few characters of the id are enough. Confirming and rejecting need a note.'], examples: ['/finding 3fa2', '/finding 3fa2 confirmed two accounts: B read A\'s invoice'] },
  { name: 'advisories', group: TRACK, usage: '/advisories <id> [--pkg name] [--repo owner/repo] [--program name]', what: 'Already reported? Checks published GitHub advisories', examples: ['/advisories 3fa2'] },
  { name: 'export', group: TRACK, usage: '/export <id> [--program name] [--repo owner/repo]', what: 'Confirmed finding → input for the report drafter', examples: ['/export 3fa2 --program acme'] },

  { name: 'help', group: SELF, usage: '/help [command]', what: 'This list, or details for one command', examples: ['/help scan'] },
  { name: 'theme', group: SELF, usage: '/theme [name]', what: 'Show or change the colours', examples: ['/theme', '/theme ember'] },
  { name: 'cost', group: SELF, usage: '/cost', what: 'Tokens used this session' },
  { name: 'exit', group: SELF, usage: 'exit', what: 'Quit' }
];

export const findCommand = (word: string): Command | undefined => {
  const n = word.trim().toLowerCase().replace(/^\//, '');
  return COMMANDS.find((x) => x.name === n);
};

function distance(a: string, b: string): number {
  let row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) next[j] = Math.min(next[j - 1]! + 1, row[j]! + 1, row[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    row = next;
  }
  return row[b.length]!;
}

/** The closest command to a typo, or null when nothing is close. */
export function suggest(word: string): string | null {
  const n = word.toLowerCase().replace(/^\//, '');
  const best = COMMANDS.map((x) => ({ name: x.name, d: x.name.startsWith(n) && n.length >= 2 ? 0.5 : distance(n, x.name) })).sort((a, b) => a.d - b.d)[0]!;
  return best.d <= Math.max(1, Math.floor(n.length / 3)) ? best.name : null;
}

const slash = (x: Command) => (x.name === 'exit' ? 'exit' : `/${x.name}`);

export function formatHelp(theme: Theme): string {
  const out: string[] = [];
  const width = Math.max(...COMMANDS.map((x) => slash(x).length)) + 2;
  for (const g of GROUPS) {
    out.push(theme.paint('title', g));
    for (const x of COMMANDS.filter((y) => y.group === g)) {
      const tag = x.model === 'yes' ? theme.paint('warn', '  [model]') : x.model === 'optional' ? theme.paint('dim', '  [model optional]') : '';
      out.push(`  ${theme.paint('accent', slash(x).padEnd(width))}${x.what}${tag}`);
    }
    out.push('');
  }
  out.push(theme.paint('dim', '/help <command> shows options and examples. Anything else you type goes to the model as a prompt.'));
  out.push(theme.paint('dim', 'Everything found is a lead to check by hand. "Nothing flagged" never means safe.'));
  return out.join('\n');
}

export function formatCommandHelp(x: Command, theme: Theme): string {
  const out = [`${theme.paint('title', slash(x))}  ${x.what}`, '', `  ${theme.paint('dim', 'usage')}    ${x.usage}`];
  if (x.model) out.push(`  ${theme.paint('dim', 'model')}    ${x.model === 'yes' ? 'needed' : 'optional'}`);
  if (x.more?.length) { out.push(''); for (const m of x.more) out.push(`  ${m}`); }
  if (x.examples?.length) { out.push('', `  ${theme.paint('dim', 'examples')}`); for (const e of x.examples) out.push(`    ${theme.paint('accent', e)}`); }
  return out.join('\n');
}
