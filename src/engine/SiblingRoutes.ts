import path from 'path';
import { locateHandler } from './AuthzReviewer';
import { candidatePaths, extractDefinition, parseLocalImports, ReadFn } from './HelperContext';
import { authName, maskComments, objectRefs, Route } from './RouteMap';
import type { RouteLead } from './FindingsStore';

/**
 * Sibling routes (authz step 4): routes on the same resource usually share their checks. A route
 * that skips a check most of its siblings make is a lead — e.g. five `POST /api/tasks/:id/...`
 * handlers call `isAssignee` and `/links` does not.
 *
 * Code only, no model: the checks are names read from the handler (and up to two levels into the
 * local functions it calls), so the result does not drift between runs. A missing name is a lead, never
 * proof — the route may check differently, or not need the check by design.
 */

export interface RouteChecks {
  route: Route;
  /** Check tokens: `requireAdmin`, `assertProjectAccess`, `compare:assignee` (an inline owner comparison). */
  tokens: string[];
  /** False when the handler could not be read (named in another file this scan does not follow, or unreadable). */
  located: boolean;
  /** Local functions the handler calls whose bodies were read too. */
  followed: string[];
}

export interface SiblingGap {
  route: Route;
  /** The check this route does not make. */
  missing: string;
  /** How many sibling routes make it, out of how many siblings were read. */
  have: number;
  of: number;
  resource: string;
  kind: 'write' | 'read';
  /** What kind of check is missing: access-control, a role gate, or a business-logic rule. */
  category: CheckCategory;
  /** Does the flagged route make any access-control check of its own (then a missing one is likely fine)? */
  routeHasAccess: boolean;
}

export type CheckCategory = 'access' | 'role' | 'logic';

/**
 * What a check name is about. Only a missing *access* check (ownership/membership/tenant) on a route that
 * has none of its own is an IDOR/broken-access lead. A role gate (requireAdmin) is privilege-escalation
 * territory — often a user action by design. A business-logic rule (assertNotOwnTicket) is rarely a
 * security gap. Names only, so this is a hint; the hunter still reads the handler.
 */
export function checkCategory(token: string): CheckCategory {
  if (token.startsWith('compare:')) return 'access'; // an inline owner comparison is ownership
  const t = token.toLowerCase();
  if (/admin|\brole\b|roles|permission|privilege|superuser|\bstaff\b|\bsudo\b/.test(t)) return 'role';
  if (/owner|author|assignee|creator|access|member|tenant|belong|current.?user|same.?user|is.?mine|can(view|edit|read|write|delete|manage|access)|authori[sz]e|guard/.test(t)) return 'access';
  return 'logic'; // note: pure authn (requireAuth/requireUser/login) is NOT authorization — a future 'authn' category, not folded into access so it never suppresses an IDOR lead
}

/** Names of calls that decide access. */
const CHECK_CALL =
  /^(assert|check|verify|ensure|require|authori[sz]e|can|is|has|allow|permit|guard|must)[A-Z_]|^(can|authorize|authorise|guard)$|(Owner|Access|Member|Permission|Role|Admin|Assignee|Author)s?$/;
/** Look like checks, never are. */
const NOT_A_CHECK = /^(isArray|isNaN|isFinite|isInteger|isSafeInteger|isValid\w*|isEmpty|isString|isNumber|isObject|isDate|isBuffer|isMatch|isEqual|hasOwnProperty|hasOwn|has|is|isDirectory|isFile|requireActual|checkbox\w*|checkSum\w*)$/;
const CALL = /(?<![\w$])([A-Za-z_$][\w$]*)\s*\(/g; // lookbehind: nested calls a(b(x)) are both found
/** Inline owner comparisons: task.assigneeId === user.id, post.author.equals(req.user._id), doc.user_id != current_user.id */
const OWNER_COMPARE = /\b[\w$]+\.(userId|ownerId|authorId|assigneeId|creatorId|createdBy|user_id|owner_id|author_id|assignee_id|created_by|owner|author|assignee|creator)\b[^;\n]{0,80}?(===|!==|==|!=|\.equals\(|\.toString\(\)\s*[!=]==)/;
const KEYWORDS = /^(if|for|while|switch|catch|return|function|await|typeof|new|super|async|import|require)$/;

function normField(f: string): string {
  return f.replace(/(_?id|Id|_by|By)$/, '').toLowerCase();
}

/** Check tokens in a block of code. */
export function checkTokens(code: string): string[] {
  const out = new Set<string>();
  for (const m of code.matchAll(CALL)) {
    const name = m[1]!;
    if (KEYWORDS.test(name) || NOT_A_CHECK.test(name)) continue;
    if (CHECK_CALL.test(name)) out.add(name);
  }
  for (const line of code.split('\n')) {
    const m = line.match(OWNER_COMPARE);
    if (m) out.add(`compare:${normField(m[1]!)}`);
  }
  return [...out].sort();
}

const isWrite = (method: string) => !/^(GET|HEAD|OPTIONS)$/i.test(method);

/**
 * The resource a route acts on: its path up to and including the first object id
 * (`/api/tasks/:id/links` → `/api/tasks/:id`). A route whose id is in the query or body groups by its
 * own path. Placeholders are normalised so `:id`, `{id}` and `<int:id>` group together.
 */
export function resourceKey(r: Route): string {
  const segs = r.path.split('/');
  const isParam = (s: string) => /^(:|\{|<|\[)/.test(s) || /^\$\{/.test(s);
  const k = segs.findIndex(isParam);
  const kept = k >= 0 ? segs.slice(0, k + 1) : segs;
  return kept.map((s) => (isParam(s) ? ':id' : s)).join('/') || '/';
}

/** Read one route's checks: its handler, its route-level middleware, and `depth` levels into the local functions it calls. */
/** How many levels of local calls to follow from the handler (2: route → service → helper). */
export const DEFAULT_DEPTH = 2;

export async function routeChecks(route: Route, read: ReadFn, depth = DEFAULT_DEPTH): Promise<RouteChecks> {
  const tokens = new Set<string>();
  const routeLevel = route.auth.kind === 'route' || route.auth.kind === 'class' || route.auth.kind === 'file' || route.auth.kind === 'group'
    ? authName(route.auth.evidence ?? '') : null;
  if (routeLevel) tokens.add(routeLevel);
  let h: Awaited<ReturnType<typeof locateHandler>> = null;
  try { h = await locateHandler(route, read); } catch { h = null; }
  if (!h) return { route, tokens: [...tokens].sort(), located: false, followed: [] };
  const masked = maskComments(h.text, h.file).split('\n');
  const body = masked.slice(h.span.start - 1, h.span.end).join('\n');
  for (const t of checkTokens(body)) tokens.add(t);
  // Follow the local functions this handler calls, `depth` levels down (thin routes delegate to
  // services, and services to helpers: GET /projects/:id/spec → service → specRole →
  // assertProjectAccess was flagged "no assertProjectAccess" with one level).
  const followed: string[] = [];
  const seen = new Set<string>();
  const follow = async (file: string, text: string, code: string, left: number): Promise<void> => {
    if (left <= 0 || seen.size >= 40) return;
    const called = new Set([...code.matchAll(CALL)].map((m) => m[1]!).filter((n) => !KEYWORDS.test(n)));
    const imports = parseLocalImports(text);
    for (const name of called) {
      const key = `${file}#${name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      let defFile = file, defText = text, def: string | null = null;
      const imp = imports.find((i) => i.names.some((n) => n.local === name));
      if (imp) {
        const n = imp.names.find((x) => x.local === name)!;
        let src: string | null = null, at = '';
        for (const c of candidatePaths(file, imp.specifier)) {
          const cand = c.split(path.sep).join('/');
          try { src = await read(cand); at = cand; break; } catch { /* next candidate */ }
        }
        if (src === null) continue;
        const masked = maskComments(src, at);
        def = extractDefinition(masked, n.imported, 80) ?? extractDefinition(masked, n.local, 80);
        defFile = at; defText = src;
      } else {
        // A function defined in the same file (a local helper in the route or service file).
        def = extractDefinition(maskComments(text, file), name, 80);
      }
      if (!def) continue;
      followed.push(name);
      for (const t of checkTokens(def)) tokens.add(t);
      await follow(defFile, defText, def, left - 1);
    }
  };
  await follow(h.file, h.text, body, depth);
  return { route, tokens: [...tokens].sort(), located: true, followed: [...new Set(followed)].sort() };
}

/**
 * Code decides. Within a resource, compare writes with writes and reads with reads. A check made by
 * at least `minHave` siblings and by at least `share` of the siblings that were read, but not by this
 * route, is a gap. Groups with fewer than `minGroup` readable routes say nothing.
 */
export function siblingGaps(all: RouteChecks[], opts: { minGroup?: number; minHave?: number; share?: number } = {}): SiblingGap[] {
  const minGroup = opts.minGroup ?? 3, minHave = opts.minHave ?? 2, share = opts.share ?? 0.6;
  const groups = new Map<string, RouteChecks[]>();
  for (const c of all) {
    if (!c.located) continue;
    const key = `${resourceKey(c.route)}|${isWrite(c.route.method) ? 'write' : 'read'}`;
    groups.set(key, [...(groups.get(key) ?? []), c]);
  }
  const gaps: SiblingGap[] = [];
  for (const [key, members] of groups) {
    if (members.length < minGroup) continue;
    const [resource, kind] = key.split('|') as [string, 'write' | 'read'];
    const count = new Map<string, number>();
    for (const m of members) for (const t of m.tokens) count.set(t, (count.get(t) ?? 0) + 1);
    for (const [t, n] of count) {
      if (n < minHave || n / members.length < share || n === members.length) continue;
      const category = checkCategory(t);
      for (const m of members) {
        if (m.tokens.includes(t)) continue;
        const routeHasAccess = m.tokens.some((tok) => checkCategory(tok) === 'access');
        gaps.push({ route: m.route, missing: t, have: n, of: members.length, resource, kind, category, routeHasAccess });
      }
    }
  }
  return gaps.sort((a, b) => a.resource.localeCompare(b.resource) || a.route.path.localeCompare(b.route.path) || a.missing.localeCompare(b.missing));
}

/** Which bucket a gap falls in: a real access lead, a role (priv-esc) note, or likely-fine. */
export function gapClass(g: SiblingGap): 'access-lead' | 'role' | 'other' {
  if (g.category === 'access' && !g.routeHasAccess) return 'access-lead';
  if (g.category === 'role' && !g.routeHasAccess) return 'role';
  return 'other';
}

export function formatSiblings(checks: RouteChecks[], gaps: SiblingGap[], clean: (s: string, max?: number) => string = (s) => s): string {
  const out: string[] = [];
  const located = checks.filter((c) => c.located).length;
  const groups = new Set(checks.filter((c) => c.located).map((c) => `${resourceKey(c.route)}|${isWrite(c.route.method)}`));
  const leads = gaps.filter((g) => gapClass(g) === 'access-lead');
  const roleGaps = gaps.filter((g) => gapClass(g) === 'role');
  const other = gaps.filter((g) => gapClass(g) === 'other');
  out.push(`Sibling routes: ${checks.length} route(s) with an object id, ${located} handler(s) read, ${groups.size} resource group(s) — ${leads.length} access lead(s), ${roleGaps.length} role gap(s), ${other.length} other.`);
  const line = (g: SiblingGap) => `    ${g.route.method.padEnd(6)} ${clean(g.route.path, 60)}  — no ${clean(g.missing, 40)}: ${g.have} of ${g.of} sibling ${g.kind}s on ${clean(g.resource, 50)} make it  [${clean(g.route.file, 60)}:${g.route.line}]`;
  if (leads.length) {
    out.push('  ▸ No access check its siblings make, and none of its own — IDOR / broken-access lead');
    for (const g of leads) out.push(line(g));
  }
  if (roleGaps.length) {
    out.push('  ▸ Skips a role check (e.g. requireAdmin) its siblings make — privilege-escalation candidate; often a user action by design, verify');
    for (const g of roleGaps) out.push(line(g));
  }
  if (other.length) {
    out.push('  ▸ Skips a business-logic check, or checks access another way — usually not a security gap');
    for (const g of other) out.push(`${line(g)}  [${g.category}${g.routeHasAccess ? '; route has its own access check' : ''}]`);
  }
  if (!gaps.length && located) {
    out.push('  No route skips a check most of its siblings make. This compares check names only: it does not show the checks are correct.');
  }
  const unread = checks.filter((c) => !c.located).length;
  if (unread) out.push(`  note: ${unread} handler(s) not read (registered by name in another file, or a stack whose handlers are not followed yet) — not compared`);
  out.push('  Names, not proof: a route may check another way, or not need the check by design. Confirm by hand.');
  return out.join('\n');
}

/** Routes worth comparing: the ones that take an object id. */
export const siblingCandidates = (routes: Route[]) => routes.filter((r) => objectRefs(r).length > 0);

/** The id key for a /siblings gap: route + the check it skips. */
export const siblingKey = (g: { route: { method: string; path: string }; missing: string }) => `siblings ${g.route.method} ${g.route.path} -${g.missing}`;

/**
 * /siblings gaps → findings (code only, so trusted). `reviewed` covers every (route, check) pair this run
 * compared, so a saved gap that no longer shows up can be reported as cleared.
 */
export function siblingLeads(checks: RouteChecks[], gaps: SiblingGap[]): { leads: RouteLead[]; reviewed: string[] } {
  const tokensOf = new Map(checks.map((c) => [c.route, c]));
  // Only a real access-control gap becomes a saved lead; role and business-logic gaps are shown, not saved.
  const leads = gaps.filter((g) => gapClass(g) === 'access-lead').map((g): RouteLead => {
    const c = tokensOf.get(g.route);
    return {
      origin: 'route-siblings',
      file: g.route.file,
      line: g.route.line,
      route: { method: g.route.method, path: g.route.path },
      key: siblingKey(g),
      input: `the caller-chosen object (${objectRefs(g.route).join('; ') || 'id'})`,
      sink: `${g.route.method} ${g.route.path} (its handler)`,
      checks: c?.tokens.length ? c.tokens : [],
      reason: `no access check: ${g.have} of ${g.of} sibling ${g.kind}s on ${g.resource} make ${g.missing}, this one has none (names, not proof)`,
      trusted: true
    };
  });
  // Every check made in a group could be a gap for any member: those pairs were all compared.
  const reviewed: string[] = [];
  const allTokens = new Set(checks.flatMap((c) => c.tokens));
  for (const c of checks) if (c.located) for (const t of allTokens) reviewed.push(`${c.route.file}\0${siblingKey({ route: c.route, missing: t })}`);
  return { leads, reviewed };
}
