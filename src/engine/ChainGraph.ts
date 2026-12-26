import { idKind, templatePath, IdKind } from './HarMap';
import { classifyHost, Program } from './Programs';

/**
 * Chain graph (offline). The money bug is rarely one finding — it's a low finding that feeds another:
 * a list endpoint hands you ids, a detail/write endpoint trusts them. This reads a HAR the hunter
 * captured and draws the edge that matters: an object id a route RETURNS that another route ACCEPTS.
 *
 * Nodes are routes (method + host + templated path). An edge A --id--> B means a concrete id value
 * appeared in A's response and in B's request (path, query, or body). That is a CHAIN LEAD: if B's
 * access control is weak, the ids A leaks are the keys to feed it. Code finds the edge from the real
 * values; nothing is sent, nothing is saved. A lead still needs a two-account test (/replay) to confirm.
 */

// An id-named key (projectId, user_id, uuid) that is not a secret/token name.
const ID_NAME = /^(id|ids|uuid|guid)$|(Id|ID|Ids|IDs|_id|_ids|Uuid|_uuid)$/;
const SECRET_NAME = /token|secret|passw|pwd|session|^auth$|authoriz|auth_?(key|code)|api[_-]?key|signature|^sig$|^code$|jwt|(^|_)otp|csrf|xsrf|nonce|cookie/i;
const isIdName = (k: string) => ID_NAME.test(k) && !SECRET_NAME.test(k);

/** A value that is an id ANYWHERE (not only under an id-named key): uuid / objectid. Keeps noise down. */
function strongId(v: string): IdKind | null {
  const k = idKind(v, false); // no bare numbers
  return k === 'uuid' || k === 'objectid' ? k : null;
}

export interface GraphNode {
  key: string; // method + ' ' + host + templatedPath — the identity
  method: string;
  host: string;
  path: string; // templated: /api/projects/:id
  returnsCount: number; // distinct id values this route returned (a high count = a harvest/list endpoint)
}

export interface ChainEdge {
  from: string; // node key that RETURNED the id
  to: string; // node key that ACCEPTED it
  kind: IdKind;
  example: string; // one real id value seen on both sides (truncated)
  count: number; // distinct id values shared from->to
}

export interface ChainGraph {
  nodes: Map<string, GraphNode>;
  edges: ChainEdge[];
  idsScanned: number;
  noResponseBody: number; // responses with no body in the file — their "returns" are missing
}

/** Collect id values from a parsed JSON value. Numbers/hex/opaque count only under an id-named key; uuid/objectid anywhere. */
function collectJsonIds(node: any, out: Map<string, IdKind>, underIdKey = false): void {
  if (node == null) return;
  if (typeof node === 'number' || typeof node === 'string') {
    const v = String(node);
    const k = underIdKey ? idKind(v, true) : strongId(v);
    if (k) out.set(v, k);
    return;
  }
  if (Array.isArray(node)) { for (const x of node) collectJsonIds(x, out, underIdKey); return; }
  if (typeof node === 'object') {
    for (const [key, val] of Object.entries(node)) collectJsonIds(val, out, isIdName(key));
  }
}

function parseMaybeJson(text: unknown): any {
  if (typeof text !== 'string' || !text.trim()) return null;
  try { return JSON.parse(text); } catch { return null; }
}

/** Id values a request SENDS: path segments, query values, and ids in a JSON body. */
function requestIds(url: URL, bodyText: unknown): Map<string, IdKind> {
  const out = new Map<string, IdKind>();
  for (const seg of url.pathname.split('/').filter(Boolean)) {
    let d = seg; try { d = decodeURIComponent(seg); } catch { /* keep */ }
    const k = idKind(d); if (k) out.set(d, k);
  }
  for (const [key, v] of url.searchParams) {
    if (key.startsWith('_')) continue;
    const k = isIdName(key) ? idKind(v, true) : strongId(v);
    if (k && !SECRET_NAME.test(key)) out.set(v, k);
  }
  collectJsonIds(parseMaybeJson(bodyText), out);
  return out;
}

/** Id values a response RETURNS: ids in its JSON body. */
function responseIds(res: any): Map<string, IdKind> {
  const out = new Map<string, IdKind>();
  if (res?.content?.encoding === 'base64') return out;
  collectJsonIds(parseMaybeJson(res?.content?.text), out);
  return out;
}

export function buildChainGraph(har: any): ChainGraph {
  const entries: any[] = Array.isArray(har?.log?.entries) ? har.log.entries : [];
  const nodes = new Map<string, GraphNode>();
  // value -> { kind, returnedBy: node keys, sentBy: node keys }
  const flows = new Map<string, { kind: IdKind; returnedBy: Set<string>; sentBy: Set<string> }>();
  const returnsByNode = new Map<string, Set<string>>();
  let noResponseBody = 0;

  for (const e of entries) {
    const req = e?.request, res = e?.response;
    let url: URL;
    try { url = new URL(String(req?.url)); } catch { continue; }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') continue;
    const method = String(req?.method ?? 'GET').toUpperCase();
    if (method === 'OPTIONS') continue;
    const t = templatePath(url.pathname);
    const key = `${method} ${url.host}${t.path}`;
    if (!nodes.has(key)) nodes.set(key, { key, method, host: url.host, path: t.path, returnsCount: 0 });

    const sent = requestIds(url, req?.postData?.text);
    const got = responseIds(res);
    if (!got.size && typeof res?.content?.text !== 'string' && (Number(res?.status) || 0) >= 200) noResponseBody++;

    const retSet = returnsByNode.get(key) ?? new Set<string>();
    for (const [v, kind] of got) {
      retSet.add(v);
      const f = flows.get(v) ?? { kind, returnedBy: new Set(), sentBy: new Set() };
      f.returnedBy.add(key); flows.set(v, f);
    }
    returnsByNode.set(key, retSet);
    for (const [v, kind] of sent) {
      const f = flows.get(v) ?? { kind, returnedBy: new Set(), sentBy: new Set() };
      f.sentBy.add(key); flows.set(v, f);
    }
  }

  for (const [key, set] of returnsByNode) nodes.get(key)!.returnsCount = set.size;

  // Edge A->B when a value A returned is sent by B (B != A). Group by (from,to,kind).
  const edgeMap = new Map<string, ChainEdge>();
  for (const [value, f] of flows) {
    if (!f.returnedBy.size || !f.sentBy.size) continue;
    for (const from of f.returnedBy) {
      for (const to of f.sentBy) {
        if (from === to) continue; // a route using its own ids is not a chain
        const ek = `${from}\u0000${to}\u0000${f.kind}`;
        const ex = edgeMap.get(ek);
        if (ex) { ex.count++; } else {
          edgeMap.set(ek, { from, to, kind: f.kind, example: value.slice(0, 24), count: 1 });
        }
      }
    }
  }

  const edges = [...edgeMap.values()].sort((a, b) => {
    const la = nodes.get(a.from)!.returnsCount, lb = nodes.get(b.from)!.returnsCount;
    if (lb !== la) return lb - la; // harvest endpoints (return many ids) first
    return b.count - a.count;
  });
  return { nodes, edges, idsScanned: flows.size, noResponseBody };
}

export function formatChains(
  g: ChainGraph,
  opts: { program?: Pick<Program, 'scope' | 'outOfScope'>; clean?: (s: string, n?: number) => string } = {}
): string {
  const clean = opts.clean ?? ((s) => s);
  const scopeTag = (host: string) => {
    if (!opts.program) return '';
    const c = classifyHost(host, opts.program);
    return c === 'out' ? ' [OUT OF SCOPE]' : c === 'unlisted' ? ' [unlisted]' : '';
  };
  if (!g.edges.length) {
    const out = [`No id-flow chains found across ${g.nodes.size} route(s), ${g.idsScanned} id value(s) scanned — no object id a route returned was sent to another route.`];
    if (g.noResponseBody) out.push(`  ${g.noResponseBody} response(s) had no body in this file, so returned ids are incomplete — in Chrome use "Save all as HAR (with content)" and tick "Disable cache".`);
    out.push('  Capture a flow that opens a LIST and then a single item/action, so an id can be seen leaving one route and entering another.');
    return out.join('\n');
  }
  const out = [`Chain leads — ${g.edges.length} id-flow edge(s) across ${g.nodes.size} route(s). Offline; nothing sent.`];
  for (const e of g.edges) {
    const from = g.nodes.get(e.from)!, to = g.nodes.get(e.to)!;
    const harvest = from.returnsCount >= 5 ? ` (returns ${from.returnsCount} ids — a harvest point)` : '';
    out.push(`\n  ${clean(e.from, 54)}${scopeTag(from.host)}${harvest}`);
    out.push(`    --${e.kind}${e.count > 1 ? ` ×${e.count}` : ''}-->  ${clean(e.to, 54)}${scopeTag(to.host)}`);
    out.push(`    e.g. id ${clean(e.example, 26)} is returned by the first and accepted by the second`);
  }
  out.push('\n  Each edge is a LEAD: the first route hands you ids the second trusts. Confirm with a two-account test (/replay) that account B can use account A\'s id on the second route before reporting a chain.');
  if (g.noResponseBody) out.push(`  (${g.noResponseBody} response(s) had no body — more chains may exist; recapture "with content".)`);
  return out.join('\n');
}

/** Mermaid flowchart of the chain graph — paste into a .md or the Mermaid live editor to see the picture. */
export function chainsToMermaid(g: ChainGraph): string {
  const connected = new Set<string>();
  for (const e of g.edges) { connected.add(e.from); connected.add(e.to); }
  if (!connected.size) return 'flowchart LR\n  empty["no id-flow chains in this capture"]';
  const ids = new Map<string, string>();
  let i = 0;
  for (const k of connected) ids.set(k, `n${i++}`);
  const esc = (s: string) => s.replace(/"/g, "'");
  const out = ['flowchart LR'];
  for (const k of connected) out.push(`  ${ids.get(k)}["${esc(k)}"]`);
  for (const e of g.edges) out.push(`  ${ids.get(e.from)} -->|${e.kind}${e.count > 1 ? ` ×${e.count}` : ''}| ${ids.get(e.to)}`);
  return out.join('\n');
}
