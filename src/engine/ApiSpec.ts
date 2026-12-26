import fs from 'fs/promises';

/**
 * Ingest an API's own contract to get the complete, authoritative endpoint list — not just what you
 * clicked (/har) or what the minified client references (/har --js). Offline: the hunter saves the spec
 * file, HunterKit parses it, nothing is sent.
 *
 *   /openapi <file>  — OpenAPI 3 / Swagger 2 JSON: every route, its id parameters, and whether the spec
 *                      itself declares the operation public (no security requirement).
 *   /graphql <file>  — a GraphQL introspection JSON: every query/mutation, which take an ID argument
 *                      (the read/write IDOR surface).
 *
 * A spec says what *should* exist; it is not proof of a bug. The id-taking operations are the surface to
 * capture and /replay. Spec text is untrusted data — shown cleaned, never executed.
 */

const ID_NAME = /^(id|ids|uuid|guid|slug|key)$|(Id|ID|Ids|IDs|_id|_ids|Uuid|_uuid|Slug|Key)$/;
const isIdName = (n: string) => ID_NAME.test(n) && !/token|secret|passw|session|csrf|api[_-]?key|auth[_-]?(token|key|code|secret)|^password/i.test(n);

export interface ApiRoute {
  method: string;
  /** Path with `{p}` → `:p`. */
  path: string;
  /** Id-bearing parameters: `path :id`, `query.ownerId`, `body.taskId`. */
  idParams: string[];
  /** The spec declares this operation needs no auth (security: [] or none, with none global). */
  public: boolean;
  operationId?: string;
}

export interface OpenApiResult {
  format: 'openapi-3' | 'swagger-2';
  title?: string;
  routes: ApiRoute[];
}

const METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace'];

function schemaKind(sch: any): string {
  if (!sch || typeof sch !== 'object') return '';
  const fmt = String(sch.format ?? '').toLowerCase();
  if (fmt === 'uuid') return 'uuid';
  const t = String(sch.type ?? '').toLowerCase();
  return t === 'integer' || t === 'number' ? 'number' : t || '';
}

/** Parse an OpenAPI 3 or Swagger 2 document (already JSON-parsed). Throws if it is neither. */
export function parseOpenApi(doc: any): OpenApiResult {
  const format: OpenApiResult['format'] = typeof doc?.openapi === 'string' && doc.openapi.startsWith('3') ? 'openapi-3'
    : typeof doc?.swagger === 'string' && doc.swagger.startsWith('2') ? 'swagger-2'
      : (() => { throw new Error('not an OpenAPI 3 or Swagger 2 document (no "openapi: 3.x" or "swagger: 2.0")'); })();
  const globalSecurity = Array.isArray(doc?.security) ? doc.security : null;
  const paths = doc?.paths && typeof doc.paths === 'object' ? doc.paths : {};
  const routes: ApiRoute[] = [];
  for (const [rawPath, item] of Object.entries<any>(paths)) {
    if (!item || typeof item !== 'object') continue;
    const pathLevelParams = Array.isArray(item.parameters) ? item.parameters : [];
    const braces = [...rawPath.matchAll(/\{([^}]+)\}/g)].map((m) => m[1]!);
    const path = rawPath.replace(/\{([^}]+)\}/g, (_m, p) => `:${p}`);
    for (const method of METHODS) {
      const op = item[method];
      if (!op || typeof op !== 'object') continue;
      const params = [...pathLevelParams, ...(Array.isArray(op.parameters) ? op.parameters : [])];
      const idParams: string[] = [];
      for (const b of braces) {
        const p = params.find((x: any) => x?.in === 'path' && x?.name === b);
        const kind = schemaKind(p?.schema ?? p);
        idParams.push(`path :${b}${kind ? ` (${kind})` : ''}`);
      }
      for (const p of params) {
        if (p?.in === 'query' && typeof p.name === 'string' && isIdName(p.name)) idParams.push(`query.${p.name}`);
      }
      // body ids: v3 requestBody.content[*].schema.properties; v2 parameter in:body
      const bodySchemas: any[] = [];
      if (op.requestBody?.content) for (const c of Object.values<any>(op.requestBody.content)) if (c?.schema) bodySchemas.push(c.schema);
      for (const p of params) if (p?.in === 'body' && p.schema) bodySchemas.push(p.schema);
      for (const sch of bodySchemas) {
        const props = sch?.properties && typeof sch.properties === 'object' ? sch.properties : {};
        for (const name of Object.keys(props)) if (isIdName(name)) idParams.push(`body.${name}`);
      }
      const security = Array.isArray(op.security) ? op.security : globalSecurity;
      const isPublic = !security || security.length === 0;
      routes.push({ method: method.toUpperCase(), path, idParams: [...new Set(idParams)], public: isPublic, ...(typeof op.operationId === 'string' ? { operationId: op.operationId } : {}) });
    }
  }
  routes.sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
  return { format, ...(typeof doc?.info?.title === 'string' ? { title: doc.info.title } : {}), routes };
}

export interface GqlOp {
  kind: 'query' | 'mutation';
  name: string;
  /** Arguments that are an ID type or id-named. */
  idArgs: string[];
  returnType: string;
}

export interface GraphQLResult {
  queries: number;
  mutations: number;
  ops: GqlOp[];
}

/** Unwrap NON_NULL / LIST wrappers to the named type. */
function namedType(t: any): { name: string; isId: boolean } {
  let cur = t;
  for (let i = 0; i < 12 && cur && (cur.kind === 'NON_NULL' || cur.kind === 'LIST'); i++) cur = cur.ofType;
  const name = String(cur?.name ?? '');
  return { name, isId: name === 'ID' };
}

/** Parse a GraphQL introspection result (the JSON from an introspection query, with or without a `data` wrapper). */
export function parseGraphQL(doc: any): GraphQLResult {
  const schema = doc?.data?.__schema ?? doc?.__schema ?? doc?.data?.schema;
  if (!schema || !Array.isArray(schema.types)) throw new Error('not a GraphQL introspection result (no data.__schema.types)');
  const typeByName = new Map<string, any>();
  for (const t of schema.types) if (t?.name) typeByName.set(t.name, t);
  const ops: GqlOp[] = [];
  const collect = (rootName: string | undefined, kind: 'query' | 'mutation') => {
    if (!rootName) return;
    const root = typeByName.get(rootName);
    if (!root || !Array.isArray(root.fields)) return;
    for (const f of root.fields) {
      if (!f?.name) continue;
      const idArgs: string[] = [];
      for (const a of Array.isArray(f.args) ? f.args : []) {
        const nt = namedType(a?.type);
        if (nt.isId || (typeof a?.name === 'string' && isIdName(a.name))) idArgs.push(`${a.name}${nt.name ? ` (${nt.name})` : ''}`);
      }
      ops.push({ kind, name: f.name, idArgs: [...new Set(idArgs)], returnType: namedType(f.type).name });
    }
  };
  collect(schema.queryType?.name, 'query');
  collect(schema.mutationType?.name, 'mutation');
  ops.sort((a, b) => (a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind === 'mutation' ? -1 : 1));
  return { queries: ops.filter((o) => o.kind === 'query').length, mutations: ops.filter((o) => o.kind === 'mutation').length, ops };
}

/** Read and JSON-parse a spec file the hunter saved. */
export async function readJsonSpec(file: string): Promise<any> {
  let real: string;
  try { real = await fs.realpath(file.startsWith('~/') ? file.replace(/^~/, process.env.HOME ?? '~') : file); }
  catch { throw new Error(`cannot open ${file} — check the path`); }
  const st = await fs.stat(real);
  if (!st.isFile()) throw new Error(`${file} is not a file`);
  if (st.size > 64 * 1024 * 1024) throw new Error(`${file} is over 64 MB — too large`);
  let text: string;
  try { text = await fs.readFile(real, 'utf8'); } catch (err: any) { throw new Error(`could not read ${file}: ${err?.message ?? err}`); }
  try { return JSON.parse(text); } catch { throw new Error(`${file} is not valid JSON (YAML specs: convert to JSON first)`); }
}

export function formatOpenApi(r: OpenApiResult, clean: (s: string, max?: number) => string = (s) => s): string {
  const withId = r.routes.filter((x) => x.idParams.length);
  const pub = r.routes.filter((x) => x.public);
  const out = [`OpenAPI (${r.format})${r.title ? ` — ${clean(r.title, 60)}` : ''}: ${r.routes.length} operation(s), ${withId.length} take an object id, ${pub.length} declared public (no auth in the spec).`];
  if (withId.length) {
    out.push('  ▸ Take an object id — capture these and /replay with a second account');
    for (const x of withId) out.push(`    ${x.method.padEnd(6)} ${clean(x.path, 70)}${x.public ? '  [PUBLIC per spec]' : ''}  — ${x.idParams.map((i) => clean(i, 40)).join('; ')}`);
  }
  const pubNoId = pub.filter((x) => !x.idParams.length);
  if (pubNoId.length) {
    out.push('  ▸ Declared public (no security), no object id');
    for (const x of pubNoId) out.push(`    ${x.method.padEnd(6)} ${clean(x.path, 70)}`);
  }
  out.push('  The spec says what should exist and what it claims is public — not that any route is vulnerable. Confirm by testing.');
  return out.join('\n');
}

export function formatGraphQL(r: GraphQLResult, clean: (s: string, max?: number) => string = (s) => s): string {
  const idOps = r.ops.filter((o) => o.idArgs.length);
  const out = [`GraphQL introspection: ${r.queries} quer(y/ies), ${r.mutations} mutation(s); ${idOps.length} take an id argument.`];
  const muts = idOps.filter((o) => o.kind === 'mutation');
  const qs = idOps.filter((o) => o.kind === 'query');
  if (muts.length) {
    out.push('  ▸ Mutations that take an id — write-IDOR / broken-access surface');
    for (const o of muts) out.push(`    ${clean(o.name, 50)}(${o.idArgs.map((a) => clean(a, 30)).join(', ')}) : ${clean(o.returnType, 30)}`);
  }
  if (qs.length) {
    out.push('  ▸ Queries that take an id — read-IDOR surface');
    for (const o of qs) out.push(`    ${clean(o.name, 50)}(${o.idArgs.map((a) => clean(a, 30)).join(', ')}) : ${clean(o.returnType, 30)}`);
  }
  if (!idOps.length) out.push('  No operation takes an ID-typed or id-named argument. (Introspection may be partial, or ids are nested in input objects.)');
  out.push('  Introspection lists the schema; it is not proof of a missing check. Send each as a second account and compare.');
  return out.join('\n');
}
