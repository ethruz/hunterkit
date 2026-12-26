import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { formatGraphQL, formatOpenApi, parseGraphQL, parseOpenApi, readJsonSpec } from '../src/engine/ApiSpec';

const OPENAPI3 = {
  openapi: '3.0.1',
  info: { title: 'Lightspark API' },
  security: [{ bearerAuth: [] }],   // global: auth required by default
  paths: {
    '/invoices/{id}': {
      parameters: [{ name: 'id', in: 'path', schema: { type: 'string', format: 'uuid' } }],
      get: { operationId: 'getInvoice', responses: {} },
      delete: { responses: {} }
    },
    '/attachments': {
      get: { parameters: [{ name: 'ownerId', in: 'query', schema: { type: 'string' } }, { name: 'page', in: 'query', schema: { type: 'integer' } }], responses: {} }
    },
    '/transfers': {
      post: { requestBody: { content: { 'application/json': { schema: { properties: { amount: { type: 'number' }, sourceAccountId: { type: 'string' } } } } } }, responses: {} }
    },
    '/health': {
      get: { security: [], responses: {} }   // explicitly public
    }
  }
};

test('parseOpenApi (v3): path/query/body ids extracted; global security vs explicit public', () => {
  const r = parseOpenApi(OPENAPI3);
  assert.equal(r.format, 'openapi-3');
  assert.equal(r.title, 'Lightspark API');
  const by = (m: string, p: string) => r.routes.find((x) => x.method === m && x.path === p)!;
  assert.deepEqual(by('GET', '/invoices/:id').idParams, ['path :id (uuid)']);
  assert.equal(by('GET', '/invoices/:id').public, false, 'inherits global security');
  assert.deepEqual(by('GET', '/attachments').idParams, ['query.ownerId'], 'page is not an id');
  assert.deepEqual(by('POST', '/transfers').idParams, ['body.sourceAccountId'], 'amount is not an id');
  assert.equal(by('GET', '/health').public, true, 'security: [] overrides the global requirement');
  assert.equal(by('GET', '/invoices/:id').operationId, 'getInvoice');
});

test('parseOpenApi (swagger 2): version detected; in:body params read', () => {
  const sw = { swagger: '2.0', paths: { '/users/{userId}': { get: { parameters: [{ name: 'userId', in: 'path', type: 'integer' }], responses: {} } },
    '/posts': { post: { parameters: [{ name: 'body', in: 'body', schema: { properties: { authorId: { type: 'string' }, title: { type: 'string' } } } }], responses: {} } } } };
  const r = parseOpenApi(sw);
  assert.equal(r.format, 'swagger-2');
  assert.deepEqual(r.routes.find((x) => x.path === '/users/:userId')!.idParams, ['path :userId (number)']);
  assert.deepEqual(r.routes.find((x) => x.path === '/posts')!.idParams, ['body.authorId']);
  assert.throws(() => parseOpenApi({ info: {} }), /not an OpenAPI 3 or Swagger 2/);
});

test('formatOpenApi: id routes first, PUBLIC marked, never "safe"', () => {
  const out = formatOpenApi(parseOpenApi(OPENAPI3));
  assert.match(out, /Take an object id — capture these and \/replay/);
  assert.match(out, /GET {4}\/invoices\/:id  — path :id \(uuid\)/);
  assert.match(out, /GET {4}\/health/);
  assert.match(out, /declared public \(no security\)/i);
  assert.doesNotMatch(out, /\bsafe\b/i);
});

const INTROSPECTION = { data: { __schema: {
  queryType: { name: 'Query' },
  mutationType: { name: 'Mutation' },
  types: [
    { kind: 'OBJECT', name: 'Query', fields: [
      { name: 'invoice', args: [{ name: 'id', type: { kind: 'NON_NULL', ofType: { kind: 'SCALAR', name: 'ID' } } }], type: { kind: 'OBJECT', name: 'Invoice' } },
      { name: 'me', args: [], type: { kind: 'OBJECT', name: 'User' } }
    ] },
    { kind: 'OBJECT', name: 'Mutation', fields: [
      { name: 'deleteInvoice', args: [{ name: 'invoiceId', type: { kind: 'SCALAR', name: 'String' } }], type: { kind: 'SCALAR', name: 'Boolean' } },
      { name: 'createInvoice', args: [{ name: 'amount', type: { kind: 'SCALAR', name: 'Int' } }], type: { kind: 'OBJECT', name: 'Invoice' } }
    ] }
  ]
} } };

test('parseGraphQL: ID-typed and id-named args found; NON_NULL unwrapped; return type named', () => {
  const r = parseGraphQL(INTROSPECTION);
  assert.equal(r.queries, 2);
  assert.equal(r.mutations, 2);
  const op = (n: string) => r.ops.find((o) => o.name === n)!;
  assert.deepEqual(op('invoice').idArgs, ['id (ID)']);
  assert.equal(op('invoice').returnType, 'Invoice');
  assert.deepEqual(op('deleteInvoice').idArgs, ['invoiceId (String)'], 'id-named String arg counts');
  assert.deepEqual(op('me').idArgs, []);
  assert.deepEqual(op('createInvoice').idArgs, [], 'amount is not an id');
  // accepts a bare __schema with no data wrapper too
  assert.equal(parseGraphQL({ __schema: INTROSPECTION.data.__schema }).mutations, 2);
  assert.throws(() => parseGraphQL({ foo: 1 }), /not a GraphQL introspection result/);
});

test('formatGraphQL: mutations first (write-IDOR), queries second, never "safe"', () => {
  const out = formatGraphQL(parseGraphQL(INTROSPECTION));
  assert.match(out, /Mutations that take an id — write-IDOR/);
  assert.match(out, /deleteInvoice\(invoiceId \(String\)\) : Boolean/);
  assert.match(out, /Queries that take an id — read-IDOR/);
  assert.match(out, /invoice\(id \(ID\)\) : Invoice/);
  assert.doesNotMatch(out, /\bsafe\b/i);
});

const dirs: string[] = [];
after(async () => { for (const d of dirs) await fs.rm(d, { recursive: true, force: true }); });
test('readJsonSpec: reads JSON, rejects missing files and non-JSON with a clear reason', async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-spec-'));
  dirs.push(d);
  await fs.writeFile(path.join(d, 'ok.json'), JSON.stringify(OPENAPI3));
  await fs.writeFile(path.join(d, 'bad.yaml'), 'openapi: 3.0.0');
  assert.equal((await readJsonSpec(path.join(d, 'ok.json'))).openapi, '3.0.1');
  await assert.rejects(readJsonSpec(path.join(d, 'nope.json')), /cannot open/);
  await assert.rejects(readJsonSpec(path.join(d, 'bad.yaml')), /not valid JSON/);
  await assert.rejects(readJsonSpec(d), /is not a file/);
});
