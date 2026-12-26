import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { formatHar, hostInScope, idKind, jsonIds, mapHar, parseHarCommand, readHar, templatePath } from '../src/engine/HarMap';

const APP = 'tasks.example.com';
const SECRETS = ['eyJhbGciOiJIUzI1NiJ9.c2Vzc2lvbg.sig', 'Bearer sk_live_51Hx9Q2abcDEF', 'rst_9f8e7d6c5b4a39281706', 'Hunter2!pass', 'csrf_77aa11bb'];
const UUID_A = '3f2b8c1e-9d4a-4e6b-8a2f-1c7d9e0b5a43';

type H = { name: string; value: string }[];
const entry = (method: string, url: string, o: { headers?: H; body?: string; bodyMime?: string; params?: H; status?: number; mime?: string; resp?: string; base64?: boolean } = {}) => ({
  request: {
    method, url,
    headers: o.headers ?? [{ name: 'Cookie', value: `session=${SECRETS[0]}` }],
    ...(o.body !== undefined || o.params ? { postData: { mimeType: o.bodyMime ?? 'application/json', ...(o.body !== undefined ? { text: o.body } : {}), ...(o.params ? { params: o.params } : {}) } } : {})
  },
  response: { status: o.status ?? 200, headers: [], content: { mimeType: o.mime ?? 'application/json', ...(o.resp ? { text: o.resp } : {}), ...(o.base64 ? { encoding: 'base64' } : {}) } }
});

// Task-app capture: two task ids, a query id, body ids, a session-less call, secrets everywhere.
const HAR = { log: { entries: [
  entry('PATCH', `https://${APP}/api/tasks/8f3c2a91/move?board=12`, { body: JSON.stringify({ columnId: UUID_A, position: 3 }), resp: JSON.stringify({ id: '8f3c2a91', projectId: 'p41', assigneeId: '507f1f77bcf86cd799439011' }) }),
  entry('PATCH', `https://${APP}/api/tasks/77aa00ff/move?board=9`, { body: JSON.stringify({ columnId: UUID_A, position: 1 }), status: 403 }),
  entry('GET', `https://${APP}/api/attachments?ownerType=task&ownerId=8f3c2a91&page=2&token=${SECRETS[2]}`, { headers: [{ name: 'Authorization', value: SECRETS[1] }] }),
  entry('POST', `https://${APP}/api/auth/reset/${SECRETS[2]}`, { body: JSON.stringify({ password: SECRETS[3], csrfToken: SECRETS[4] }), headers: [] }),
  entry('POST', `https://${APP}/api/issues/42/convert`, { body: 'issueId=42&note=hi', bodyMime: 'application/x-www-form-urlencoded' }),
  entry('POST', `https://${APP}/api/graphql`, { body: JSON.stringify({ operationName: 'GetProject', variables: { projectId: UUID_A } }) }),
  entry('GET', `https://${APP}/api/me`, { resp: 'eyJ', base64: true }),
  entry('GET', `https://${APP}/projects/abc`, { mime: 'text/html' }),
  entry('GET', `https://${APP}/_next/static/chunks/main.js`, { mime: 'application/javascript' }),
  entry('GET', `https://${APP}/logo.png`, { mime: 'image/png' }),
  entry('OPTIONS', `https://${APP}/api/tasks/8f3c2a91/move`),
  entry('GET', 'https://www.google-analytics.com/collect?tid=UA-1'),
  entry('GET', 'not a url')
] } };

test('HAR → route map: ids in path, query and body become :id and named inputs; same route merges (statuses, session)', () => {
  const m = mapHar(HAR, [APP]);
  const move = m.routes.find((r) => r.path === '/api/tasks/:id/move')!;
  assert.equal(move.count, 2);
  assert.deepEqual(move.statuses, [200, 403]);
  assert.deepEqual(move.ids, ['path :id (hex)', 'body.columnId (uuid)']);
  assert.ok(!move.ids.some((i) => i.startsWith('query.board')), 'board=12: a number under a non-id name is not counted');
  assert.deepEqual(move.returnedIds, ['id', 'assigneeId'], 'p41 is not an id kind; ObjectId is');
  const att = m.routes.find((r) => r.path === '/api/attachments')!;
  assert.deepEqual(att.ids, ['query.ownerId (hex)'], 'ownerId found; page and token are not ids');
  assert.equal(att.session, true);
  assert.equal(m.routes.find((r) => r.path.startsWith('/api/issues'))!.ids.join(';'), 'path :id (number);body.issueId (number)');
  const gql = m.routes.find((r) => r.path === '/api/graphql')!;
  assert.equal(gql.operation, 'GetProject');
  assert.deepEqual(gql.ids, ['body.variables.projectId (uuid)']);
  assert.deepEqual(m.skipped, { static: 2, pages: 1, outOfScope: 1, other: 2 });
  // Real Chromium capture (Playwright): fetch responses saved without bodies — say so, never imply nothing came back.
  assert.equal(m.noResponseBody, 5, 'move (403), attachments, reset, issues and graphql have no body in this file');
  assert.match(formatHar(m), /5 response\(s\) have no body in this file, so "returns" is incomplete/);
  assert.doesNotMatch(formatHar(mapHar({ log: { entries: [HAR.log.entries[0]] } }, [APP])), /no body in this file/);
});

test('HAR: no value from the file is ever in the map or the output — cookies, bearer tokens, path/query tokens, passwords, ids', () => {
  const m = mapHar(HAR, [APP]);
  const text = JSON.stringify(m) + formatHar(m, (s) => s, { all: true });
  for (const s of [...SECRETS, '8f3c2a91', UUID_A, '507f1f77bcf86cd799439011', 'sk_live']) assert.ok(!text.includes(s), `leaked: ${s}`);
  const reset = m.routes.find((r) => r.path.startsWith('/api/auth/reset'))!;
  assert.equal(reset.path, '/api/auth/reset/:id', 'a token in the path is templated away');
  assert.equal(reset.noSession, true);
  assert.ok(!reset.ids.some((i) => /password|csrf/i.test(i)));
});

test('HAR: fail closed — no --scope maps nothing and lists the hosts; out-of-scope hosts never appear as routes', () => {
  const none = mapHar(HAR, []);
  assert.equal(none.routes.length, 0);
  const out = formatHar(none);
  assert.match(out, /Nothing mapped yet — name the hosts in scope/);
  assert.match(out, new RegExp(`${APP.replace(/\./g, '\\.')} +\\d+ request\\(s\\)`));
  const scoped = mapHar(HAR, [APP]);
  assert.ok(scoped.routes.every((r) => r.host === APP));
  assert.ok(hostInScope('api.example.com', ['*.example.com']) && !hostInScope('example.com', ['*.example.com']) && !hostInScope('evilexample.com', ['*.example.com']));
  assert.match(formatHar(scoped), /Only what this browser session did/);
  assert.doesNotMatch(formatHar(scoped), /\bsafe\b/i);
});

test('id kinds: uuid, ObjectId, hex, numbers only under id names, opaque ids; slugs and words are not ids', () => {
  assert.equal(idKind(UUID_A), 'uuid');
  assert.equal(idKind('507f1f77bcf86cd799439011'), 'objectid');
  assert.equal(idKind('8f3c2a91'), 'hex');
  assert.equal(idKind('ckx9a2b3c4d5'), 'opaque');
  assert.equal(idKind('12', false), null);
  for (const v of ['settings', 'my-post-2024', 'v2', 'deadbeef', 'move']) assert.equal(idKind(v), null, v);
  assert.deepEqual(templatePath('/api/projects/12/tasks/8f3c2a91'), { path: '/api/projects/:id/tasks/:id2', kinds: ['number', 'hex'] });
  assert.deepEqual(jsonIds({ items: [{ taskId: 5 }], apiKey: UUID_A }, 'body'), ['body.items[].taskId (number)']);
});

const dirs: string[] = [];
after(async () => { for (const d of dirs) await fs.rm(d, { recursive: true, force: true }); });

test('/har command: path with spaces or ~, --scope list, --all; typos and bad hosts are errors; bad files say why', async () => {
  assert.deepEqual(parseHarCommand('/Users/me/My HARs/app.har --scope a.com,*.b.com --all --js'), { file: '/Users/me/My HARs/app.har', scope: ['a.com', '*.b.com'], all: true, js: true });
  assert.equal(parseHarCommand('x.har').js, false);
  assert.equal(parseHarCommand('~/Downloads/x.har').file, path.join(os.homedir(), 'Downloads/x.har'));
  assert.equal(parseHarCommand('"x y.har"').file, 'x y.har');
  assert.throws(() => parseHarCommand('x.har --scop a.com'), /Unknown option --scop/);
  assert.throws(() => parseHarCommand('x.har --scope https://a.com/api'), /is not a host/);
  assert.throws(() => parseHarCommand('x.har --scope'), /--scope needs hosts/);
  assert.throws(() => parseHarCommand(''), /Usage: \/har/);
  const d = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-har-'));
  dirs.push(d);
  await fs.writeFile(path.join(d, 'ok.har'), JSON.stringify(HAR));
  await fs.writeFile(path.join(d, 'bad.har'), '{ nope');
  await fs.writeFile(path.join(d, 'other.json'), '{"a":1}');
  assert.equal((await readHar(path.join(d, 'ok.har'))).log.entries.length, HAR.log.entries.length);
  await assert.rejects(readHar(path.join(d, 'bad.har')), /not valid JSON/);
  await assert.rejects(readHar(path.join(d, 'other.json')), /not a HAR file/);
  await assert.rejects(readHar(path.join(d, 'missing.har')), /cannot open/);
  await assert.rejects(readHar(d), /is not a file/);
});

test('SPA capture: /app/* are Next.js page loads, 304s are cache, and list routes say which ids they returned', () => {
  const rsc = [{ name: 'Cookie', value: `session=${SECRETS[0]}` }, { name: 'RSC', value: '1' }];
  const har = { log: { entries: [
    entry('GET', `https://${APP}/app/team?_rsc=1x2y3`, { headers: rsc, status: 304, mime: '' }),
    entry('GET', `https://${APP}/app/spec`, { headers: [{ name: 'Accept', value: 'text/html,application/xhtml+xml' }], status: 304, mime: '' }),
    entry('GET', `https://${APP}/api/projects`, { status: 304, mime: '' }),
    entry('GET', `https://${APP}/api/posts`, { resp: JSON.stringify([{ id: 'ckx9a2b3c4d5', authorId: '507f1f77bcf86cd799439011', title: 'hi' }]) }),
    entry('GET', `https://${APP}/api/me`, { resp: JSON.stringify({ name: 'A' }) })
  ] } };
  const m = mapHar(har, [APP]);
  assert.deepEqual(m.routes.map((r) => r.path), ['/api/me', '/api/posts', '/api/projects'], '/app/* are pages, not API routes');
  assert.equal(m.skipped.pages, 2);
  assert.equal(m.notModified, 1);
  assert.equal(m.noResponseBody, 0, 'a 304 is cache, not a missing body');
  const out = formatHar(m, (s) => s, { all: true });
  assert.match(out, /No request in this capture sent an object id/);
  assert.match(out, /1 route\(s\) returned ids, e\.g\. GET \/api\/posts → \[\]\.id, \[\]\.authorId/);
  assert.match(out, /open single objects in the app/);
  assert.match(out, /1 response\(s\) were 304 .* tick "Disable cache"/);
  assert.match(out, /GET +tasks\.example\.com\/api\/posts .*\n {8}returns: \[\]\.id, \[\]\.authorId/);
  assert.match(out, /paths are shown with recognised ids replaced by :id/);
  for (const s of ['ckx9a2b3c4d5', '507f1f77bcf86cd799439011', SECRETS[0]]) assert.ok(!out.includes(s), `leaked: ${s}`);
});

test('secret names: credentials are skipped, ids that merely contain "auth" or "otp" are not (authorId was dropped)', () => {
  const ids = jsonIds({ authorId: 7, footprintId: 8, authorization: 'x1y2z3a4b5c6', authToken: 'a1b2c3d4e5f6', otpCode: '12345678', sessionId: 'ab12cd34ef56', apiKey: '3f2b8c1e-9d4a-4e6b-8a2f-1c7d9e0b5a43' }, 'body');
  assert.deepEqual(ids, ['body.authorId (number)', 'body.footprintId (number)']);
});

test('readHar expands ~ (so /replay, which calls readHar directly, opens the same path /har does)', async () => {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-home-'));
  dirs.push(home);
  await fs.writeFile(path.join(home, 'cap.har'), JSON.stringify({ log: { entries: [] } }));
  const saved = process.env.HOME;
  try {
    process.env.HOME = home;
    const har = await readHar('~/cap.har');
    assert.ok(Array.isArray(har.log.entries), '~ was expanded to the home dir and the file read');
  } finally { if (saved === undefined) delete process.env.HOME; else process.env.HOME = saved; }
});
