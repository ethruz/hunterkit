import { test } from 'node:test';
import assert from 'node:assert/strict';
import { extractScriptPaths, formatScriptSurface, joinConcatenations } from '../src/engine/HarScripts';

// General patterns, written in styles deliberately unlike each other: fetch + base constant, ky, jQuery,
// minified short-circuit gates, feature flags, out-of-scope clients. Nothing here is from a challenge.
const SCOPE = ['app.example.com', '*.example.com'];
const byPath = (js: string) => Object.fromEntries(extractScriptPaths(js, SCOPE).map((p) => [p.path, p]));

test('fetch with a base constant: BASE + concatenation joins into one endpoint, JSON body keys are params', () => {
  const got = byPath('const API_BASE="/api/v3";async function add(orgId,email,role){return fetch(API_BASE+"/orgs/"+orgId+"/members",{method:"POST",body:JSON.stringify({email,role})})}');
  assert.ok(got['/api/v3/orgs/:id/members'], Object.keys(got).join(', '));
  assert.equal(got['/api/v3/orgs/:id/members']!.kind, 'api');
  assert.deepEqual(got['/api/v3/orgs/:id/members']!.params, ['email', 'role']);
  assert.ok(!got['/orgs/:id/members'], 'no unprefixed duplicate');
});

test('ky client with an absolute in-scope prefixUrl; a trailing id with nothing after it is joined', () => {
  const got = byPath('const http=ky.create({prefixUrl:"https://app.example.com/api"});const p=(pid)=>http.get("/projects/"+pid);');
  assert.ok(got['/api/projects/:id'], Object.keys(got).join(', '));
});

test('a client whose base is an out-of-scope host is dropped entirely (analytics, third-party APIs)', () => {
  const got = byPath('const tr=axios.create({baseURL:"https://collect.tracker-vendor.io"});tr.post("/events",{uid});const api=axios.create({baseURL:"/api"});api.get("/me");');
  assert.ok(!got['/events'], 'out-of-scope client path kept');
  assert.ok(got['/api/me']);
});

test('base built from an expression (env lookup + version literal) is resolved from the variable', () => {
  const got = byPath('var E={a:"https://app.example.com"},R=E[cfg.env]+"/rest/v1",c=axios.create({baseURL:R});c.delete("/tokens/"+t);');
  assert.ok(got['/rest/v1/tokens/:id'], Object.keys(got).join(', '));
});

test('jQuery-style url: key and ?query= names in the literal', () => {
  const got = byPath('$.ajax({url:"/legacy/report?id="+x+"&fmt=pdf",type:"GET"});fetch("/search?q="+q);');
  assert.equal(got['/legacy/report']!.kind, 'api');
  assert.deepEqual(got['/legacy/report']!.params, ['id']);
  assert.deepEqual(got['/search']!.params, ['q']);
});

test('axios post/put/patch: the second argument is the body; a config object is not', () => {
  const got = byPath('api.post("/invites",{email:e,teamId:t});api.get("/teams",{headers:{x:1},withCredentials:!0});api.put("/teams/"+i,{name:n,ownerId:o});');
  assert.deepEqual(got['/invites']!.params, ['email', 'teamId']);
  assert.equal(got['/teams']!.params, undefined);
  assert.deepEqual(got['/teams/:id']!.params, ['name', 'ownerId']);
});

test('client-side gates: minified &&, if-blocks, feature flags; the gate kind, never the condition text', () => {
  const got = byPath([
    'u.isAdmin&&n.post("/admin/users/"+i+"/impersonate");',
    'if(flags.newBilling){r.get("/billing/next/plans")}',
    'if(cfg.debugMode||__DEV__){r.get("/diag/dump")}',
    'if(ready){r.get("/feed")}'
  ].join(''));
  assert.equal(got['/admin/users/:id/impersonate']!.gate, 'role');
  assert.equal(got['/billing/next/plans']!.gate, 'flag');
  assert.equal(got['/diag/dump']!.gate, 'debug');
  assert.equal(got['/feed']!.gate, undefined, 'a non-gate condition is not a gate');
});

test('a path also called ungated somewhere is not reported as gated', () => {
  const got = byPath('if(user.role==="admin"){api.get("/reports")}function x(){return api.get("/reports")}');
  assert.equal(got['/reports']!.gate, undefined);
});

test('router navigation stays a page route; HTTP calls are api', () => {
  const got = byPath('router.push("/settings/profile");navigate("/welcome");http.get("/notifications")');
  assert.equal(got['/settings/profile']!.kind, 'path');
  assert.equal(got['/welcome']!.kind, 'path');
  assert.equal(got['/notifications']!.kind, 'api');
});

test('output shows params and the gate label, and warns that only a server-side check counts', () => {
  const p = extractScriptPaths('u.isAdmin&&api.post("/admin/export",{format:"csv"})', SCOPE);
  const txt = formatScriptSurface({ scriptsRead: 1, scriptsNoBody: 0, fromScripts: p, newApi: p, newOther: [] });
  assert.match(txt, /\/admin\/export\s+params: format\s+\[client-gated: role check\]/);
  assert.match(txt, /only a server-side check counts/);
  assert.ok(!txt.includes('isAdmin'), 'condition text is never printed');
});

test('joinConcatenations: trailing id joins only when the expression ends there', () => {
  assert.equal(joinConcatenations('get("/u/"+id)'), 'get(`/u/${x}`)');
  assert.equal(joinConcatenations('get("/u/"+f(id))'), 'get("/u/"+f(id))');
});

test('a long identifier-like run (inline base64 source map) does not make extraction quadratic', () => {
  const js = 'var m="' + 'QmFzZTY0'.repeat(40_000) + '";var API_BASE="/api";fetch(API_BASE+"/ping");' + 'abcdefgh'.repeat(40_000);
  const t = Date.now();
  const got = extractScriptPaths(js, SCOPE);
  assert.ok(Date.now() - t < 1500, `took ${Date.now() - t}ms`);
  assert.ok(got.some((p) => p.path === '/api/ping'));
});
