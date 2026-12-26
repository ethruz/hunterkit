import { test } from 'node:test';
import assert from 'node:assert/strict';
import { extractScriptPaths, formatScriptSurface, scriptSurface } from '../src/engine/HarScripts';

const APP = 'tasks.example.com';

// A minified-ish bundle: real endpoints, an interpolation, a concat, an ObjectId literal, an SPA route,
// an in-scope and an out-of-scope absolute URL, an asset, and a secret that is not path-shaped.
const BUNDLE = [
  'const api={base:"/api"};',
  'fetch("/api/admin/users");',
  'fetch(`/api/projects/${pid}`);',
  'fetch("/api/orders/"+oid+"/refund");',
  'const u="/api/orders/507f1f77bcf86cd799439011";',
  'go("/app/settings");',
  'fetch("https://tasks.example.com/api/internal/flags");',
  'track("https://evil-analytics.com/api/collect");',
  'import("/_next/static/chunks/main-abc123.js");',
  'const k="sk_live_51Hx9Q2abcDEF";',       // not a path → ignored, never printed
  'fetch("/api/me");'                        // called in traffic below → not "new"
].join('\n');

const jsEntry = (url: string, text?: string) => ({
  request: { method: 'GET', url, headers: [] },
  response: { status: 200, headers: [], content: { mimeType: 'text/javascript', ...(text !== undefined ? { text } : {}) } }
});

test('extractScriptPaths: interpolations and id-shaped segments become :id; assets, out-of-scope URLs and non-paths dropped', () => {
  const got = extractScriptPaths(BUNDLE, [APP]).map((p) => `${p.kind}:${p.path}`).sort();
  // The concat "/api/orders/"+oid+"/refund" is rejoined into one path (joinConcatenations), so no
  // dangling /api/orders prefix or /refund fragment is left behind.
  assert.deepEqual(got, [
    'api:/api',
    'api:/api/admin/users',
    'api:/api/internal/flags',
    'api:/api/me',
    'api:/api/orders/:id',
    'api:/api/orders/:id/refund',
    'api:/api/projects/:id',
    'path:/app/settings'
  ]);
  // no asset, no out-of-scope host, and no secret value anywhere
  const text = JSON.stringify(extractScriptPaths(BUNDLE, [APP]));
  for (const s of ['main-abc123', 'evil-analytics', 'sk_live', '507f1f77']) assert.ok(!text.includes(s), `leaked: ${s}`);
});

test('scriptSurface: paths referenced in JS but not called in the capture are the hidden surface; seen ones drop out', () => {
  const har = { log: { entries: [
    jsEntry(`https://${APP}/_next/static/chunks/app.js`, BUNDLE),
    jsEntry(`https://${APP}/_next/static/chunks/vendor.js`),            // no body in file
    jsEntry('https://cdn.vercel-insights.com/v1/script.js', 'fetch("/api/should-not-be-read")') // out of scope → skipped
  ] } };
  const seen = new Set(['/api/me', '/api/projects/:id', '/api']);
  const s = scriptSurface(har, [APP], seen);
  assert.equal(s.scriptsRead, 1);
  assert.equal(s.scriptsNoBody, 1);
  assert.deepEqual(s.newApi.map((p) => p.path), ['/api/admin/users', '/api/internal/flags', '/api/orders/:id', '/api/orders/:id/refund']);
  assert.deepEqual(s.newOther.map((p) => p.path), ['/app/settings']);
  assert.ok(!s.fromScripts.some((p) => p.path.includes('should-not-be-read')), 'an out-of-scope CDN script is not read');

  const out = formatScriptSurface(s, (x) => x, { all: true });
  assert.match(out, /read 1 script\(s\); 8 endpoint path\(s\) referenced, 5 not called/);
  assert.match(out, /API surface to trigger \(candidates, regex-extracted\)/);
  assert.match(out, /\/api\/admin\/users/);
  assert.match(out, /1 more script\(s\) had no body .* save "with content"/);
  assert.match(out, /not proof it exists or works\. Trigger and confirm by hand/);
  assert.doesNotMatch(out, /\bsafe\b/i);
  for (const leak of ['sk_live', 'evil-analytics', 'main-abc123']) assert.ok(!out.includes(leak), `leaked: ${leak}`);
});

test('scriptSurface: no scripts, and scripts present but no bodies, each say what to do (never "nothing found")', () => {
  const none = scriptSurface({ log: { entries: [] } }, [APP], new Set());
  assert.match(formatScriptSurface(none), /no in-scope scripts in this file/);
  const noBody = scriptSurface({ log: { entries: [jsEntry(`https://${APP}/a.js`)] } }, [APP], new Set());
  assert.equal(noBody.scriptsRead, 0);
  assert.equal(noBody.scriptsNoBody, 1);
  assert.match(formatScriptSurface(noBody), /had no body in this file — re-save as HAR "with content"/);
});

test('scriptSurface: a fetch wrapper hides the /api prefix — fragments are rejoined using the prefix the traffic used', () => {
  // Bundle references bare fragments (base "/api" is a separate constant); whole paths via template literals.
  const bundle = [
    'fetch(`/projects/${x}/members`);',
    'fetch(`/users/${id}/approve`);',
    'fetch(`/posts/${p}/publish`);',
    'fetch("/me/password");',
    'fetch(`/spec/sections/${s}/revisions`);',
    'fetch("/market/items");',   // "market" never seen in traffic → not rejoined
    'go("/app/settings");',      // a page route
    'go("/login");',
    'const w="/api${e}";'        // malformed concat → /api:id → dropped
  ].join('\n');
  const har = { log: { entries: [{ request: { method: 'GET', url: `https://${APP}/_next/static/chunks/app.js`, headers: [] },
    response: { status: 200, headers: [], content: { mimeType: 'text/javascript', text: bundle } } }] } };
  // Real API calls seen in traffic, all under /api.
  const seen = new Set(['/api/projects', '/api/users', '/api/posts/:id', '/api/me', '/api/spec']);
  const s = scriptSurface(har, [APP], seen);
  assert.equal(s.apiPrefix, 'api');
  const api = s.newApi.map((p) => p.path);
  for (const p of ['/api/projects/:id/members', '/api/users/:id/approve', '/api/posts/:id/publish', '/api/me/password', '/api/spec/sections/:id/revisions']) {
    assert.ok(api.includes(p), `expected rejoined ${p}`);
  }
  const other = s.newOther.map((p) => p.path);
  assert.ok(other.includes('/app/settings') && other.includes('/login'), 'page routes stay as other');
  // fetch("/market/items") is an endpoint (passed to an HTTP call), but its resource was never seen in
  // traffic, so it is listed as written — not rejoined under /api.
  assert.ok(api.includes('/market/items'), 'a literal passed to fetch() is api');
  assert.ok(!api.includes('/api/market/items'), 'a resource never seen in traffic is not rejoined');
  assert.ok(!s.fromScripts.some((p) => /[A-Za-z0-9]:/.test(p.path)), 'the malformed /api:id artifact is dropped');
  assert.match(formatScriptSurface(s, (x) => x), /rejoined with the "\/api" prefix/);
});
