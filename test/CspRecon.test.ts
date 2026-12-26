import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseCsp, hostFromSource, cspFromHar, cspFromText, formatCsp } from '../src/engine/CspRecon';

test('parseCsp extracts host sources and drops keywords, schemes, nonces and bare *', () => {
  const policy =
    "default-src 'self'; script-src 'self' https://cdn.example.com *.analytics.io 'nonce-abc' https: ; " +
    "connect-src api.example.com:443 'none' *; img-src data: blob: images.cdn.net";
  assert.deepEqual(parseCsp(policy), ['*.analytics.io', 'api.example.com', 'cdn.example.com', 'images.cdn.net']);
});

test('hostFromSource: keywords/scheme-only are null; scheme, port and path are stripped; wildcards kept', () => {
  assert.equal(hostFromSource("'self'"), null);
  assert.equal(hostFromSource('https:'), null);
  assert.equal(hostFromSource('data:'), null);
  assert.equal(hostFromSource('*'), null);
  assert.equal(hostFromSource("'sha256-xyz'"), null);
  assert.equal(hostFromSource('https://x.example.com:8443/a/b'), 'x.example.com');
  assert.equal(hostFromSource('*.cdn.net'), '*.cdn.net');
});

test('cspFromHar reads header and <meta> CSP, grouped per host, hosts without CSP dropped', () => {
  const har = {
    log: {
      entries: [
        {
          request: { url: 'https://app.example.com/' },
          response: {
            headers: [{ name: 'Content-Security-Policy', value: 'script-src https://cdn.a.com' }],
            content: { mimeType: 'text/html', text: '<meta http-equiv="Content-Security-Policy" content="connect-src https://api.b.com">' },
          },
        },
        {
          request: { url: 'https://app.example.com/x' },
          response: { headers: [{ name: 'content-security-policy', value: 'img-src https://img.c.com' }], content: {} },
        },
        { request: { url: 'https://other.com/y' }, response: { headers: [], content: {} } },
      ],
    },
  };
  const rows = cspFromHar(har);
  const app = rows.find((r) => r.host === 'app.example.com');
  assert.ok(app);
  assert.deepEqual(app!.domains, ['api.b.com', 'cdn.a.com', 'img.c.com']);
  assert.ok(app!.sources.includes('header') && app!.sources.includes('meta'));
  assert.equal(rows.find((r) => r.host === 'other.com'), undefined);
});

test('cspFromText parses a pasted header line (scheme stripped from wss://)', () => {
  const rows = cspFromText("Content-Security-Policy: default-src 'self'; connect-src https://api.z.com wss://ws.z.com");
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0]!.domains, ['api.z.com', 'ws.z.com']);
});

test('formatCsp tags each domain against program scope', () => {
  const rows = [{ host: 'app.example.com', domains: ['api.in.com', 'evil.out.com', 'cdn.unlisted.com'], sources: ['header' as const] }];
  const out = formatCsp(rows, { program: { scope: ['*.in.com'], outOfScope: ['*.out.com'] } });
  assert.match(out, /api\.in\.com\s+\[in scope\]/);
  assert.match(out, /evil\.out\.com\s+\[OUT OF SCOPE/);
  assert.match(out, /cdn\.unlisted\.com\s+\[unlisted\]/);
});

test('formatCsp reports when no CSP was found', () => {
  assert.match(formatCsp([]), /No Content-Security-Policy/);
});
