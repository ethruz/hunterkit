import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildChainGraph, chainsToMermaid, formatChains } from '../src/engine/ChainGraph';

const U1 = '11111111-1111-1111-1111-111111111111';
const U2 = '22222222-2222-2222-2222-222222222222';

function har(entries: any[]) {
  return { log: { entries } };
}

test('an id a list route returns and a detail route accepts becomes one chain edge', () => {
  const g = buildChainGraph(
    har([
      {
        request: { url: 'https://api.ex.com/api/projects', method: 'GET' },
        response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify([{ id: U1 }, { id: U2 }]) } },
      },
      {
        request: { url: `https://api.ex.com/api/projects/${U1}`, method: 'GET' },
        response: { status: 200, content: { text: JSON.stringify({ id: U1, name: 'A' }) } },
      },
    ])
  );
  assert.equal(g.edges.length, 1);
  const e = g.edges[0]!;
  assert.match(e.from, /GET api\.ex\.com\/api\/projects$/);
  assert.match(e.to, /GET api\.ex\.com\/api\/projects\/:id$/);
  assert.equal(e.kind, 'uuid');
  assert.ok(U1.startsWith(e.example)); // example is the shared id (display-truncated)
  // the list route is recorded as returning both ids (a harvest point)
  assert.equal(g.nodes.get('GET api.ex.com/api/projects')!.returnsCount, 2);
});

test('a route using its own returned id is not a self-chain', () => {
  const g = buildChainGraph(
    har([
      {
        request: { url: `https://api.ex.com/api/projects/${U1}`, method: 'GET' },
        response: { status: 200, content: { text: JSON.stringify({ id: U1 }) } },
      },
    ])
  );
  assert.equal(g.edges.length, 0);
  assert.ok(g.edges.every((e) => e.from !== e.to));
});

test('an id returned but never re-sent produces no chain', () => {
  const g = buildChainGraph(
    har([{ request: { url: 'https://a.com/api/me', method: 'GET' }, response: { status: 200, content: { text: JSON.stringify({ id: U1 }) } } }])
  );
  assert.equal(g.edges.length, 0);
  assert.match(formatChains(g), /No id-flow chains/);
});

test('bare numbers under non-id keys do not create noise chains', () => {
  const g = buildChainGraph(
    har([
      { request: { url: 'https://a.com/api/items?page=2', method: 'GET' }, response: { status: 200, content: { text: JSON.stringify({ count: 2, total: 50 }) } } },
      { request: { url: 'https://a.com/api/items/2', method: 'GET' }, response: { status: 200, content: { text: JSON.stringify({ value: 2 }) } } },
    ])
  );
  assert.equal(g.edges.length, 0);
});

test('a numeric id under an id-named key does chain', () => {
  const g = buildChainGraph(
    har([
      { request: { url: 'https://a.com/api/orders', method: 'GET' }, response: { status: 200, content: { text: JSON.stringify([{ orderId: 1041 }]) } } },
      { request: { url: 'https://a.com/api/orders/1041', method: 'GET' }, response: { status: 200, content: { text: JSON.stringify({ orderId: 1041 }) } } },
    ])
  );
  assert.equal(g.edges.length, 1);
  assert.equal(g.edges[0]!.kind, 'number');
});

test('mermaid export lists connected nodes and labelled edges', () => {
  const g = buildChainGraph(
    har([
      { request: { url: 'https://api.ex.com/api/projects', method: 'GET' }, response: { status: 200, content: { text: JSON.stringify([{ id: U1 }]) } } },
      { request: { url: `https://api.ex.com/api/projects/${U1}`, method: 'GET' }, response: { status: 200, content: { text: JSON.stringify({ id: U1 }) } } },
    ])
  );
  const mm = chainsToMermaid(g);
  assert.match(mm, /flowchart LR/);
  assert.match(mm, /-->\|uuid\|/);
});

test('formatChains tags out-of-scope hosts when a program is given', () => {
  const g = buildChainGraph(
    har([
      { request: { url: 'https://evil.out.com/api/projects', method: 'GET' }, response: { status: 200, content: { text: JSON.stringify([{ id: U1 }]) } } },
      { request: { url: `https://evil.out.com/api/projects/${U1}`, method: 'GET' }, response: { status: 200, content: { text: JSON.stringify({ id: U1 }) } } },
    ])
  );
  const out = formatChains(g, { program: { scope: ['*.in.com'], outOfScope: ['*.out.com'] } });
  assert.match(out, /\[OUT OF SCOPE\]/);
});
