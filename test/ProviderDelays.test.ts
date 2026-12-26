import { test } from 'node:test';
import assert from 'node:assert/strict';
import { formatDuration, isDailyLimit, parseDelayFromMessage, parseRetryDelayMs } from '../src/engine/ChatCompletionsProvider';
import { OpenAICompatProvider } from '../src/engine/OpenAICompatProvider';

test('delay parsing: Gemini and Groq message formats', () => {
  assert.equal(parseDelayFromMessage('Please retry in 37.6s.'), 37_600);
  assert.equal(parseDelayFromMessage('Rate limit reached ... Please try again in 7.5s. Need more tokens?'), 7_500);
  assert.equal(parseDelayFromMessage('Please try again in 1m2.5s.'), 62_500);
  assert.equal(parseDelayFromMessage('Please try again in 450ms.'), 450);
  assert.equal(parseDelayFromMessage('Please try again in 2m.'), 120_000);
  assert.equal(parseDelayFromMessage('Something else entirely'), null);
});
test('parseRetryDelayMs picks up Groq\'s "try again in" from the error body', () => {
  const groq = { error: { message: 'Rate limit reached for model `m` on tokens per minute (TPM): Limit 8000, Used 7000, Requested 3000. Please try again in 7.5s.', type: 'tokens', code: 'rate_limit_exceeded' } };
  assert.equal(parseRetryDelayMs(groq, null), 7_500);
});

function fake(script: { status: number; body: any; headers?: Record<string, string> }[]) {
  return (async () => {
    const r = script.shift()!;
    return new Response(JSON.stringify(r.body), { status: r.status, headers: r.headers });
  }) as unknown as typeof fetch;
}
const ok = { status: 200, body: { choices: [{ message: { content: '[]' } }] } };
const params = { systemPrompt: 's', messages: [{ role: 'user', content: 'x' }], tools: [] };

test('plain 429 (Groq TPM) waits the stated delay and retries the SAME model — no fallback', async () => {
  const slept: number[] = [];
  const tpm = { status: 429, body: { error: { message: 'Rate limit reached ... Please try again in 7.5s.', code: 'rate_limit_exceeded' } } };
  const p = new OpenAICompatProvider({ baseUrl: 'https://x.test/v1', apiKey: 'k', models: ['primary', 'fallback'], log: () => {},
    sleep: async (ms) => { slept.push(ms); }, fetchImpl: fake([tpm, ok]) });
  const r = await p.generateCompletion(params);
  assert.equal(r.model, 'primary');
  assert.equal(r.isPrimary, true);
  assert.deepEqual(slept, [7_500]);
});
test('a stated delay is capped at 90s', async () => {
  const slept: number[] = [];
  const long = { status: 429, body: { error: { message: 'Please try again in 5m0s.' } } };
  const p = new OpenAICompatProvider({ baseUrl: 'https://x.test/v1', apiKey: 'k', models: ['primary'], log: () => {},
    sleep: async (ms) => { slept.push(ms); }, fetchImpl: fake([long, ok]) });
  await p.generateCompletion(params);
  assert.deepEqual(slept, [90_000]);
});
test('Retry-After header is still honoured when the body says nothing', async () => {
  const slept: number[] = [];
  const busy = { status: 503, body: { error: { message: 'overloaded' } }, headers: { 'retry-after': '12' } };
  const p = new OpenAICompatProvider({ baseUrl: 'https://x.test/v1', apiKey: 'k', models: ['primary'], log: () => {},
    sleep: async (ms) => { slept.push(ms); }, fetchImpl: fake([busy, ok]) });
  await p.generateCompletion(params);
  assert.deepEqual(slept, [12_000]);
});

// ── daily limits (Groq TPD/RPD) and visible waits ──────────────────────────────────────────────

const groqTPD = {
  error: {
    message: 'Rate limit reached for model `openai/gpt-oss-120b` in organization `org_x` service tier `on_demand` on tokens per day (TPD): Limit 200000, Used 193487, Requested 7464. Please try again in 6m50.832s.',
    type: 'tokens', code: 'rate_limit_exceeded'
  }
};
const groqTPM = {
  error: {
    message: 'Rate limit reached for model `openai/gpt-oss-120b` in organization `org_x` service tier `on_demand` on tokens per minute (TPM): Limit 8000, Used 6100, Requested 3000. Please try again in 8.25s.',
    type: 'tokens', code: 'rate_limit_exceeded'
  }
};

test('isDailyLimit: Groq TPD/RPD and per-day text yes; per-minute no', () => {
  assert.equal(isDailyLimit(groqTPD), true);
  assert.equal(isDailyLimit({ error: { message: '... on requests per day (RPD): Limit 1000 ...' } }), true);
  assert.equal(isDailyLimit(groqTPM), false);
  assert.equal(isDailyLimit(null), false);
});

test('formatDuration', () => {
  assert.equal(formatDuration(410_832), '6m51s');
  assert.equal(formatDuration(8_250), '9s');
  assert.equal(formatDuration(3_700_000), '1h1m');
});

function groqProvider(replies: any[]) {
  const logs: string[] = [];
  const slept: number[] = [];
  let calls = 0;
  const fetchImpl = (async () => {
    calls++;
    const r = replies.shift();
    return new Response(JSON.stringify(r.body), { status: r.status });
  }) as unknown as typeof fetch;
  const p = new OpenAICompatProvider({ baseUrl: 'https://example.test/v1', apiKey: 'k', models: ['m'], fetchImpl, log: (m) => logs.push(m),
    sleep: async (ms) => { slept.push(ms); }, retriesPerModel: 5, rateLimitCooldownMs: 0 });
  return { p, logs, slept, calls: () => calls };
}
const okBody = { status: 200, body: { choices: [{ message: { content: 'ok' } }] } };

test('Groq daily limit: one request, no retries, no waiting, a clear error', async () => {
  const { p, logs, slept, calls } = groqProvider([{ status: 429, body: groqTPD }, okBody]);
  await assert.rejects(p.generateCompletion(params), /daily limit reached, resets in 6m51s/);
  assert.equal(calls(), 1);
  assert.deepEqual(slept, []);
  assert.ok(logs.some((l) => l.startsWith('⛔ m: daily limit reached')));
  await assert.rejects(p.generateCompletion(params), /skipped/, 'still skipped on the next call: no request sent');
  assert.equal(calls(), 1);
});

test('Groq per-minute 429: waits the stated time, and says so', async () => {
  const { p, logs, slept } = groqProvider([{ status: 429, body: groqTPM }, okBody]);
  assert.equal((await p.generateCompletion(params)).finalResponse, 'ok');
  assert.deepEqual(slept, [8250]);
  assert.ok(logs.some((l) => /HTTP 429 \(attempt 1\/5\), waiting 9s/.test(l)), logs.join('\n'));
});

test('HUNTERKIT_TIMEOUT_MS sets the request timeout; junk or tiny values keep the 90s default', async () => {
  const saved = process.env.HUNTERKIT_TIMEOUT_MS;
  const timeoutOf = () => {
    const p = new OpenAICompatProvider({ baseUrl: 'https://example.test/v1', apiKey: 'k', models: ['m'], log: () => {} });
    return (p as any).timeoutMs as number;
  };
  try {
    process.env.HUNTERKIT_TIMEOUT_MS = '300000';
    assert.equal(timeoutOf(), 300000);
    for (const bad of ['abc', '5', '-1', '']) {
      process.env.HUNTERKIT_TIMEOUT_MS = bad;
      assert.equal(timeoutOf(), 90000, bad);
    }
  } finally {
    if (saved === undefined) delete process.env.HUNTERKIT_TIMEOUT_MS; else process.env.HUNTERKIT_TIMEOUT_MS = saved;
  }
});
