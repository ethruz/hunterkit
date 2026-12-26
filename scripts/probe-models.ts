/**
 * Sends one tiny chat request (with a tool attached, like the agent does) to each model
 * and prints what actually happens. Costs a few tokens per model.
 *   npx tsx scripts/probe-models.ts
 *   npx tsx scripts/probe-models.ts gemini-3.8-flash gemini-3.1-pro-preview
 */
const DEFAULT_CANDIDATES = [
  'gemini-4-argon',
  'gemini-3.1-pro-preview',
  'gemini-pro-latest',
  'gemini-2.5-pro',
  'gemini-3.8-flash',
  'gemini-3.7-flash',
  'gemini-3.6-flash',
  'gemini-3.5-flash',
  'gemini-flash-latest',
  'gemini-2.5-flash',
  'gemini-3.5-flash-lite'
];

const key = process.env.GEMINI_API_KEY;
if (!key) {
  console.error('GEMINI_API_KEY is not set.');
  process.exit(1);
}

const models = process.argv.slice(2).length ? process.argv.slice(2) : DEFAULT_CANDIDATES;
const url = 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions';

const tool = {
  type: 'function',
  function: {
    name: 'read_file',
    description: 'Read a file',
    parameters: { type: 'object', properties: { filePath: { type: 'string' } }, required: ['filePath'] }
  }
};

function errorOf(data: any) {
  return Array.isArray(data) ? data[0]?.error : data?.error;
}

async function probe(model: string) {
  const started = Date.now();
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` },
      body: JSON.stringify({
        model,
        messages: [{ role: 'user', content: 'Call read_file on src/types/index.ts.' }],
        tools: [tool]
      }),
      signal: AbortSignal.timeout(45_000)
    });
    const text = await res.text();
    let data: any = null;
    try { data = JSON.parse(text); } catch { /* not JSON */ }
    const ms = Date.now() - started;
    const err = errorOf(data);
    if (res.ok && !err) {
      const msg = data?.choices?.[0]?.message;
      const called = msg?.tool_calls?.[0]?.function;
      const toolOk = called?.name === 'read_file' && String(called?.arguments ?? '').includes('filePath');
      return { model, result: 'OK', toolCalling: toolOk ? 'yes' : 'NO', ms, detail: '' };
    }
    return {
      model,
      result: `HTTP ${res.status}`,
      toolCalling: '-',
      ms,
      detail: String(err?.status ?? '') + ' ' + String(err?.message ?? text.slice(0, 120)).slice(0, 120)
    };
  } catch (e: any) {
    return { model, result: 'NETWORK', toolCalling: '-', ms: Date.now() - started, detail: e?.message ?? String(e) };
  }
}

(async () => {
  const rows = [];
  for (const m of models) {
    process.stdout.write(`probing ${m}... `);
    const r = await probe(m);
    console.log(r.result);
    rows.push(r);
  }
  console.log('');
  console.table(rows);
  const usable = rows.filter((r) => r.result === 'OK' && r.toolCalling === 'yes').map((r) => r.model);
  console.log('\nUsable for the agent (answered AND called the tool correctly), in probe order:');
  console.log(usable.length ? usable.join(', ') : 'none');
})();
