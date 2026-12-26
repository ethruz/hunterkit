/**
 * Downloads the real-advisory eval files (evals/cve, evals/authz) from the projects they come from.
 * They are other people's code under their own licences (MIT, Apache, AGPL, source-available…), so
 * HunterKit doesn't ship them: it stores where each file lives (sources.json) and what the answer
 * is (expected.json). The files land next to those, are git-ignored, and are for local testing only.
 *
 *   npm run fetch-evals            # both sets
 *   npm run fetch-evals -- cve     # one set
 *
 * Each file is fetched at a fixed commit, comments are removed (eval-clean.ts), and the result must
 * match a pinned SHA-256. A failed download or a mismatch is reported and the file isn't written.
 */
import { createHash } from 'crypto';
import fs from 'fs/promises';
import path from 'path';
import { cleanSource } from './eval-clean';

const EVALS = path.resolve(__dirname, '..', 'evals');
const SETS = ['cve', 'authz'];
const PARALLEL = 6;
const RAW = /^https:\/\/raw\.githubusercontent\.com\/[^/]+\/[^/]+\/[0-9a-f]{40}\^?\/\S+$/;

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

async function fetchOne(dir: string, file: string, src: { url: string; sha256: string }): Promise<'kept' | 'fetched'> {
  const dest = path.resolve(dir, file);
  const rel = path.relative(dir, dest);
  if (rel.startsWith('..') || path.isAbsolute(rel)) throw new Error('path outside the eval folder');
  if (!RAW.test(src.url)) throw new Error('unexpected source URL');
  const have = await fs.readFile(dest, 'utf-8').catch(() => null);
  if (have !== null && sha256(have) === src.sha256) return 'kept';

  const res = await fetch(src.url.replace('^', '%5E'), { signal: AbortSignal.timeout(30_000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const text = cleanSource(file, await res.text());
  if (sha256(text) !== src.sha256) throw new Error('checksum mismatch after cleaning');
  await fs.mkdir(path.dirname(dest), { recursive: true });
  await fs.writeFile(dest, text);
  return 'fetched';
}

async function main() {
  const asked = process.argv.slice(2);
  const unknown = asked.filter((s) => !SETS.includes(s));
  if (unknown.length) throw new Error(`Unknown set: ${unknown.join(', ')} (use ${SETS.join(' or ')})`);

  let failed = 0;
  for (const set of asked.length ? asked : SETS) {
    const dir = path.join(EVALS, set);
    const queue = Object.entries(JSON.parse(await fs.readFile(path.join(dir, 'sources.json'), 'utf-8')) as Record<string, { url: string; sha256: string }>);
    const total = queue.length;
    const count = { kept: 0, fetched: 0 };
    const errors: string[] = [];
    await Promise.all(Array.from({ length: PARALLEL }, async () => {
      for (let next = queue.shift(); next; next = queue.shift()) {
        try { count[await fetchOne(dir, next[0], next[1])]++; }
        catch (e) { errors.push(`${next[0]}: ${(e as Error).message}`); }
      }
    }));
    console.log(`${set}: ${count.fetched} downloaded, ${count.kept} already here, ${errors.length} failed (of ${total})`);
    for (const e of errors) console.error(`  ✖ ${e}`);
    failed += errors.length;
  }
  if (failed) {
    console.error('Incomplete set: tests and evals that need these files will be skipped or fail. Run it again.');
    process.exitCode = 1;
  }
}

main().catch((e) => { console.error(`✖ ${(e as Error).message}`); process.exitCode = 1; });
