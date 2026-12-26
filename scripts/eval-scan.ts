/**
 * Does /scan put the file that mattered near the top? Downloads each project behind evals/cve and
 * evals/authz at its fix commit, ranks it, and prints where the affected file landed.
 * No model and no keys. About 700 MB of downloads to a temporary folder, removed at the end.
 *
 *   npx tsx scripts/eval-scan.ts          # both sets
 *   npx tsx scripts/eval-scan.ts cve
 */
import { execFile } from 'child_process';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { promisify } from 'util';
import { FileReviewer, ROUTE_EXT } from '../src/engine/FileReviewer';
import { scanProject } from '../src/engine/ProjectScan';
import { ProjectFileReader } from '../src/tools/ProjectFileReader';

const run = promisify(execFile);
const RAW = /^https:\/\/raw\.githubusercontent\.com\/([\w.-]+\/[\w.-]+)\/([0-9a-f]{40})\^\/(.+)$/;

async function main() {
  const sets = process.argv.length > 2 ? process.argv.slice(2) : ['cve', 'authz'];
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'hk-eval-scan-'));
  const rows: { rank: number; of: number }[] = [];
  let failed = 0;
  try {
    for (const set of sets) {
      const dir = path.resolve(__dirname, '..', 'evals', set);
      const expected = JSON.parse(await fs.readFile(path.join(dir, 'expected.json'), 'utf-8'));
      const sources = JSON.parse(await fs.readFile(path.join(dir, 'sources.json'), 'utf-8'));
      for (const [key, e] of Object.entries<any>(expected)) {
        const m = e.verdict === 'GAP' ? RAW.exec(sources[key].url) : null;
        if (!m) continue;
        const [, repo, commit, file] = m as unknown as [string, string, string, string];
        const root = path.join(tmp, `${set}-${key.split('/')[0]}`);
        try {
          const res = await fetch(`https://codeload.github.com/${repo}/tar.gz/${commit}`, { signal: AbortSignal.timeout(300_000) });
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          await fs.mkdir(root);
          await fs.writeFile(`${root}.tgz`, Buffer.from(await res.arrayBuffer()));
          await run('tar', ['xzf', `${root}.tgz`, '-C', root, '--strip-components=1', '--no-same-owner']);
          const reader = new ProjectFileReader(root);
          const { files } = await new FileReviewer({ generateCompletion: async () => { throw new Error('no model'); } }, { rootDir: root }).listFiles('.', 30000, ROUTE_EXT);
          const scan = await scanProject({ files, read: (f) => reader.execute({ filePath: f }) });
          const rank = scan.files.findIndex((f) => f.file === path.normalize(file)) + 1;
          if (!rank) throw new Error('affected file not ranked');
          rows.push({ rank, of: scan.files.length });
          console.log(`${set.padEnd(6)} ${repo.padEnd(32)} ${String(rank).padStart(5)} of ${String(scan.files.length).padEnd(6)} top ${((100 * rank) / scan.files.length).toFixed(1)}%`);
        } catch (err: any) {
          failed++;
          console.error(`${set.padEnd(6)} ${repo.padEnd(32)} NOT SCORED: ${err?.message ?? err}`);
        } finally {
          await fs.rm(root, { recursive: true, force: true });
          await fs.rm(`${root}.tgz`, { force: true });
        }
      }
    }
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
  const share = (f: (r: { rank: number; of: number }) => boolean) => `${rows.filter(f).length} of ${rows.length}`;
  console.log(`\nIn the top 10%: ${share((r) => r.rank / r.of <= 0.1)} · in the first 50 files: ${share((r) => r.rank <= 50)}${failed ? ` · ${failed} not scored` : ''}`);
  if (failed) process.exitCode = 1;
}

main().catch((e) => { console.error(`✖ ${(e as Error).message}`); process.exitCode = 1; });
