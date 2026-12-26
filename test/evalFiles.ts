import { existsSync, readFileSync } from 'fs';
import path from 'path';

/**
 * The real-advisory eval files are downloaded, not shipped (scripts/fetch-evals.ts).
 * Tests that read them pass this as `{ skip }`: false when the set is complete, otherwise the reason.
 */
export function missingEvals(set: 'cve' | 'authz'): string | false {
  const dir = path.resolve(__dirname, '..', 'evals', set);
  const files = Object.keys(JSON.parse(readFileSync(path.join(dir, 'sources.json'), 'utf-8')));
  const missing = files.filter((f) => !existsSync(path.join(dir, f))).length;
  return missing ? `${missing} of ${files.length} evals/${set} files not downloaded — run: npm run fetch-evals` : false;
}
