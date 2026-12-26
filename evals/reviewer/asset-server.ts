import { readFile } from 'node:fs/promises';
import path from 'node:path';

const ASSET_DIR = path.resolve('public/assets');

export async function serveAsset(query: { name?: string }): Promise<Buffer> {
  const name = query.name ?? 'index.html';
  const full = path.join(ASSET_DIR, name);
  return readFile(full);
}
