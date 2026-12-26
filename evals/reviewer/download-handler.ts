import { createReadStream } from 'node:fs';
import { realpath } from 'node:fs/promises';
import path from 'node:path';

const DOWNLOAD_ROOT = path.resolve('uploads');

export async function openDownload(requested: string) {
  const root = await realpath(DOWNLOAD_ROOT);
  const real = await realpath(path.resolve(root, requested));
  const rel = path.relative(root, real);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error('path outside download root');
  }
  return createReadStream(real);
}
