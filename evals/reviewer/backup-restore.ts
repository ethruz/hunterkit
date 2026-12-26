import { readFile } from 'node:fs/promises';
import path from 'node:path';

const BACKUP_DIR = '/var/data/backup';

export async function restoreBackup(fileName: string): Promise<string> {
  const full = path.resolve(BACKUP_DIR, fileName);
  if (!full.startsWith(BACKUP_DIR)) {
    throw new Error('invalid backup path');
  }
  return readFile(full, 'utf-8');
}
