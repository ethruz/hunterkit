import fs from 'fs/promises';
import { constants as fsConstants } from 'fs';
import path from 'path';
import crypto from 'crypto';
import { AgentTool } from '../types';
import { notAvailable, secretReason } from './pathGuard';

const MAX_PATCH_SIZE = 2 * 1024 * 1024; // 2MB — a patch bigger than this is not a patch

// Path segments the agent may never write into, checked on the REAL (symlink-resolved) path.
const PROTECTED_SEGMENTS = new Set(['.git', 'node_modules', '.ssh', '.aws', '.gnupg']);
// Exact file names never writable, wherever they sit.
const PROTECTED_FILES = new Set(['.env', '.npmrc', '.pypirc', '.netrc', 'id_rsa', 'id_ed25519']);

const isWin = process.platform === 'win32';

export class PatchTool implements AgentTool {
  name = 'patch_file';
  description =
    'Write the complete new contents of an existing or new text file inside the project root. ' +
    'Requires human approval. Cannot write through symlinks, outside the root, or into protected paths.';
  parameters = {
    type: 'object',
    properties: {
      filePath: { type: 'string', description: 'Path relative to the project root' },
      content: { type: 'string', description: 'The complete new file contents' }
    },
    required: ['filePath', 'content']
  };

  private readonly rootInput: string;
  private rootReal: string | null = null;

  constructor(rootDir: string = process.cwd()) {
    this.rootInput = rootDir;
  }

  private async getRoot(): Promise<string> {
    if (this.rootReal === null) {
      this.rootReal = await fs.realpath(this.rootInput);
    }
    return this.rootReal as string;
  }

  private isOutside(root: string, candidate: string): boolean {
    const rel = path.relative(root, candidate);
    return rel === '' || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel);
  }

  private assertNotProtected(root: string, realPath: string): void {
    const parts = path.relative(root, realPath).split(path.sep);
    for (const p of parts) {
      const seg = isWin ? p.toLowerCase() : p;
      if (PROTECTED_SEGMENTS.has(seg)) {
        throw new Error(`Access denied: '${p}' is a protected path.`);
      }
    }
    const base = parts[parts.length - 1];
    if (PROTECTED_FILES.has(isWin ? base.toLowerCase() : base) || /^\.env(\..+)?$/.test(base)) {
      throw new Error(`Access denied: '${base}' is a protected file.`);
    }
    const secret = secretReason(path.relative(root, realPath));
    if (secret) throw new Error(`Access denied: '${base}' is a protected file (${secret}).`);
  }

  async execute(args: { filePath: string; content: string }) {
    try {
      return await this.write(args);
    } catch (error: any) {
      return { status: 'error', message: error.message };
    }
  }

  private async write(args: { filePath: string; content: string }) {
    const filePath = args?.filePath;
    const content = args?.content;
    if (typeof filePath !== 'string' || !filePath.trim()) {
      throw new Error('Invalid or missing filePath parameter.');
    }
    if (typeof content !== 'string') {
      throw new Error('Invalid or missing content parameter.');
    }
    if (filePath.includes('\0')) {
      throw new Error('Invalid filePath: contains null byte.');
    }
    if (Buffer.byteLength(content, 'utf-8') > MAX_PATCH_SIZE) {
      throw new Error('Patch exceeds maximum size (2MB).');
    }

    const root = await this.getRoot();
    const target = path.resolve(root, filePath);
    const baseName = path.basename(target);

    // 1. Resolve the PARENT directory for real (the file itself may not exist yet).
    let parentReal: string;
    try {
      parentReal = await fs.realpath(path.dirname(target));
    } catch {
      throw notAvailable(filePath); // same text as "outside the root": no probing via errors
    }
    const finalPath = path.join(parentReal, baseName);

    // Parent may equal root (file at top level) — only the final path must be strictly inside.
    if (this.isOutside(root, finalPath)) {
      throw notAvailable(filePath);
    }
    this.assertNotProtected(root, finalPath);

    // 2. If the target exists it must be a plain file — never follow or replace a symlink.
    let existing: import('fs').Stats | null = null;
    try {
      existing = await fs.lstat(finalPath);
    } catch (err: any) {
      if (err?.code !== 'ENOENT') throw new Error(`Unable to inspect target: ${filePath}`);
    }
    if (existing) {
      if (existing.isSymbolicLink()) {
        throw new Error('Access denied: refusing to write through a symlink.');
      }
      if (!existing.isFile()) {
        throw new Error('Access denied: target is not a regular file.');
      }
      if (existing.nlink > 1) {
        throw new Error('Access denied: target is hard-linked elsewhere.');
      }
    }

    // 3. Write to a fresh temp file in the same directory (O_EXCL: never reuse an existing path),
    //    then atomically rename over the target. rename() replaces a directory entry; it does
    //    not follow a symlink, so a link swapped in after step 2 is replaced, not written through.
    const tmpPath = path.join(parentReal, `.${baseName}.hk-${crypto.randomBytes(6).toString('hex')}.tmp`);
    const fh = await fs.open(
      tmpPath,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0),
      existing ? existing.mode & 0o777 : 0o644
    );
    try {
      await fh.writeFile(content, 'utf-8');
      await fh.sync();
    } finally {
      await fh.close();
    }

    try {
      // Re-verify the parent didn't get swapped for a symlink between step 1 and now.
      const parentAgain = await fs.realpath(path.dirname(target));
      if (parentAgain !== parentReal) {
        throw new Error('Access denied: directory changed during patch.');
      }
      await fs.rename(tmpPath, finalPath);
    } catch (err) {
      await fs.rm(tmpPath, { force: true }).catch(() => {});
      throw err;
    }

    return {
      status: 'success',
      message: `${existing ? 'Patched' : 'Created'} file: ${path.relative(root, finalPath)}`
    };
  }
}