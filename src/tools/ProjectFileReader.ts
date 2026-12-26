import fs from 'fs/promises';
import { constants as fsConstants } from 'fs';
import path from 'path';
import { notAvailable, secretReason, secretRefused } from './pathGuard';

const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5MB cap for agent context
const BINARY_SNIFF_BYTES = 8 * 1024;
const CHUNK_SIZE = 64 * 1024;

// O_NOFOLLOW: refuse if the final path component is a symlink (swapped in after realpath).
// O_NONBLOCK: opening a FIFO with O_RDONLY would otherwise block until a writer appears,
// hanging the agent. Regular-file reads are unaffected. Both are 0 on Windows.
const OPEN_FLAGS =
  fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0);

export class ProjectFileReader {
  public name = 'read_file';
  public description =
    'Read a UTF-8 text file inside the project root. Resolves symlinks, blocks traversal/escapes, rejects non-regular, binary, and >5MB files.';
  public parameters = {
    type: 'object',
    properties: {
      filePath: { type: 'string', description: 'Path to the file, relative to the project root (e.g. "src/tools/PatchTool.ts")' }
    },
    required: ['filePath']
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
    return rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel);
  }

  public async execute(args: { filePath: string }): Promise<string> {
    const filePath = args?.filePath;
    if (typeof filePath !== 'string' || !filePath.trim()) {
      throw new Error('Invalid or missing filePath parameter.');
    }
    if (filePath.includes('\0')) {
      throw new Error('Invalid filePath: contains null byte.');
    }

    const root = await this.getRoot();
    const targetPath = path.resolve(root, filePath);

    // 1. Resolve every symlink in the chain, then bound-check the REAL location.
    let realTarget: string;
    try {
      realTarget = await fs.realpath(targetPath);
    } catch {
      throw notAvailable(filePath);
    }
    if (this.isOutside(root, realTarget)) {
      throw notAvailable(filePath); // same text as "missing": the error must not reveal what exists outside
    }
    const secret = secretReason(path.relative(root, realTarget));
    if (secret) throw secretRefused(filePath, secret);

    // 2. Pre-open identity snapshot (lstat does not follow a final-component symlink).
    let pre;
    try {
      pre = await fs.lstat(realTarget);
    } catch {
      throw notAvailable(filePath);
    }
    if (!pre.isFile()) {
      throw new Error('Access denied: not a regular file.');
    }

    // 3. Open once; every later check and the read itself go through this descriptor.
    let fh: fs.FileHandle;
    try {
      fh = await fs.open(realTarget, OPEN_FLAGS);
    } catch (err: any) {
      if (err?.code === 'ELOOP') {
        throw new Error('Access denied: symlink swapped in after resolution.');
      }
      throw new Error(`Unable to open file: ${filePath}`);
    }

    try {
      const st = await fh.stat();
      if (!st.isFile()) {
        throw new Error('Access denied: not a regular file.');
      }
      // Same inode we checked? Catches a directory component swapped between steps 1 and 3.
      if (st.dev !== pre.dev || st.ino !== pre.ino) {
        throw new Error('Access denied: file changed during resolution.');
      }
      if (st.size > MAX_FILE_SIZE) {
        throw new Error('File exceeds maximum allowable size (5MB limit for agent context).');
      }

      // 4. Bounded read: the file can grow after fstat, so enforce the cap on bytes actually read.
      const chunks: Buffer[] = [];
      const chunk = Buffer.alloc(CHUNK_SIZE);
      let total = 0;
      for (;;) {
        const { bytesRead } = await fh.read(chunk, 0, CHUNK_SIZE, null);
        if (bytesRead === 0) break;
        total += bytesRead;
        if (total > MAX_FILE_SIZE) {
          throw new Error('File exceeds maximum allowable size (5MB limit for agent context).');
        }
        chunks.push(Buffer.from(chunk.subarray(0, bytesRead)));
      }
      const buf = Buffer.concat(chunks, total);

      // 5. Don't feed binary blobs into the model's context.
      if (buf.subarray(0, BINARY_SNIFF_BYTES).includes(0)) {
        throw new Error('Refused: file appears to be binary.');
      }

      return buf.toString('utf-8');
    } finally {
      await fh.close();
    }
  }
}
