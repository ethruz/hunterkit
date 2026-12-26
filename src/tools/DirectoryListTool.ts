import fs from 'fs/promises';
import path from 'path';
import { AgentTool } from '../types';
import { notAvailable } from './pathGuard';

const MAX_ENTRIES = 500;

/**
 * Lists one directory inside the project root.
 * Same boundary rule as ProjectFileReader: resolve every symlink, then require the REAL path to be
 * inside the root. Symlinks inside the listed directory are reported as 'symlink', never followed.
 */
export class DirectoryListTool implements AgentTool {
  name = 'list_directory';
  description =
    'List the files and subdirectories of one directory inside the project root. ' +
    'Symlinks are shown as type "symlink" and are never followed.';
  parameters = {
    type: 'object',
    properties: {
      dirPath: { type: 'string', description: 'Directory relative to the project root, e.g. "src" or "."' }
    },
    required: ['dirPath']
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

  /** Listing the root itself is allowed (rel === ''). */
  private isOutside(root: string, candidate: string): boolean {
    const rel = path.relative(root, candidate);
    return rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel);
  }

  async execute(args: { dirPath: string }) {
    try {
      return await this.list(args);
    } catch (error: any) {
      return { status: 'error', message: error?.message ?? String(error) };
    }
  }

  private async list(args: { dirPath: string }) {
    const dirPath = args?.dirPath;
    if (typeof dirPath !== 'string' || !dirPath.trim()) {
      throw new Error('Invalid or missing dirPath parameter.');
    }
    if (dirPath.includes('\0')) {
      throw new Error('Invalid dirPath: contains null byte.');
    }

    const root = await this.getRoot();
    const target = path.resolve(root, dirPath);

    let real: string;
    try {
      real = await fs.realpath(target);
    } catch {
      throw notAvailable(dirPath);
    }
    if (this.isOutside(root, real)) {
      throw notAvailable(dirPath); // same text as "missing": the error must not reveal what exists outside
    }

    const st = await fs.stat(real);
    if (!st.isDirectory()) {
      throw new Error(`Not a directory: ${dirPath}`);
    }

    const entries = await fs.readdir(real, { withFileTypes: true });

    // Re-check after reading: if a path component was swapped for a symlink mid-call, refuse.
    // (Only an attacker already running code on this machine could race this.)
    if ((await fs.realpath(target)) !== real) {
      throw new Error('Access denied: directory changed during listing.');
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));
    const items = entries.slice(0, MAX_ENTRIES).map((e) => ({
      name: e.name,
      type: e.isSymbolicLink() ? 'symlink' : e.isDirectory() ? 'directory' : e.isFile() ? 'file' : 'other'
    }));

    return {
      status: 'success',
      dirPath: path.relative(root, real) || '.',
      items,
      total: entries.length,
      truncated: entries.length > MAX_ENTRIES
    };
  }
}
