import { execFile } from 'child_process';
import fs from 'fs/promises';
import path from 'path';
import { AgentTool } from '../types';
import { notAvailable, secretReason, secretRefused } from './pathGuard';

/**
 * Runs the real `semgrep` binary on a path inside the project root.
 *
 * - execFile with an argument array: no shell, so a target path can never become a command.
 * - The target is realpath-bounded to the root, like ProjectFileReader.
 * - If semgrep is missing, times out or fails, the result says so. It NEVER returns an empty
 *   match list unless semgrep actually ran and found nothing.
 */

export type ExecFileFn = (
  file: string,
  args: string[],
  opts: { cwd: string; timeout: number; maxBuffer: number }
) => Promise<{ stdout: string; stderr: string }>;

const defaultExec: ExecFileFn = (file, args, opts) =>
  new Promise((resolve, reject) => {
    execFile(file, args, { ...opts, shell: false, windowsHide: true }, (err, stdout, stderr) => {
      if (err) {
        (err as any).stdout = String(stdout ?? '');
        (err as any).stderr = String(stderr ?? '');
        reject(err);
      } else {
        resolve({ stdout: String(stdout), stderr: String(stderr) });
      }
    });
  });

const MAX_MATCHES = 50;

export interface SemgrepOptions {
  rootDir?: string;
  /** Semgrep --config value. Registry packs (p/...) need network; a local rules file works offline. */
  config?: string;
  binary?: string;
  timeoutMs?: number;
  exec?: ExecFileFn; // injectable for tests
}

export class SemgrepTool implements AgentTool {
  name = 'semgrep_scan';
  description =
    'Run Semgrep static analysis on a file or directory inside the project root. ' +
    'Returns rule matches with file and line. Matches are leads to verify by reading the code, not confirmed bugs. ' +
    'If the result status is "unavailable" or "error", no scan happened.';
  parameters = {
    type: 'object',
    properties: {
      targetPath: { type: 'string', description: 'File or directory relative to the project root, e.g. "src/tools"' }
    },
    required: ['targetPath']
  };

  private readonly rootInput: string;
  private rootReal: string | null = null;
  private readonly config: string;
  private readonly binary: string;
  private readonly timeoutMs: number;
  private readonly exec: ExecFileFn;

  constructor(opts: SemgrepOptions = {}) {
    this.rootInput = opts.rootDir ?? process.cwd();
    this.config = opts.config ?? process.env.HUNTERKIT_SEMGREP_CONFIG ?? 'p/default';
    this.binary = opts.binary ?? 'semgrep';
    this.timeoutMs = opts.timeoutMs ?? 120_000;
    this.exec = opts.exec ?? defaultExec;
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

  async execute(args: { targetPath: string }) {
    try {
      return await this.run(args);
    } catch (error: any) {
      return { status: 'error', message: error?.message ?? String(error) };
    }
  }

  private async run(args: { targetPath: string }) {
    const targetPath = args?.targetPath;
    if (typeof targetPath !== 'string' || !targetPath.trim()) {
      throw new Error('Invalid or missing targetPath parameter.');
    }
    if (targetPath.includes('\0')) {
      throw new Error('Invalid targetPath: contains null byte.');
    }

    const root = await this.getRoot();
    let real: string;
    try {
      real = await fs.realpath(path.resolve(root, targetPath));
    } catch {
      throw notAvailable(targetPath);
    }
    if (this.isOutside(root, real)) {
      throw notAvailable(targetPath); // same text as "missing": the error must not reveal what exists outside
    }
    const secret = secretReason(path.relative(root, real));
    if (secret) throw secretRefused(targetPath, secret);

    // `real` is absolute, so it can never be parsed as a command-line option.
    const argv = [
      'scan',
      '--json',
      '--quiet',
      '--metrics=off',
      '--disable-version-check',
      '--config',
      this.config,
      real
    ];

    let stdout = '';
    try {
      ({ stdout } = await this.exec(this.binary, argv, {
        cwd: root,
        timeout: this.timeoutMs,
        maxBuffer: 20 * 1024 * 1024
      }));
    } catch (err: any) {
      if (err?.code === 'ENOENT') {
        return {
          status: 'unavailable',
          message:
            'semgrep is not installed (pip install semgrep). No scan was run — this is NOT a clean result.'
        };
      }
      if (err?.killed || err?.signal) {
        return {
          status: 'error',
          message: `semgrep timed out after ${Math.round(this.timeoutMs / 1000)}s. No complete scan — this is NOT a clean result.`
        };
      }
      // Semgrep can exit non-zero yet still print valid JSON results; try to use them.
      stdout = String(err?.stdout ?? '');
      if (!stdout.trim()) {
        return {
          status: 'error',
          message: `semgrep failed: ${String(err?.stderr || err?.message || 'unknown error').slice(0, 300)}`
        };
      }
    }

    let data: any;
    try {
      data = JSON.parse(stdout);
    } catch {
      return { status: 'error', message: 'semgrep output was not valid JSON. No usable scan result.' };
    }
    if (!data || !Array.isArray(data.results)) {
      return { status: 'error', message: 'semgrep output had no results array. No usable scan result.' };
    }

    const matches = data.results.slice(0, MAX_MATCHES).map((r: any) => ({
      rule: String(r.check_id ?? ''),
      file: path.relative(root, path.resolve(root, String(r.path ?? ''))),
      line: Number(r.start?.line) || 0,
      severity: String(r.extra?.severity ?? ''),
      message: String(r.extra?.message ?? '').slice(0, 300)
    }));
    const scanErrors = Array.isArray(data.errors)
      ? data.errors.slice(0, 5).map((e: any) => String(e?.message ?? e?.type ?? e).slice(0, 200))
      : [];

    return {
      status: 'success',
      target: path.relative(root, real) || '.',
      config: this.config,
      total: data.results.length,
      truncated: data.results.length > MAX_MATCHES,
      matches,
      scanErrors
    };
  }
}
