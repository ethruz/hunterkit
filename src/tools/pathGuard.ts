import path from 'path';

/**
 * Shared path rules for the file tools.
 *
 * 1. One message for "does not exist" and "outside the root". If they differed, a model steered by
 *    a malicious file could probe the machine ("does /Users/x/.ssh/id_rsa exist?") one call at a
 *    time and learn the answer from the error text.
 * 2. Credential files are never read or written, wherever they sit inside the root. Reading one
 *    would send its contents to the model API.
 *
 * Callers apply these to the REAL (symlink-resolved) path, after the root boundary check.
 */

const isWin = process.platform === 'win32';
const fold = (s: string) => (isWin ? s.toLowerCase() : s);

/** The single error for a path that is missing OR outside the root. */
export function notAvailable(requested: string): Error {
  return new Error(`Not found or outside the project root: ${requested}`);
}

/** Directories holding credentials: nothing under them is read or written. */
const SECRET_DIRS = new Set(['.ssh', '.aws', '.gnupg', '.azure', '.kube', '.docker']);
/** Exact credential file names. */
const SECRET_FILES = new Set([
  '.npmrc', '.pypirc', '.netrc', '.git-credentials', '.pgpass',
  'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', 'credentials.json', 'service-account.json'
]);
/** Key/certificate containers. */
const SECRET_EXT = new Set(['.pem', '.key', '.p12', '.pfx', '.jks', '.keystore']);

/**
 * Why `rel` (relative to the root, real path) is a credential file, or null.
 * `.env.example` / `.env.sample` / `.env.template` are allowed: they are documentation, not secrets.
 */
export function secretReason(rel: string): string | null {
  const parts = rel.split(path.sep).filter(Boolean).map(fold);
  if (!parts.length) return null;
  const dir = parts.slice(0, -1).find((p) => SECRET_DIRS.has(p));
  if (dir) return `inside ${dir}/`;
  if (parts.length >= 2 && parts[parts.length - 2] === '.git' && parts[parts.length - 1] === 'config') {
    return '.git/config can hold remote credentials';
  }
  const base = parts[parts.length - 1]!;
  if (/^\.env(\..+)?$/.test(base) && !/^\.env\.(example|sample|template|dist)$/.test(base)) return 'environment file';
  if (SECRET_FILES.has(base)) return 'credential file';
  if (SECRET_EXT.has(path.extname(base))) return 'key or certificate file';
  return null;
}

/** Error for a refused credential file. Distinct on purpose: the caller already named the file. */
export function secretRefused(requested: string, reason: string): Error {
  return new Error(`Refused: ${requested} looks like a credential file (${reason}). It is never read or written.`);
}
