import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { classifyHost, Program } from './Programs';

/**
 * CSP recon (offline). A target's Content-Security-Policy lists the domains it trusts — script, connect,
 * frame, img and other sources — and that set includes API hosts, CDNs and third-party services that
 * subdomain enumeration never shows. This reads the CSP the hunter already captured (a DevTools HAR, or
 * a text file with the header pasted in) and lists those domains, optionally tagged against a program's
 * scope. Nothing is ever sent: the policy is read from the file, exactly like /har.
 *
 * A trusted domain is a LEAD (a new asset to look at), not authorisation — an [unlisted] tag means the
 * target trusts it but your program scope does not list it.
 */

const MAX_BYTES = 40 * 1024 * 1024;

/** One source token from a CSP directive → a bare host, or null for a keyword / scheme / nonce / hash. */
export function hostFromSource(src: string): string | null {
  let s = src.trim();
  if (!s) return null;
  if (s.startsWith("'")) return null; // 'self' 'none' 'unsafe-*' 'nonce-...' 'sha256-...' 'strict-dynamic'
  if (/^(data|blob|filesystem|mediastream|about):$/i.test(s)) return null; // scheme sources that are not hosts
  if (/^[a-z][a-z0-9+.-]*:$/i.test(s)) return null; // a scheme-only source like https: or wss:
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, ''); // strip scheme://
  s = s.split('/')[0]!; // drop any path
  s = s.replace(/:(?:\d+|\*)$/, ''); // drop :port or :*
  s = s.replace(/\.$/, '').toLowerCase();
  if (!s || s === '*') return null; // a bare * trusts every host — not a specific domain
  if (!/[a-z]/i.test(s)) return null; // must contain a letter (not pure punctuation)
  return s;
}

/** Host sources from one CSP policy string, deduped and sorted. Non-fetch directives are ignored. */
export function parseCsp(policy: string): string[] {
  const hosts = new Set<string>();
  for (const directive of policy.split(';')) {
    const parts = directive.trim().split(/\s+/).filter(Boolean);
    if (parts.length < 2) continue;
    const name = parts[0]!.toLowerCase();
    // these carry no fetch host: a report group name, the sandbox token list, or a bare flag directive
    if (name === 'report-to' || name === 'sandbox' || name === 'upgrade-insecure-requests' || name === 'block-all-mixed-content') continue;
    for (const src of parts.slice(1)) {
      const h = hostFromSource(src);
      if (h) hosts.add(h);
    }
  }
  return [...hosts].sort();
}

export interface CspRow {
  host: string;
  domains: string[];
  /** Where the policy came from: a response header, or a <meta http-equiv> tag in an HTML body. */
  sources: ('header' | 'meta')[];
}

const META_CSP = /<meta[^>]+http-equiv=["']?content-security-policy(?:-report-only)?["']?[^>]+content=["']([^"']+)["']/gi;

/** CSP policies in a HAR: response headers on every host, plus any <meta> CSP inside HTML bodies. */
export function cspFromHar(har: any): CspRow[] {
  const entries: any[] = Array.isArray(har?.log?.entries) ? har.log.entries : [];
  const byHost = new Map<string, { domains: Set<string>; sources: Set<'header' | 'meta'> }>();
  const slot = (h: string) => {
    let e = byHost.get(h);
    if (!e) { e = { domains: new Set(), sources: new Set() }; byHost.set(h, e); }
    return e;
  };
  for (const e of entries) {
    const req = e?.request, res = e?.response;
    let url: URL;
    try { url = new URL(String(req?.url)); } catch { continue; }
    const headers: any[] = Array.isArray(res?.headers) ? res.headers : [];
    for (const hh of headers) {
      if (typeof hh?.name === 'string' && /^content-security-policy(-report-only)?$/i.test(hh.name) && typeof hh?.value === 'string') {
        const ds = parseCsp(hh.value);
        if (ds.length) { const s = slot(url.host); for (const d of ds) s.domains.add(d); s.sources.add('header'); }
      }
    }
    const body = res?.content?.text;
    if (typeof body === 'string' && res?.content?.encoding !== 'base64' && /html/i.test(String(res?.content?.mimeType ?? ''))) {
      META_CSP.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = META_CSP.exec(body))) {
        const ds = parseCsp(m[1]!);
        if (ds.length) { const s = slot(url.host); for (const d of ds) s.domains.add(d); s.sources.add('meta'); }
      }
    }
  }
  return [...byHost]
    .map(([host, v]) => ({ host, domains: [...v.domains].sort(), sources: [...v.sources] }))
    .filter((r) => r.domains.length)
    .sort((a, b) => a.host.localeCompare(b.host));
}

/** CSP from a pasted header (one or more lines, each a policy; a leading `Content-Security-Policy:` is stripped). */
export function cspFromText(text: string): CspRow[] {
  const domains = new Set<string>();
  for (const line of text.split(/\r?\n/)) {
    const v = line.replace(/^\s*content-security-policy(?:-report-only)?\s*:/i, '').trim();
    if (v) for (const d of parseCsp(v)) domains.add(d);
  }
  return domains.size ? [{ host: 'pasted CSP', domains: [...domains].sort(), sources: ['header'] }] : [];
}

/** Read the input file safely (same guards as readHar) and return rows: HAR if it parses as one, else raw text. */
export async function readCspInput(file: string): Promise<CspRow[]> {
  if (file === '~' || file.startsWith('~/')) file = path.join(os.homedir(), file.slice(1));
  let real: string;
  try { real = await fs.realpath(file); } catch { throw new Error(`cannot open ${file} — check the path`); }
  const st = await fs.stat(real);
  if (!st.isFile()) throw new Error(`${file} is not a file`);
  if (st.size > MAX_BYTES) throw new Error(`${file} is ${Math.round(st.size / 1048576)} MB — over the ${MAX_BYTES / 1048576} MB limit`);
  const raw = await fs.readFile(real, 'utf8');
  let har: any;
  try { har = JSON.parse(raw); } catch { har = null; }
  return har && Array.isArray(har?.log?.entries) ? cspFromHar(har) : cspFromText(raw);
}

export function formatCsp(
  rows: CspRow[],
  opts: { program?: Pick<Program, 'scope' | 'outOfScope'> & { name?: string }; clean?: (s: string, n?: number) => string } = {}
): string {
  const clean = opts.clean ?? ((s) => s);
  if (!rows.length) {
    return 'No Content-Security-Policy found (no CSP response header, and no <meta> CSP in any HTML body). Nothing to map.';
  }
  const all = new Set<string>();
  for (const r of rows) for (const d of r.domains) all.add(d);
  const out = [`CSP-trusted domains across ${rows.length} host(s) — ${all.size} distinct domain(s). Offline; nothing was sent.`];
  for (const r of rows) {
    out.push(`\n  ${clean(r.host, 70)}  (from ${r.sources.join('+') || 'header'})`);
    for (const d of r.domains) {
      let tag = '';
      if (opts.program) {
        const cls = classifyHost(d.replace(/^\*\./, ''), opts.program);
        tag = cls === 'in' ? '  [in scope]' : cls === 'out' ? '  [OUT OF SCOPE — do not test]' : '  [unlisted]';
      }
      out.push(`    ${clean(d, 70)}${tag}`);
    }
  }
  out.push(
    opts.program
      ? '\n  [unlisted] domains are trusted by the target but not listed in your program scope — leads for new assets, not authorisation to test them.'
      : '\n  These are domains the target trusts (script/connect/frame/img/… sources). Add --program <name> to tag which are in scope.'
  );
  return out.join('\n');
}
