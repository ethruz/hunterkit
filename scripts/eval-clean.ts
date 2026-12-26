import ts from 'typescript-printer';

/**
 * Turns an upstream source file into an eval file: comments removed, so nothing hints at the fix.
 *   JS/TS   parsed and reprinted by the TypeScript printer
 *   others  comments (and Python docstrings) cut out; a line left empty by the cut is dropped
 *           (Go and Ruby: a run of comment lines becomes one empty line)
 * The result is checked against a pinned SHA-256 by fetch-evals.ts, so line numbers can't drift.
 */
export function cleanSource(file: string, src: string): string {
  if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(file)) {
    const kind = /\.(js|jsx|mjs|cjs)$/.test(file) ? ts.ScriptKind.JS : file.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
    return ts.createPrinter({ removeComments: true, newLine: ts.NewLineKind.LineFeed })
      .printFile(ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true, kind));
  }
  return cutComments(src, file.endsWith('.py') ? 'py' : file.endsWith('.rb') ? 'rb' : file.endsWith('.php') ? 'php' : 'go');
}

function cutComments(src: string, lang: 'py' | 'rb' | 'php' | 'go'): string {
  const CUT = '\u0000'; // marks where something was removed
  let out = '';
  let i = 0;
  while (i < src.length) {
    const c = src[i]!;
    if (lang === 'py' && (src.startsWith('"""', i) || src.startsWith("'''", i))) {
      const end = src.indexOf(src.slice(i, i + 3), i + 3) + 3;
      const text = src.slice(i, end);
      const docstring = /(^|\n)[ \t]*$/.test(out);
      out += docstring ? CUT + text.replace(/[^\n]/g, '').replace(/\n/g, `\n${CUT}`) : text;
      i = end;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      while (j < src.length && src[j] !== c) j += src[j] === '\\' && !(lang === 'go' && c === '`') ? 2 : 1;
      out += src.slice(i, j + 1);
      i = j + 1;
      continue;
    }
    const line = lang === 'go' || lang === 'php' ? src.startsWith('//', i) : false;
    const hash = c === '#' && lang !== 'go' && !(lang === 'php' && src[i + 1] === '[');
    if (line || hash) {
      while (i < src.length && src[i] !== '\n') i++;
      out += CUT;
      continue;
    }
    if ((lang === 'go' || lang === 'php') && src.startsWith('/*', i)) {
      const end = src.indexOf('*/', i + 2) + 2;
      out += CUT + src.slice(i, end).replace(/[^\n]/g, '').replace(/\n/g, `\n${CUT}`);
      i = end;
      continue;
    }
    out += c;
    i++;
  }
  const lines: string[] = [];
  let inRun = false; // the previous line was a comment and nothing else
  for (const l of out.split('\n')) {
    const rest = l.includes(CUT) ? l.split(CUT).join('').trimEnd() : l;
    const commentOnly = l.includes(CUT) && !rest.trim();
    if (!commentOnly) lines.push(rest);
    else if ((lang === 'go' || lang === 'rb') && !inRun) lines.push('');
    inRun = commentOnly;
  }
  return lines.join('\n');
}
