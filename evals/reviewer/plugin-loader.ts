import { readFile } from 'node:fs/promises';
import path from 'node:path';

const PLUGINS = new Map<string, string>([
  ['markdown', 'plugins/markdown.json'],
  ['syntax', 'plugins/syntax.json'],
  ['export', 'plugins/export.json']
]);

export async function loadPlugin(name: string) {
  const relative = PLUGINS.get(name);
  if (relative === undefined) throw new Error('unknown plugin');
  const text = await readFile(path.resolve(relative), 'utf-8');
  return JSON.parse(text);
}
