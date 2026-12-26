import fs from 'fs/promises';
import path from 'path';

export interface TaintFinding {
  file: string;
  line: number;
  sink: string;
  snippet: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
}

export class TaintGraphEngine {
  // Dangerous sinks to flag automatically
  private static DANGEROUS_SINKS = ['eval(', 'exec(', 'readFile(', 'query(', 'execSync(', 'innerHTML'];

  public async scanFile(filePath: string): Promise<TaintFinding[]> {
    const findings: TaintFinding[] = [];
    try {
      const absolutePath = path.resolve(process.cwd(), filePath);
      const content = await fs.readFile(absolutePath, 'utf-8');
      const lines = content.split('\n');

      lines.forEach((lineText, index) => {
        const trimmed = lineText.trim();
        // Skip comments
        if (trimmed.startsWith('//') || trimmed.startsWith('/*')) return;

        for (const sink of TaintGraphEngine.DANGEROUS_SINKS) {
          if (trimmed.includes(sink)) {
            findings.push({
              file: filePath,
              line: index + 1,
              sink: sink,
              snippet: trimmed,
              severity: sink.includes('eval') || sink.includes('exec') ? 'HIGH' : 'MEDIUM'
            });
          }
        }
      });
    } catch (error: any) {
      console.error(`⚠️ TaintEngine Error scanning ${filePath}:`, error.message);
    }
    return findings;
  }
}
