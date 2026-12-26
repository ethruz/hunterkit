import { SecurityFinding } from '../types';

export class ContextManager {
  private systemPrompt: string;
  private findings: SecurityFinding[] = [];
  private history: Array<{ role: 'user' | 'assistant' | 'tool'; content: string }> = [];

  constructor(systemPrompt: string) {
    this.systemPrompt = systemPrompt;
  }

  addFinding(finding: SecurityFinding): void {
    this.findings.push(finding);
  }

  getFindings(): SecurityFinding[] {
    return this.findings;
  }

  appendHistory(role: 'user' | 'assistant' | 'tool', content: string): void {
    this.history.push({ role, content });
  }

  getHistory() {
    return this.history;
  }
}
