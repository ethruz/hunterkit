export interface SecurityFinding {
  id: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  targetPath: string;
  description: string;
  reproductionSteps: string[];
}

export interface AgentTool {
  name: string;
  description: string;
  parameters?: Record<string, any>;
  execute(args: Record<string, any>): Promise<any>;
}
