import { AgentTool } from '../types';
import { PermissionManager } from './PermissionManager';

/**
 * Single choke point for tool execution. Every call goes through PermissionManager.authorize(),
 * which may ask the human. Don't add a second permission check elsewhere — you'll get double prompts.
 */
export class ToolManager {
  private tools: Map<string, AgentTool> = new Map();
  private permissionManager: PermissionManager;

  constructor(permissionManager?: PermissionManager) {
    // No approver passed => default mode fails closed for write tools.
    this.permissionManager = permissionManager ?? new PermissionManager('default');
  }

  registerTool(tool: AgentTool) {
    if (this.tools.has(tool.name)) {
      throw new Error(`Tool already registered: ${tool.name}`);
    }
    this.tools.set(tool.name, tool);
  }

  /** Only advertise tools the current mode could ever run — the model can't call what it can't see. */
  getToolDefinitions() {
    return Array.from(this.tools.values())
      .filter((tool) => {
        const d = this.permissionManager.canUseTool(tool.name);
        return d.allowed || d.needsApproval;
      })
      .map((tool) => ({
        name: tool.name,
        description: tool.description,
        parameters: tool.parameters
      }));
  }

  async executeTool(name: string, args: any): Promise<any> {
    // Unknown tool: fail before asking the human anything.
    const tool = this.tools.get(name);
    if (!tool) {
      return { status: 'error', message: `Tool not found: ${name}` };
    }

    const permission = await this.permissionManager.authorize(name, args);
    if (!permission.allowed) {
      console.log(`🛡️ [Permission Denied]: ${permission.reason}`);
      return { status: 'denied', message: `Permission denied: ${permission.reason}` };
    }

    try {
      return await tool.execute(args);
    } catch (error: any) {
      return { status: 'error', message: error?.message ?? String(error) };
    }
  }
}
