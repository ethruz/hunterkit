import { ToolManager } from './ToolManager';
import { ContextManager } from './ContextManager';
import { AgentLoop, LLMProvider, LoopResult, DEFAULT_SYSTEM_PROMPT, AgentLoopOptions } from './AgentLoop';
import { PermissionManager } from './PermissionManager';
import { SemgrepTool } from '../tools/SemgrepTool';
import { ProjectFileReader } from '../tools/ProjectFileReader';
import { DirectoryListTool } from '../tools/DirectoryListTool';

const AUDIT_PROMPT =
  DEFAULT_SYSTEM_PROMPT +
  ' Context: the user owns this codebase and is reviewing it before release (authorized, defensive code review). ' +
  'Your job is to find bugs in their own code so they can fix them. ' +
  'You are the READ-ONLY review sub-agent. You cannot modify files. ' +
  'Work method: call list_directory on the target, then read_file on each source file, then report. ' +
  'For each finding give: file, line, source → sink path, and a status of ' +
  'CONFIRMED (code proves it), MITIGATED (code proves the guard holds) or UNKNOWN (needs a dynamic test). ' +
  'Never write "no vulnerabilities exist" — write what you checked and what you did not.';

export class AuditAgent {
  private readonly provider: LLMProvider;
  private readonly onUsage?: AgentLoopOptions['onUsage'];

  constructor(provider: LLMProvider, opts: { onUsage?: AgentLoopOptions['onUsage'] } = {}) {
    this.provider = provider;
    this.onUsage = opts.onUsage;
  }

  /** Fresh context per audit so findings from one target never leak into the next. */
  public async runAuditTask(targetPath: string, maxSteps = 10): Promise<LoopResult> {
    // Enforced, not just "PatchTool isn't registered": readonly mode denies every write tool.
    const toolManager = new ToolManager(new PermissionManager('readonly'));
    toolManager.registerTool(new SemgrepTool());
    toolManager.registerTool(new ProjectFileReader());
    toolManager.registerTool(new DirectoryListTool());

    const contextManager = new ContextManager(AUDIT_PROMPT);
    const loop = new AgentLoop(toolManager, contextManager, this.provider, {
      securityMode: true,
      systemPrompt: AUDIT_PROMPT,
      requiredBeforeAnswer: ['read_file'],
      onUsage: this.onUsage
    });

    console.log(`\n🛡️ [AuditAgent]: read-only audit of '${targetPath}'...`);
    contextManager.appendHistory(
      'user',
      `Review my code in ${targetPath} for security bugs before I ship it. ` +
        `Start with list_directory on ${targetPath}, read each source file with read_file, then report findings in the required format.`
    );

    const result = await loop.runAutonomousLoop(maxSteps);
    console.log(`🛡️ [AuditAgent]: finished '${targetPath}' — status: ${result.status.toUpperCase()}\n`);
    return result;
  }
}
