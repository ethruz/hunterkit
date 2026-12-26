/**
 * Decides whether a tool call may run. Fails CLOSED:
 *  - 'readonly' : only read tools; every write tool is denied outright (use for /audit sub-agents)
 *  - 'default'  : read tools run; write/unknown tools need a human "yes" via the approver
 *  - 'strict'   : only tools in alwaysAllow run; everything else is denied
 *  - 'bypass'   : everything runs (only for your own trusted repos — never on code you're auditing)
 *
 * "Ask" really asks: if no approver is configured, the answer is NO.
 * Path safety is NOT checked here — that's the tool's job (ProjectFileReader/PatchTool use realpath).
 * A string check on the model's path argument can't see symlinks, so it isn't a security boundary.
 */

export type PermissionMode = 'readonly' | 'default' | 'strict' | 'bypass';

export interface PermissionDecision {
  allowed: boolean;
  needsApproval?: boolean;
  reason?: string;
}

/** Shows the user the exact call and returns true only on an explicit yes. */
export type Approver = (toolName: string, args: unknown) => Promise<boolean>;

export const READ_TOOLS = ['read_file', 'list_directory', 'semgrep_scan'];
export const WRITE_TOOLS = ['patch_file'];

export class PermissionManager {
  private readonly mode: PermissionMode;
  private readonly alwaysAllow: Set<string>;
  private readonly alwaysDeny: Set<string>;
  private readonly writeTools: Set<string>;
  private readonly approver?: Approver;

  constructor(mode: PermissionMode = 'default', approver?: Approver) {
    this.mode = mode;
    this.approver = approver;
    this.alwaysAllow = new Set(READ_TOOLS);
    this.alwaysDeny = new Set();
    this.writeTools = new Set(WRITE_TOOLS);
  }

  public getMode(): PermissionMode {
    return this.mode;
  }

  public deny(toolName: string): void {
    this.alwaysDeny.add(toolName);
  }

  /** Synchronous policy check. needsApproval=true means: call authorize() to ask the human. */
  public canUseTool(toolName: string, _args?: unknown): PermissionDecision {
    if (this.alwaysDeny.has(toolName)) {
      return { allowed: false, reason: `Tool '${toolName}' is blocked by permission rules.` };
    }
    if (this.mode === 'bypass') {
      return { allowed: true };
    }
    if (this.alwaysAllow.has(toolName)) {
      return { allowed: true };
    }
    if (this.mode === 'readonly') {
      return { allowed: false, reason: `Read-only mode: '${toolName}' is not permitted.` };
    }
    if (this.mode === 'strict') {
      return { allowed: false, reason: `Strict mode: '${toolName}' is not on the allow list.` };
    }
    // default mode: write tools and anything unknown need a human
    return {
      allowed: false,
      needsApproval: true,
      reason: this.writeTools.has(toolName)
        ? `'${toolName}' modifies files and needs approval.`
        : `'${toolName}' is not a known read tool and needs approval.`
    };
  }

  /** Full decision including the human prompt. Use this before executing any tool. */
  public async authorize(toolName: string, args: unknown): Promise<PermissionDecision> {
    const decision = this.canUseTool(toolName, args);
    if (decision.allowed || !decision.needsApproval) return decision;

    if (!this.approver) {
      return { allowed: false, reason: `${decision.reason} No approver configured — denied.` };
    }
    let yes = false;
    try {
      yes = await this.approver(toolName, args);
    } catch {
      yes = false;
    }
    return yes
      ? { allowed: true, reason: 'Approved by user.' }
      : { allowed: false, reason: 'Denied by user.' };
  }
}