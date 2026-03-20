import type { AgentWallConfig, Policy, Rule } from './parser.js';
import { toolMatchesRule, matchAgentPattern } from './matcher.js';

export type PolicyAction = 'allow' | 'deny';

export interface PolicyDecision {
  action: PolicyAction;
  rule?: Rule;
  policy?: Policy;
  reason: string;
}

export interface EvaluationContext {
  agentName: string;
  serverName: string;
  toolName: string;
  method: string;
  params?: Record<string, unknown>;
}

export class PolicyEngine {
  private config: AgentWallConfig;

  constructor(config: AgentWallConfig) {
    this.config = config;
  }

  evaluate(ctx: EvaluationContext): PolicyDecision {
    const { agentName, serverName, toolName } = ctx;

    // Find all policies that match (agent + server)
    const matchingPolicies = this.findMatchingPolicies(agentName, serverName);

    // Evaluate rules within each matching policy (most specific first)
    // Specificity: agent+server > server-only > global (no server)
    const sortedPolicies = this.sortBySpecificity(matchingPolicies, agentName, serverName);

    for (const policy of sortedPolicies) {
      const decision = this.evaluatePolicy(policy, toolName, ctx);
      if (decision) {
        return decision;
      }
    }

    // Fall back to global default
    const defaultAction = this.config.global?.default_action ?? 'deny';
    return {
      action: defaultAction,
      reason: `No matching policy rule found. Applying global default: ${defaultAction}`,
    };
  }

  private findMatchingPolicies(agentName: string, serverName: string): Policy[] {
    const policies = this.config.policies ?? [];
    return policies.filter((policy) => {
      // Check server match
      if (policy.server && policy.server !== serverName) {
        return false;
      }

      // Check agent match
      if (policy.agent) {
        const agentPatterns = Array.isArray(policy.agent) ? policy.agent : [policy.agent];
        return matchAgentPattern(agentName, agentPatterns);
      }

      return true; // No agent filter = matches all
    });
  }

  private sortBySpecificity(policies: Policy[], agentName: string, serverName: string): Policy[] {
    return [...policies].sort((a, b) => {
      const scoreA = this.specificityScore(a, agentName, serverName);
      const scoreB = this.specificityScore(b, agentName, serverName);
      return scoreB - scoreA; // Higher score = more specific = evaluated first
    });
  }

  private specificityScore(policy: Policy, _agentName: string, _serverName: string): number {
    let score = 0;
    if (policy.server) score += 2;
    if (policy.agent) score += 1;
    return score;
  }

  private evaluatePolicy(
    policy: Policy,
    toolName: string,
    _ctx: EvaluationContext
  ): PolicyDecision | null {
    for (const rule of policy.rules) {
      if (toolMatchesRule(toolName, rule.tools, rule.tool_patterns)) {
        return {
          action: rule.action,
          rule,
          policy,
          reason: rule.message || `Matched rule in policy "${policy.name}"`,
        };
      }
    }
    return null; // No rule matched in this policy
  }

  updateConfig(config: AgentWallConfig): void {
    this.config = config;
  }
}
