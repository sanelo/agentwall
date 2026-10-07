/**
 * Agent identification via MCP initialize handshake and process info.
 */

export interface AgentIdentity {
  name: string;
  version?: string;
  trustLevel: 'high' | 'medium' | 'low' | 'untrusted';
}

export interface ClientInfo {
  name?: string;
  version?: string;
}

import type { AgentWallConfig } from '../policy/parser.js';
import { matchToolPattern } from '../policy/matcher.js';

export class AgentFingerprint {
  private config: AgentWallConfig;

  constructor(config: AgentWallConfig) {
    this.config = config;
  }

  identify(clientInfo?: ClientInfo): AgentIdentity {
    const clientName = clientInfo?.name || 'unknown';

    if (!this.config.agents) {
      return { name: clientName, version: clientInfo?.version, trustLevel: 'medium' };
    }

    // Try to match against agent definitions
    const entries = Object.entries(this.config.agents);
    const ordered = [...entries.filter(([, agent]) => agent.match !== '*'), ...entries.filter(([, agent]) => agent.match === '*')];
    for (const [agentId, agentDef] of ordered) {
      if (!agentDef.match) continue;

      if (agentDef.match === '*') {
        return {
          name: agentId,
          version: clientInfo?.version,
          trustLevel: agentDef.trust_level ?? 'medium',
        };
      }

      // Both matches use self-reported clientInfo, never authenticated OS identity.
      const matchConfig = agentDef.match as { process_name?: string; client_info_name?: string };

      if (matchConfig.client_info_name) {
        if (matchToolPattern(clientName, matchConfig.client_info_name)) {
          return {
            name: agentId,
            version: clientInfo?.version,
            trustLevel: agentDef.trust_level ?? 'medium',
          };
        }
      }

      if (matchConfig.process_name) {
        // Check if clientName contains the process name
        if (clientName.toLowerCase().includes(matchConfig.process_name.toLowerCase())) {
          return {
            name: agentId,
            version: clientInfo?.version,
            trustLevel: agentDef.trust_level ?? 'medium',
          };
        }
      }
    }

    // No match — check for wildcard/unknown agent definition
    if (this.config.agents['unknown']) {
      const unknownDef = this.config.agents['unknown'];
      return {
        name: 'unknown',
        version: clientInfo?.version,
        trustLevel: unknownDef.trust_level ?? 'untrusted',
      };
    }

    return { name: clientName, version: clientInfo?.version, trustLevel: 'untrusted' };
  }

  updateConfig(config: AgentWallConfig): void {
    this.config = config;
  }
}
