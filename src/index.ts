/**
 * AgentWall — The open-source security proxy for AI agents.
 *
 * @example
 * ```ts
 * import { McpStdioProxy, AuditLogger, AuditStore, PolicyEngine } from 'agentwall';
 * ```
 */

export { McpStdioProxy } from './core/proxy/mcp-stdio.js';
export { PolicyEngine } from './core/policy/engine.js';
export { parseConfig, loadConfig, validateConfig, getDefaultConfigPath } from './core/policy/parser.js';
export type { AgentWallConfig, Policy, Rule, Server, Agent } from './core/policy/parser.js';
export { RedactionEngine } from './core/redact/engine.js';
export { BUILTIN_PATTERNS, resolvePatterns } from './core/redact/patterns.js';
export { AuditLogger } from './core/audit/logger.js';
export { AuditStore } from './core/audit/store.js';
export { AgentFingerprint } from './core/identity/fingerprint.js';
export { matchToolPattern, matchesAnyPattern, toolMatchesRule } from './core/policy/matcher.js';
