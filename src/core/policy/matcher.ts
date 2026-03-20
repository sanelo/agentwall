/**
 * Pattern matching utilities for tool names, glob patterns, and agent matching.
 */

/**
 * Match a tool name against an exact name or glob pattern.
 * Supports: exact match, `*` (any chars), `?` (single char)
 */
export function matchToolPattern(toolName: string, pattern: string): boolean {
  // Exact match
  if (pattern === toolName) return true;

  // Convert glob to regex
  const regexStr = '^' + pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')  // escape regex special chars (not * or ?)
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.') + '$';

  try {
    const regex = new RegExp(regexStr);
    return regex.test(toolName);
  } catch {
    return false;
  }
}

/**
 * Check if a tool name matches any pattern in a list.
 */
export function matchesAnyPattern(toolName: string, patterns: string[]): boolean {
  return patterns.some((p) => matchToolPattern(toolName, p));
}

/**
 * Check if a tool name is in an exact list or matches any glob pattern.
 */
export function toolMatchesRule(
  toolName: string,
  tools?: string[],
  toolPatterns?: string[]
): boolean {
  if (tools && tools.length > 0) {
    if (tools.includes(toolName)) return true;
  }
  if (toolPatterns && toolPatterns.length > 0) {
    if (matchesAnyPattern(toolName, toolPatterns)) return true;
  }
  // If neither is specified, matches all tools
  if (!tools && !toolPatterns) return true;
  return false;
}

/**
 * Match an agent name against an agent pattern (exact or wildcard).
 */
export function matchAgentPattern(agentName: string, pattern: string | string[]): boolean {
  if (Array.isArray(pattern)) {
    return pattern.some((p) => matchAgentPattern(agentName, p));
  }
  if (pattern === '*') return true;
  return matchToolPattern(agentName, pattern);
}

/**
 * Path pattern matching for filesystem policies.
 */
export function matchPathPattern(filePath: string, pattern: string): boolean {
  // Expand ~ to home
  const expandedPattern = pattern.replace(/^~/, process.env.HOME || '');
  return matchToolPattern(filePath, expandedPattern);
}
