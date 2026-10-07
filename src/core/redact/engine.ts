import type { AgentWallConfig, CustomPattern } from '../policy/parser.js';
import { BUILTIN_PATTERNS, resolvePatterns, type RedactionPattern } from './patterns.js';

export interface RedactionResult {
  text: string;
  count: number;
  types: string[];
}

export class RedactionEngine {
  private patterns: RedactionPattern[];
  private customPatterns: Array<{ name: string; regex: RegExp; replacement: string }>;

  constructor(config: AgentWallConfig) {
    this.patterns = this.buildPatterns(config);
    this.customPatterns = this.buildCustomPatterns(config.redaction?.custom);
  }

  private buildPatterns(config: AgentWallConfig): RedactionPattern[] {
    const builtinIds = config.redaction?.builtin;
    if (!builtinIds || builtinIds.length === 0) {
      return []; // No builtin patterns configured
    }

    const resolved: RedactionPattern[] = [];
    for (const id of builtinIds) {
      // Wildcard support: pii.*, secrets.*, or just *
      if (id === '*') {
        resolved.push(...BUILTIN_PATTERNS);
      } else {
        resolved.push(...resolvePatterns([id]));
      }
    }

    // Deduplicate
    return [...new Map(resolved.map((p) => [p.id, p])).values()];
  }

  private buildCustomPatterns(
    customs?: CustomPattern[]
  ): Array<{ name: string; regex: RegExp; replacement: string }> {
    if (!customs) return [];
    return customs.map((c) => ({
      name: c.name,
      regex: new RegExp(c.pattern, 'g'),
      replacement: c.replacement,
    }));
  }

  redact(text: string): RedactionResult {
    if (!text) return { text, count: 0, types: [] };

    let result = text;
    let count = 0;
    const types: string[] = [];

    // Apply builtin patterns
    for (const pattern of this.patterns) {
      // Reset lastIndex for global regex
      pattern.regex.lastIndex = 0;
      const before = result;
      result = result.replace(pattern.regex, pattern.replacement);
      if (result !== before) {
        // Count replacements
        const matches = before.match(new RegExp(pattern.regex.source, pattern.regex.flags));
        const matchCount = matches ? matches.length : 1;
        count += matchCount;
        types.push(pattern.name);
      }
    }

    // Apply custom patterns
    for (const custom of this.customPatterns) {
      custom.regex.lastIndex = 0;
      const before = result;
      result = result.replace(custom.regex, custom.replacement);
      if (result !== before) {
        const matches = before.match(new RegExp(custom.regex.source, custom.regex.flags));
        const matchCount = matches ? matches.length : 1;
        count += matchCount;
        types.push(custom.name);
      }
    }

    return {
      text: result,
      count,
      types: [...new Set(types)],
    };
  }

  /**
   * Recursively redact all string values in a JSON object.
   */
  redactObject(obj: unknown): { value: unknown; count: number; types: string[] } {
    if (typeof obj === 'string') {
      const result = this.redact(obj);
      return { value: result.text, count: result.count, types: result.types };
    }

    if (Array.isArray(obj)) {
      let totalCount = 0;
      const allTypes: string[] = [];
      const redacted = obj.map((item) => {
        const r = this.redactObject(item);
        totalCount += r.count;
        allTypes.push(...r.types);
        return r.value;
      });
      return { value: redacted, count: totalCount, types: [...new Set(allTypes)] };
    }

    if (obj !== null && typeof obj === 'object') {
      let totalCount = 0;
      const allTypes: string[] = [];
      const redacted: Record<string, unknown> = {};
      for (const [key, val] of Object.entries(obj as Record<string, unknown>)) {
        // Binary content is base64, not text. Rewriting it corrupts images/audio/resources.
        const record = obj as Record<string, unknown>;
        if ((key === 'blob' && typeof record.uri === 'string' && typeof record.mimeType === 'string') || (key === 'data' && (record.type === 'image' || record.type === 'audio'))) {
          redacted[key] = val;
          continue;
        }
        const r = this.redactObject(val);
        redacted[key] = r.value;
        totalCount += r.count;
        allTypes.push(...r.types);
      }
      return { value: redacted, count: totalCount, types: [...new Set(allTypes)] };
    }

    return { value: obj, count: 0, types: [] };
  }

  updateConfig(config: AgentWallConfig): void {
    this.patterns = this.buildPatterns(config);
    this.customPatterns = this.buildCustomPatterns(config.redaction?.custom);
  }
}
