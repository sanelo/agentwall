/**
 * Built-in PII and secret detection patterns.
 */

export interface RedactionPattern {
  id: string;
  category: 'pii' | 'secrets';
  name: string;
  regex: RegExp;
  replacement: string;
}

export const BUILTIN_PATTERNS: RedactionPattern[] = [
  // ─── PII ─────────────────────────────────────────────────────────────────

  {
    id: 'pii.email_addresses',
    category: 'pii',
    name: 'Email Addresses',
    regex: /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/g,
    replacement: '[EMAIL]',
  },
  {
    id: 'pii.phone_numbers',
    category: 'pii',
    name: 'Phone Numbers',
    // US/international formats
    regex:
      /(?:\+?1[-.\s]?)?\(?([0-9]{3})\)?[-.\s]?([0-9]{3})[-.\s]?([0-9]{4})(?:\s*(?:x|ext)\.?\s*[0-9]{1,5})?/g,
    replacement: '[PHONE]',
  },
  {
    id: 'pii.ssn',
    category: 'pii',
    name: 'Social Security Numbers',
    regex: /\b(?!000|666|9\d{2})\d{3}[-\s]?(?!00)\d{2}[-\s]?(?!0000)\d{4}\b/g,
    replacement: '[SSN]',
  },
  {
    id: 'pii.credit_cards',
    category: 'pii',
    name: 'Credit Card Numbers',
    // Visa, MC, Amex, Discover
    regex:
      /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})(?:[-\s]?\d{4})*\b/g,
    replacement: '[CREDIT_CARD]',
  },
  {
    id: 'pii.ip_addresses',
    category: 'pii',
    name: 'IP Addresses',
    regex: /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g,
    replacement: '[IP_ADDR]',
  },

  // ─── Secrets ─────────────────────────────────────────────────────────────

  {
    id: 'secrets.api_keys.openai',
    category: 'secrets',
    name: 'OpenAI API Keys',
    regex: /\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
    replacement: '[API_KEY]',
  },
  {
    id: 'secrets.api_keys.anthropic',
    category: 'secrets',
    name: 'Anthropic API Keys',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
    replacement: '[API_KEY]',
  },
  {
    id: 'secrets.api_keys.google',
    category: 'secrets',
    name: 'Google API Keys',
    regex: /\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g,
    replacement: '[API_KEY]',
  },
  {
    id: 'secrets.api_keys.aws',
    category: 'secrets',
    name: 'AWS Access Keys',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: '[API_KEY]',
  },
  {
    id: 'secrets.api_keys.github',
    category: 'secrets',
    name: 'GitHub Personal Access Tokens',
    regex: /\bghp_[A-Za-z0-9]{20,}\b/g,
    replacement: '[TOKEN]',
  },
  {
    id: 'secrets.api_keys.github_fine_grained',
    category: 'secrets',
    name: 'GitHub Fine-Grained Tokens',
    regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    replacement: '[TOKEN]',
  },
  {
    id: 'secrets.api_keys.github_oauth',
    category: 'secrets',
    name: 'GitHub OAuth Tokens',
    regex: /\bgho_[A-Za-z0-9]{36}\b/g,
    replacement: '[TOKEN]',
  },
  {
    id: 'secrets.api_keys.slack',
    category: 'secrets',
    name: 'Slack Bot Tokens',
    regex: /\bxoxb-[0-9A-Za-z-]{24,}\b/g,
    replacement: '[TOKEN]',
  },
  {
    id: 'secrets.api_keys.slack_user',
    category: 'secrets',
    name: 'Slack User Tokens',
    regex: /\bxoxp-[0-9A-Za-z-]{24,}\b/g,
    replacement: '[TOKEN]',
  },
  {
    id: 'secrets.private_keys',
    category: 'secrets',
    name: 'Private Keys',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g,
    replacement: '[PRIVATE_KEY]',
  },
  {
    id: 'secrets.jwt',
    category: 'secrets',
    name: 'JSON Web Tokens',
    regex: /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
    replacement: '[JWT]',
  },
  {
    id: 'secrets.connection_strings',
    category: 'secrets',
    name: 'Connection Strings',
    // postgres, mysql, mongodb, redis etc with credentials
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb|redis):\/\/[^:@\s]+:[^@\s]+@[^\s"')]+/gi,
    replacement: '[CONN_STRING]',
  },
  {
    id: 'secrets.passwords',
    category: 'secrets',
    name: 'Passwords in Key-Value Pairs',
    regex: /(?:password|passwd|pwd|secret|token)\s*[:=]\s*["']?([^\s"',;\n]{4,})["']?/gi,
    replacement: 'password: [REDACTED]',
  },
];

/**
 * Get patterns by IDs or wildcard (e.g., "pii.*", "secrets.*")
 */
export function resolvePatterns(ids: string[]): RedactionPattern[] {
  const result: RedactionPattern[] = [];
  for (const id of ids) {
    if (id.endsWith('.*')) {
      const prefix = id.slice(0, -2);
      result.push(...BUILTIN_PATTERNS.filter((p) => p.id.startsWith(prefix + '.')));
    } else if (id === 'pii.*') {
      result.push(...BUILTIN_PATTERNS.filter((p) => p.category === 'pii'));
    } else if (id === 'secrets.*') {
      result.push(...BUILTIN_PATTERNS.filter((p) => p.category === 'secrets'));
    } else {
      const found = BUILTIN_PATTERNS.find((p) => p.id === id);
      if (found) result.push(found);
    }
  }
  // Deduplicate by id
  return [...new Map(result.map((p) => [p.id, p])).values()];
}
