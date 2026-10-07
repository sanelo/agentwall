import { describe, it, expect } from 'vitest';
import { RedactionEngine } from '../src/core/redact/engine.js';
import { parseConfig } from '../src/core/policy/parser.js';
import type { AgentWallConfig } from '../src/core/policy/parser.js';

function makeConfig(builtinPatterns: string[], custom?: Array<{ name: string; pattern: string; replacement: string }>): AgentWallConfig {
  return {
    version: 1,
    global: { default_action: 'deny', log_level: 'info', audit: false },
    policies: [],
    redaction: {
      builtin: builtinPatterns,
      custom,
    },
  };
}

describe('RedactionEngine', () => {
  describe('PII patterns', () => {
    it('redacts email addresses', () => {
      const engine = new RedactionEngine(makeConfig(['pii.email_addresses']));
      const result = engine.redact('Contact me at john.doe@example.com for details');
      expect(result.text).toBe('Contact me at [EMAIL] for details');
      expect(result.count).toBe(1);
    });

    it('redacts multiple email addresses', () => {
      const engine = new RedactionEngine(makeConfig(['pii.email_addresses']));
      const result = engine.redact('From: alice@example.com, To: bob@company.org');
      expect(result.text).not.toContain('alice@example.com');
      expect(result.text).not.toContain('bob@company.org');
      expect(result.count).toBe(2);
    });

    it('redacts phone numbers', () => {
      const engine = new RedactionEngine(makeConfig(['pii.phone_numbers']));
      const result = engine.redact('Call me at (555) 123-4567 or 555.987.6543');
      expect(result.text).not.toContain('555');
      expect(result.count).toBeGreaterThan(0);
    });

    it('redacts SSNs', () => {
      const engine = new RedactionEngine(makeConfig(['pii.ssn']));
      const result = engine.redact('SSN: 123-45-6789');
      expect(result.text).toBe('SSN: [SSN]');
      expect(result.count).toBe(1);
    });

    it('redacts credit card numbers', () => {
      const engine = new RedactionEngine(makeConfig(['pii.credit_cards']));
      const result = engine.redact('Card: 4111111111111111');
      expect(result.text).toBe('Card: [CREDIT_CARD]');
      expect(result.count).toBe(1);
    });

    it('redacts IP addresses', () => {
      const engine = new RedactionEngine(makeConfig(['pii.ip_addresses']));
      const result = engine.redact('Server at 192.168.1.100');
      expect(result.text).toBe('Server at [IP_ADDR]');
      expect(result.count).toBe(1);
    });
  });

  describe('Secret patterns', () => {
    it('redacts OpenAI API keys', () => {
      const engine = new RedactionEngine(makeConfig(['secrets.api_keys.openai']));
      const result = engine.redact('Key: sk-abc123def456ghi789jkl012mno345pqr678stu901vwx');
      expect(result.text).toContain('[API_KEY]');
      expect(result.count).toBe(1);
    });

    it('redacts AWS access keys', () => {
      const engine = new RedactionEngine(makeConfig(['secrets.api_keys.aws']));
      const result = engine.redact('AWS key: AKIAIOSFODNN7EXAMPLE');
      expect(result.text).toBe('AWS key: [API_KEY]');
      expect(result.count).toBe(1);
    });

    it('redacts GitHub tokens', () => {
      const engine = new RedactionEngine(makeConfig(['secrets.api_keys.github']));
      const result = engine.redact('Token: ghp_abcdefghijklmnopqrstuvwxyz123456789012');
      expect(result.text).toContain('[TOKEN]');
      expect(result.count).toBe(1);
    });

    it('redacts Slack bot tokens', () => {
      const engine = new RedactionEngine(makeConfig(['secrets.api_keys.slack']));
      // Note: uses a pattern that matches the regex but isn't a real token
      const result = engine.redact('Slack: xoxb-FAKE-TOKEN-NOT-REAL-abcdefghijklmnopqrstuvwxyz');
      expect(result.text).toContain('[TOKEN]');
      expect(result.count).toBe(1);
    });

    it('redacts private keys', () => {
      const engine = new RedactionEngine(makeConfig(['secrets.private_keys']));
      const text = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----';
      const result = engine.redact(text);
      expect(result.text).toBe('[PRIVATE_KEY]');
      expect(result.count).toBe(1);
    });

    it('redacts JWTs', () => {
      const engine = new RedactionEngine(makeConfig(['secrets.jwt']));
      const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
      const result = engine.redact(`Bearer ${jwt}`);
      expect(result.text).toBe('Bearer [JWT]');
      expect(result.count).toBe(1);
    });

    it('redacts connection strings', () => {
      const engine = new RedactionEngine(makeConfig(['secrets.connection_strings']));
      const result = engine.redact('DB: postgresql://admin:secret123@db.example.com/mydb');
      expect(result.text).toContain('[CONN_STRING]');
      expect(result.count).toBe(1);
    });

    it('redacts passwords in key-value format', () => {
      const engine = new RedactionEngine(makeConfig(['secrets.passwords']));
      const result = engine.redact('password: hunter2');
      expect(result.text).toBe('password: [REDACTED]');
      expect(result.count).toBe(1);
    });
  });

  describe('Custom patterns', () => {
    it('applies custom regex pattern', () => {
      const engine = new RedactionEngine(
        makeConfig([], [
          {
            name: 'Project names',
            pattern: 'Project (Falcon|Eagle)',
            replacement: 'Project [REDACTED]',
          },
        ])
      );
      const result = engine.redact('Working on Project Falcon this week');
      expect(result.text).toBe('Working on Project [REDACTED] this week');
      expect(result.count).toBe(1);
    });
  });

  describe('Object redaction', () => {
    it('redacts nested strings in objects', () => {
      const engine = new RedactionEngine(makeConfig(['pii.email_addresses']));
      const obj = {
        user: { email: 'secret@example.com', name: 'Alice' },
        message: 'Reply to secret@example.com',
      };
      const result = engine.redactObject(obj);
      expect(JSON.stringify(result.value)).not.toContain('secret@example.com');
      expect(result.count).toBe(2);
    });

    it('redacts strings in arrays', () => {
      const engine = new RedactionEngine(makeConfig(['pii.email_addresses']));
      const arr = ['Contact a@b.com', 'Or reach c@d.com'];
      const result = engine.redactObject(arr);
      expect(JSON.stringify(result.value)).not.toContain('a@b.com');
      expect(result.count).toBe(2);
    });

    it('leaves non-string values untouched', () => {
      const engine = new RedactionEngine(makeConfig(['pii.email_addresses']));
      const obj = { count: 42, flag: true, nothing: null };
      const result = engine.redactObject(obj);
      expect(result.value).toEqual(obj);
      expect(result.count).toBe(0);
    });
  });

  describe('No patterns configured', () => {
    it('returns text unchanged when no patterns configured', () => {
      const engine = new RedactionEngine(makeConfig([]));
      const text = 'My email is test@example.com';
      const result = engine.redact(text);
      expect(result.text).toBe(text);
      expect(result.count).toBe(0);
    });
  });
});

describe('Modern credential formats', () => {
  it('redacts complete provider tokens, including long keys with separators', () => {
    const engine = new RedactionEngine(parseConfig('redaction: { builtin: ["secrets.*"] }'));
    for (const token of [
      'sk-proj-' + 'a_'.repeat(80),
      'sk-svcacct-' + 'b-'.repeat(80),
      'sk-ant-api03-' + 'c_'.repeat(50),
      'github_pat_' + 'd_'.repeat(40),
      'AIza' + 'e'.repeat(35),
      'ASIA' + 'F'.repeat(16),
    ]) {
      const result = engine.redact(token);
      expect(result.count).toBe(1);
      expect(result.text).toMatch(/^\[(API_KEY|TOKEN)\]$/);
    }
  });
});


describe('Binary redaction boundaries', () => {
  it('scans arbitrary blob fields while preserving MCP resource binary content', () => {
    const engine = new RedactionEngine(parseConfig('redaction: { custom: [{ name: secret, pattern: TOPSECRET, replacement: "[REDACTED]" }] }'));
    const result = engine.redactObject({ structuredContent: { blob: 'TOPSECRET' }, content: [{ type: 'resource', resource: { uri: 'file:///image', mimeType: 'image/png', blob: 'TOPSECRET' } }] });
    expect((result.value as any).structuredContent.blob).toBe('[REDACTED]');
    expect((result.value as any).content[0].resource.blob).toBe('TOPSECRET');
    expect(result.count).toBe(1);
  });
});
