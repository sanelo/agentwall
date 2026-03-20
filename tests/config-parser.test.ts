import { describe, it, expect } from 'vitest';
import { parseConfig, validateConfig } from '../src/core/policy/parser.js';

describe('Config Parser', () => {
  describe('valid configs', () => {
    it('parses minimal config', () => {
      const yaml = `
version: 1
global:
  default_action: deny
`;
      const config = parseConfig(yaml);
      expect(config.version).toBe(1);
      expect(config.global?.default_action).toBe('deny');
    });

    it('parses full config with all sections', () => {
      const yaml = `
version: 1
global:
  default_action: deny
  log_level: info
  audit: true

agents:
  claude-code:
    match:
      process_name: claude
    trust_level: high
  unknown:
    match: "*"
    trust_level: untrusted

servers:
  email:
    command: mcp-email
    args: ["--host", "mail.example.com"]
    transport: stdio

policies:
  - name: "Email read-only"
    server: email
    rules:
      - action: allow
        tools: ["search_emails", "read_email"]
      - action: deny
        tools: ["send_email"]
        message: "Not allowed"

redaction:
  builtin:
    - pii.email_addresses
    - secrets.api_keys.openai
  custom:
    - name: "Salary"
      pattern: '[$]\\d+'
      replacement: "[SALARY]"
`;
      const config = parseConfig(yaml);
      expect(config.agents?.['claude-code']?.trust_level).toBe('high');
      expect(config.servers?.email?.command).toBe('mcp-email');
      expect(config.policies?.length).toBe(1);
      expect(config.redaction?.builtin).toContain('pii.email_addresses');
      expect(config.redaction?.custom?.length).toBe(1);
    });

    it('applies defaults for missing fields', () => {
      const yaml = `{}`;
      const config = parseConfig(yaml);
      expect(config.version).toBe(1);
      expect(config.global?.default_action).toBe('deny');
      expect(config.policies).toEqual([]);
    });

    it('parses agent list in policy', () => {
      const yaml = `
policies:
  - name: "Multi-agent"
    agent: ["claude-code", "cursor"]
    rules:
      - action: allow
        tools: ["read_file"]
`;
      const config = parseConfig(yaml);
      expect(config.policies?.[0].agent).toEqual(['claude-code', 'cursor']);
    });

    it('parses server with environment variables', () => {
      const yaml = `
servers:
  myserver:
    command: my-mcp-server
    env:
      API_KEY: abc123
      DEBUG: "true"
`;
      const config = parseConfig(yaml);
      expect(config.servers?.myserver?.env?.API_KEY).toBe('abc123');
    });
  });

  describe('validateConfig', () => {
    it('returns valid for correct config', () => {
      const yaml = `
version: 1
global:
  default_action: allow
`;
      const result = validateConfig(yaml);
      expect(result.valid).toBe(true);
      expect(result.errors).toHaveLength(0);
    });

    it('returns errors for invalid default_action', () => {
      const yaml = `
global:
  default_action: maybe
`;
      const result = validateConfig(yaml);
      expect(result.valid).toBe(false);
      expect(result.errors.length).toBeGreaterThan(0);
    });

    it('returns errors for invalid action in rule', () => {
      const yaml = `
policies:
  - name: "Test"
    rules:
      - action: maybe
        tools: ["read_file"]
`;
      const result = validateConfig(yaml);
      expect(result.valid).toBe(false);
    });

    it('returns errors for invalid transport', () => {
      const yaml = `
servers:
  test:
    command: test-server
    transport: websocket
`;
      const result = validateConfig(yaml);
      expect(result.valid).toBe(false);
    });

    it('handles invalid YAML gracefully', () => {
      const yaml = `this: is: not: valid: yaml:`;
      const result = validateConfig(yaml);
      // Either valid or invalid, should not throw
      expect(typeof result.valid).toBe('boolean');
    });
  });
});
