import { describe, it, expect, beforeEach } from 'vitest';
import { PolicyEngine } from '../src/core/policy/engine.js';
import type { AgentWallConfig } from '../src/core/policy/parser.js';

const baseConfig: AgentWallConfig = {
  version: 1,
  global: { default_action: 'deny', log_level: 'info', audit: false },
  servers: {
    email: { command: 'mcp-email', transport: 'stdio' },
    filesystem: { command: 'mcp-fs', transport: 'stdio' },
  },
  policies: [
    {
      name: 'Email read-only',
      server: 'email',
      rules: [
        { action: 'allow', tools: ['search_emails', 'read_email', 'list_folders'] },
        { action: 'deny', tools: ['send_email', 'delete_email'] },
      ],
    },
    {
      name: 'Filesystem patterns',
      server: 'filesystem',
      rules: [
        { action: 'allow', tool_patterns: ['read_*', 'list_*'] },
        { action: 'deny', tool_patterns: ['*'] },
      ],
    },
    {
      name: 'Agent-specific policy',
      server: 'email',
      agent: 'claude-code',
      rules: [
        { action: 'allow', tools: ['send_email'] },
      ],
    },
  ],
};

describe('PolicyEngine', () => {
  let engine: PolicyEngine;

  beforeEach(() => {
    engine = new PolicyEngine(baseConfig);
  });

  describe('basic allow/deny', () => {
    it('allows whitelisted email tools', () => {
      const result = engine.evaluate({
        agentName: 'cursor',
        serverName: 'email',
        toolName: 'search_emails',
        method: 'tools/call',
      });
      expect(result.action).toBe('allow');
    });

    it('denies blocked email tools', () => {
      const result = engine.evaluate({
        agentName: 'cursor',
        serverName: 'email',
        toolName: 'send_email',
        method: 'tools/call',
      });
      expect(result.action).toBe('deny');
    });

    it('uses default action when no policy matches', () => {
      const result = engine.evaluate({
        agentName: 'cursor',
        serverName: 'email',
        toolName: 'unknown_tool',
        method: 'tools/call',
      });
      expect(result.action).toBe('deny'); // default_action
    });
  });

  describe('glob pattern matching', () => {
    it('matches read_* pattern', () => {
      const result = engine.evaluate({
        agentName: 'cursor',
        serverName: 'filesystem',
        toolName: 'read_file',
        method: 'tools/call',
      });
      expect(result.action).toBe('allow');
    });

    it('matches list_* pattern', () => {
      const result = engine.evaluate({
        agentName: 'cursor',
        serverName: 'filesystem',
        toolName: 'list_directory',
        method: 'tools/call',
      });
      expect(result.action).toBe('allow');
    });

    it('denies non-matching tools via catch-all *', () => {
      const result = engine.evaluate({
        agentName: 'cursor',
        serverName: 'filesystem',
        toolName: 'write_file',
        method: 'tools/call',
      });
      expect(result.action).toBe('deny');
    });
  });

  describe('agent-specific policies', () => {
    it('allows claude-code to send email (agent-specific rule)', () => {
      const result = engine.evaluate({
        agentName: 'claude-code',
        serverName: 'email',
        toolName: 'send_email',
        method: 'tools/call',
      });
      // claude-code has agent-specific allow for send_email (more specific wins)
      expect(result.action).toBe('allow');
    });

    it('denies cursor from sending email (no agent-specific rule)', () => {
      const result = engine.evaluate({
        agentName: 'cursor',
        serverName: 'email',
        toolName: 'send_email',
        method: 'tools/call',
      });
      expect(result.action).toBe('deny');
    });
  });

  describe('default actions', () => {
    it('uses allow default when configured', () => {
      const config: AgentWallConfig = {
        ...baseConfig,
        global: { ...baseConfig.global!, default_action: 'allow' },
        policies: [],
      };
      const permissiveEngine = new PolicyEngine(config);
      const result = permissiveEngine.evaluate({
        agentName: 'any',
        serverName: 'email',
        toolName: 'anything',
        method: 'tools/call',
      });
      expect(result.action).toBe('allow');
    });

    it('uses deny default when configured', () => {
      const config: AgentWallConfig = {
        ...baseConfig,
        global: { ...baseConfig.global!, default_action: 'deny' },
        policies: [],
      };
      const strictEngine = new PolicyEngine(config);
      const result = strictEngine.evaluate({
        agentName: 'any',
        serverName: 'email',
        toolName: 'anything',
        method: 'tools/call',
      });
      expect(result.action).toBe('deny');
    });
  });

  describe('policy includes reason', () => {
    it('includes policy name in decision', () => {
      const result = engine.evaluate({
        agentName: 'cursor',
        serverName: 'email',
        toolName: 'search_emails',
        method: 'tools/call',
      });
      expect(result.reason).toContain('Email read-only');
    });

    it('includes custom message when set', () => {
      const configWithMessage: AgentWallConfig = {
        ...baseConfig,
        policies: [
          {
            name: 'Test',
            server: 'email',
            rules: [
              {
                action: 'deny',
                tools: ['send_email'],
                message: 'Not allowed to send emails',
              },
            ],
          },
        ],
      };
      const eng = new PolicyEngine(configWithMessage);
      const result = eng.evaluate({
        agentName: 'cursor',
        serverName: 'email',
        toolName: 'send_email',
        method: 'tools/call',
      });
      expect(result.reason).toBe('Not allowed to send emails');
    });
  });

  describe('updateConfig', () => {
    it('respects updated config', () => {
      const newConfig: AgentWallConfig = {
        ...baseConfig,
        global: { ...baseConfig.global!, default_action: 'allow' },
        policies: [],
      };
      engine.updateConfig(newConfig);
      const result = engine.evaluate({
        agentName: 'any',
        serverName: 'email',
        toolName: 'anything',
        method: 'tools/call',
      });
      expect(result.action).toBe('allow');
    });
  });
});
