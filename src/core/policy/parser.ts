import { readFileSync, existsSync } from 'fs';
import { homedir } from 'os';
import { join } from 'path';
import * as YAML from 'yaml';
import { z } from 'zod';
import { resolvePatterns } from '../redact/patterns.js';

// ─── Schema ───────────────────────────────────────────────────────────────────

const RuleSchema = z.object({
  action: z.enum(['allow', 'deny']),
  tools: z.array(z.string()).optional(),
  tool_patterns: z.array(z.string()).optional(),
  message: z.string().optional(),
  conditions: z
    .object({
      rate_limit: z.string().optional(),
      path_patterns: z
        .object({
          allow: z.array(z.string()).optional(),
          deny: z.array(z.string()).optional(),
        })
        .optional(),
      sql_patterns: z
        .object({
          deny: z.array(z.string()).optional(),
        })
        .optional(),
    })
    .optional()
    .refine((value) => value === undefined, 'Policy conditions are not implemented; use explicit tool allowlists'),
}).strict();

const PolicySchema = z.object({
  name: z.string(),
  server: z.string().optional(),
  agent: z.union([z.string(), z.array(z.string())]).optional(),
  rules: z.array(RuleSchema),
});

const ServerSchema = z.object({
  command: z.string().min(1).optional(),
  args: z.array(z.string()).optional(),
  transport: z.enum(['stdio', 'sse', 'http']).optional().default('stdio'),
  env: z.record(z.string()).optional(),
  cwd: z.string().optional(),
  url: z.string().url().optional(),
  headers: z.record(z.string()).optional(),
  env_headers: z.record(z.string()).optional(),
  bearer_token_env_var: z.string().optional(),
}).strict().superRefine((server, ctx) => {
  const local = server.transport === 'stdio';
  if (local && !server.command) ctx.addIssue({ code: 'custom', message: 'stdio requires command', path: ['command'] });
  if (!local && !server.url) ctx.addIssue({ code: 'custom', message: 'http/sse requires url', path: ['url'] });
  if (server.url && !/^https?:\/\//.test(server.url)) ctx.addIssue({ code: 'custom', message: 'Only http/https URLs are supported', path: ['url'] });
  if (local && (server.url || server.headers || server.env_headers || server.bearer_token_env_var)) ctx.addIssue({ code: 'custom', message: 'Remote options require http/sse transport' });
  if (!local && (server.command || server.args || server.cwd || server.env)) ctx.addIssue({ code: 'custom', message: 'Process options require stdio transport' });
});

const AgentMatchSchema = z.object({
  process_name: z.string().optional(),
  client_info_name: z.string().optional(),
});

const AgentSchema = z.object({
  match: z.union([AgentMatchSchema, z.literal('*')]).optional(),
  trust_level: z.enum(['high', 'medium', 'low', 'untrusted']).optional().default('medium'),
});

const CustomPatternSchema = z.object({
  name: z.string(),
  pattern: z.string().refine((pattern) => { try { new RegExp(pattern, 'g'); return true; } catch { return false; } }, 'Invalid regular expression'),
  replacement: z.string(),
});

const RedactionSchema = z.object({
  builtin: z.array(z.string().refine((id) => id === '*' || resolvePatterns([id]).length > 0, 'Unknown redaction pattern')).optional(),
  custom: z.array(CustomPatternSchema).optional(),
  overrides: z.record(z.any()).optional().refine((value) => value === undefined, 'Redaction overrides are not implemented'),
});

const GlobalSchema = z.object({
  default_action: z.enum(['allow', 'deny']).optional().default('deny'),
  log_level: z.enum(['debug', 'info', 'warn', 'error']).optional().default('info'),
  audit: z.boolean().optional().default(true),
  audit_path: z.string().optional(),
  request_timeout_ms: z.number().int().positive().optional().default(120000),
});

export const ConfigSchema = z.object({
  version: z.number().optional().default(1),
  global: GlobalSchema.optional().default({}),
  agents: z.record(AgentSchema).optional(),
  servers: z.record(ServerSchema).optional(),
  policies: z.array(PolicySchema).optional().default([]),
  redaction: RedactionSchema.optional(),
});

export type Rule = z.infer<typeof RuleSchema>;
export type Policy = z.infer<typeof PolicySchema>;
export type Server = z.infer<typeof ServerSchema>;
export type Agent = z.infer<typeof AgentSchema>;
export type AgentWallConfig = z.infer<typeof ConfigSchema>;
export type CustomPattern = z.infer<typeof CustomPatternSchema>;

// ─── Parser ───────────────────────────────────────────────────────────────────

export function getDefaultConfigPath(): string {
  const xdgConfig = process.env.XDG_CONFIG_HOME;
  const base = xdgConfig || join(homedir(), '.agentwall');
  return join(base, 'config.yaml');
}

export function parseConfig(yamlContent: string): AgentWallConfig {
  const raw = YAML.parse(yamlContent);
  return ConfigSchema.parse(raw);
}

export function loadConfig(configPath?: string): AgentWallConfig {
  const path = configPath || getDefaultConfigPath();

  if (!existsSync(path)) {
    throw new Error(`Config file not found: ${path}\nRun \`agentwall init\` to create one.`);
  }

  const content = readFileSync(path, 'utf-8');
  try {
    return parseConfig(content);
  } catch (err) {
    if (err instanceof z.ZodError) {
      const messages = err.errors.map((e) => `  - ${e.path.join('.')}: ${e.message}`).join('\n');
      throw new Error(`Invalid config at ${path}:\n${messages}`);
    }
    throw err;
  }
}

export function validateConfig(yamlContent: string): { valid: boolean; errors: string[] } {
  try {
    const raw = YAML.parse(yamlContent);
    ConfigSchema.parse(raw);
    return { valid: true, errors: [] };
  } catch (err) {
    if (err instanceof z.ZodError) {
      const errors = err.errors.map((e) => `${e.path.join('.')}: ${e.message}`);
      return { valid: false, errors };
    }
    return { valid: false, errors: [(err as Error).message] };
  }
}
