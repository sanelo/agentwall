import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, statSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { parse as parseToml } from 'smol-toml';
import { detectMcpServers, patchMcpConfig } from '../src/cli/mcp-config.js';
import { generateConfig } from '../src/cli/commands/init.js';
import { parseConfig, validateConfig } from '../src/core/policy/parser.js';
import { AgentFingerprint } from '../src/core/identity/fingerprint.js';
import { createUpstreamTransport, expandEnvironment } from '../src/core/proxy/transport.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';

const roots: string[] = [];
function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'agentwall-config-')); roots.push(root);
  const home = join(root, 'home'); const project = join(root, 'project');
  mkdirSync(home); mkdirSync(project);
  const write = (path: string, content: string) => { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, content); };
  return { home, project, write };
}
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });

describe('modern client configuration', () => {
  it('imports same-named servers uniquely, preserves env/cwd, and patches only their source', () => {
    const f = fixture();
    const cursor = join(f.home, '.cursor/mcp.json');
    const claude = join(f.project, '.mcp.json');
    f.write(cursor, JSON.stringify({ unrelated: true, mcpServers: { fs: { command: 'node', args: ['quoted "file"'], env: { TOKEN: 'secret: # value' }, cwd: './workspace' }, untouched: { command: 'other' } } }));
    f.write(claude, JSON.stringify({ mcpServers: { fs: { command: 'another' } } }));
    const servers = detectMcpServers(f.home, f.project).filter((s) => s.name === 'fs');
    expect(new Set(servers.map((s) => s.proxyName)).size).toBe(2);
    const config = parseConfig(generateConfig(servers, 'balanced'));
    const imported = servers.find((s) => s.configPath === cursor)!;
    expect(config.servers?.[imported.proxyName].env).toEqual({ TOKEN: 'secret: # value' });
    expect(config.servers?.[imported.proxyName].args).toEqual(['quoted "file"']);
    expect(config.servers?.[imported.proxyName].cwd).toBe(join(f.project, 'workspace'));
    const backup = patchMcpConfig(cursor, servers, join(f.home, 'agentwall.yaml'));
    expect(existsSync(backup)).toBe(true);
    expect(statSync(backup).mode & 0o777).toBe(0o600);
    const patched = JSON.parse(readFileSync(cursor, 'utf8'));
    expect(patched.unrelated).toBe(true);
    expect(patched.mcpServers.untouched.command).toBe('other');
    expect(patched.mcpServers.fs.args).toContain(imported.proxyName);
    expect(JSON.parse(readFileSync(claude, 'utf8')).mcpServers.fs.command).toBe('another');
    expect(detectMcpServers(f.home, f.project).some((s) => s.configPath === cursor && s.name === 'fs')).toBe(false);
  });
  it('imports Codex TOML and preserves unrelated settings and tool restrictions', () => {
    const f = fixture(); const path = join(f.home, '.codex/config.toml');
    f.write(path, 'model = "custom-model"\n[mcp_servers.remote]\nurl = "https://example.com/mcp"\nbearer_token_env_var = "TOKEN"\nenabled_tools = ["read_file"]\nstartup_timeout_sec = 30\n[mcp_servers.remote.http_headers]\nX-Region = "us"\n');
    const servers = detectMcpServers(f.home, f.project);
    expect(servers[0].definition).toMatchObject({ transport: 'http', bearer_token_env_var: 'TOKEN', headers: { 'X-Region': 'us' } });
    patchMcpConfig(path, servers, join(f.home, 'agentwall.yaml'));
    const doc = parseToml(readFileSync(path, 'utf8')) as any;
    expect(doc.model).toBe('custom-model');
    expect(doc.mcp_servers.remote.enabled_tools).toEqual(['read_file']);
    expect(doc.mcp_servers.remote.startup_timeout_sec).toBe(30);
    expect(doc.mcp_servers.remote.env_vars).toEqual(['TOKEN']);
    expect(doc.mcp_servers.remote.url).toBeUndefined();
    expect(doc.mcp_servers.remote.command).toBe('agentwall');
  });
  it('imports Claude Code local scope without rewriting other project settings', () => {
    const f = fixture(); const path = join(f.home, '.claude.json');
    f.write(path, JSON.stringify({ projects: { [f.project]: { allowedTools: ['read'], mcpServers: { api: { type: 'sse', url: 'https://example.com/sse', headers: { Authorization: 'Bearer ${TOKEN}' } } } }, '/other': { mcpServers: { api: { command: 'other' } } } } }));
    const servers = detectMcpServers(f.home, f.project);
    expect(servers).toHaveLength(1);
    expect(servers[0].definition.transport).toBe('sse');
    patchMcpConfig(path, servers, join(f.home, 'config.yaml'));
    const doc = JSON.parse(readFileSync(path, 'utf8'));
    expect(doc.projects[f.project].allowedTools).toEqual(['read']);
    expect(doc.projects['/other'].mcpServers.api.command).toBe('other');
  });
  it('preserves VS Code comments and servers format; skips interactive and SDK-only entries', () => {
    const f = fixture(); const path = join(f.project, '.vscode/mcp.json');
    f.write(path, '{\n// retain this comment\n"inputs": [], "servers": { "local": { "command": "node", "args": [] }, "interactive": { "url": "https://example.com", "headers": { "token": "${input:token}" } }, "sdk": { "type": "sdk", "command": "sdk" } }\n}');
    const servers = detectMcpServers(f.home, f.project);
    expect(servers.map((s) => s.name)).toEqual(['local']);
    patchMcpConfig(path, servers, join(f.home, 'config.yaml'));
    expect(readFileSync(path, 'utf8')).toContain('// retain this comment');
    expect(readFileSync(path, 'utf8')).not.toContain('mcpServers');
  });
  it('refuses to patch a config that changed after discovery', () => {
    const f = fixture(); const path = join(f.project, '.mcp.json');
    f.write(path, '{"mcpServers":{"test":{"command":"node"}}}');
    const servers = detectMcpServers(f.home, f.project);
    f.write(path, '{"mcpServers":{"test":{"command":"changed"}}}');
    expect(() => patchMcpConfig(path, servers, 'config.yaml')).toThrow('changed since discovery');
  });
  it('imports Copilot local and HTTP aliases while preserving its tool restrictions', () => {
    const f = fixture(); const path = join(f.home, '.copilot/mcp-config.json');
    f.write(path, JSON.stringify({ mcpServers: {
      local: { type: 'local', command: 'node', args: [], tools: ['read_file'], timeout: 45000 },
      remote: { type: 'streamable-http', url: 'https://example.com/mcp', tools: ['*'] },
      oidc: { type: 'http', url: 'https://example.com/oidc', oidc: true },
    } }));
    const servers = detectMcpServers(f.home, f.project);
    expect(servers.map((server) => server.definition.transport)).toEqual(['stdio', 'http']);
    patchMcpConfig(path, servers, join(f.home, 'config.yaml'));
    const doc = JSON.parse(readFileSync(path, 'utf8'));
    expect(doc.mcpServers.local.tools).toEqual(['read_file']);
    expect(doc.mcpServers.local.timeout).toBe(45000);
    expect(doc.mcpServers.remote.type).toBe('stdio');
    expect(doc.mcpServers.oidc.oidc).toBe(true);
  });
  it('resolves each packaged security preset into a valid configuration', () => {
    for (const preset of ['balanced', 'permissive', 'paranoid']) {
      const config = parseConfig(generateConfig([], preset));
      expect(config.global.default_action).toBe(preset === 'permissive' ? 'allow' : 'deny');
      expect(config.redaction?.builtin?.length).toBeGreaterThan(0);
    }
  });
});

describe('transport validation and identity', () => {
  it('validates transport-specific required fields and rejects unimplemented policy conditions', () => {
    for (const servers of [{ x: {} }, { x: { transport: 'http', command: 'node' } }, { x: { transport: 'stdio', url: 'https://example.com' } }, { x: { transport: 'http', url: 'file:///etc/passwd' } }]) {
      expect(validateConfig(JSON.stringify({ servers })).valid).toBe(false);
    }
    expect(validateConfig(JSON.stringify({ policies: [{ name: 'unsafe', rules: [{ action: 'allow', conditions: { sql_patterns: { deny: ['DELETE'] } } }] }] })).valid).toBe(false);
    expect(validateConfig('servers: { remote: { transport: http, url: "https://example.com/mcp" } }').valid).toBe(true);
  });
  it('constructs actual transports and requires environment-backed credentials', () => {
    expect(createUpstreamTransport(parseConfig('servers: { x: { command: node } }').servers!.x)).toBeInstanceOf(StdioClientTransport);
    expect(createUpstreamTransport(parseConfig('servers: { x: { transport: http, url: "https://example.com/mcp" } }').servers!.x)).toBeInstanceOf(StreamableHTTPClientTransport);
    expect(createUpstreamTransport(parseConfig('servers: { x: { transport: sse, url: "https://example.com/sse" } }').servers!.x)).toBeInstanceOf(SSEClientTransport);
    expect(() => createUpstreamTransport(parseConfig('servers: { x: { transport: http, url: "https://example.com/mcp", bearer_token_env_var: AGENTWALL_MISSING_TEST_TOKEN } }').servers!.x)).toThrow('Missing bearer token');
    expect(expandEnvironment('${AGENTWALL_MISSING_TEST_TOKEN:-fallback}')).toBe('fallback');
    expect(() => expandEnvironment('${env:AGENTWALL_MISSING_TEST_TOKEN}')).toThrow('Missing environment');
  });
  it('matches specific agents before wildcard fallbacks', () => {
    const config = parseConfig('agents: { unknown: { match: "*", trust_level: untrusted }, codex: { match: { client_info_name: "codex*" }, trust_level: high } }');
    const identity = new AgentFingerprint(config);
    expect(identity.identify({ name: 'codex-cli' }).name).toBe('codex');
    expect(identity.identify({ name: 'other' }).trustLevel).toBe('untrusted');
  });
});
