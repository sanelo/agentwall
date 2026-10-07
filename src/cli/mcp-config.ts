import { existsSync, readFileSync, writeFileSync, copyFileSync, statSync, chmodSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve, basename, dirname } from 'node:path';
import { createHash } from 'node:crypto';
import { parse as parseToml, stringify as stringifyToml } from 'smol-toml';
import { parse as parseJson, modify, applyEdits, type ParseError } from 'jsonc-parser';
import { ConfigSchema, type Server } from '../core/policy/parser.js';

type Document = Record<string, any>;
export interface McpServer {
  name: string;
  proxyName: string;
  definition: Server;
  source: string;
  configPath: string;
  containerPath: string[];
  original: string;
  format: 'json' | 'toml';
}

function parseDocument(text: string, format: 'json' | 'toml'): Document {
  if (format === 'toml') return parseToml(text);
  const errors: ParseError[] = [];
  const doc = parseJson(text, errors, { allowTrailingComma: true });
  if (errors.length || !doc || typeof doc !== 'object' || Array.isArray(doc)) throw new Error('Invalid MCP configuration');
  return doc;
}

function atPath(doc: Document, path: string[]): Document | undefined {
  let value = doc;
  for (const key of path) { if (!value || typeof value !== 'object') return; value = value[key]; }
  return value;
}

function normalize(def: Document, baseDir: string): Server | undefined {
  if (typeof def.command === 'string' && /(^|[/\\])agentwall(?:\.cmd|\.exe)?$/.test(def.command)) return;
  if (Array.isArray(def.args) && def.args.some((arg) => typeof arg === 'string' && /^(?:agentwall(?:@.*)?|.*agentwall[/\\]dist[/\\]cli[/\\]index\.js)$/.test(arg))) return;
  if (def.disabled === true || def.enabled === false) return;
  if (def.type && !['local', 'stdio', 'http', 'streamable-http', 'sse'].includes(def.type)) return;
  // Client-specific credential providers, interactive inputs, and OAuth require manual migration.
  if (def.oauth || def.oauthClientId || def.auth || def.headersHelper || def.oidc || def.envFile || def.sandbox) return;
  const transport = def.url ? (def.type === 'sse' ? 'sse' : 'http') : 'stdio';
  const data = transport === 'stdio'
    ? { transport, command: def.command, args: def.args, env: def.env, cwd: def.cwd ? resolve(baseDir, def.cwd) : baseDir }
    : { transport, url: def.url, headers: def.http_headers ?? def.headers, env_headers: def.env_http_headers, bearer_token_env_var: def.bearer_token_env_var };
  if (/\$\{input:|\$\{workspaceFolder|\$\{[^}]*PLUGIN_ROOT/.test(JSON.stringify(data))) return;
  const parsed = ConfigSchema.safeParse({ servers: { entry: data } });
  return parsed.success ? parsed.data.servers?.entry : undefined;
}

/** Reads only known MCP sections, never unrelated agent configuration. */
export function detectMcpServers(home = homedir(), project = process.cwd(), warn: (message: string) => void = () => {}): McpServer[] {
  const locations: Array<{ path: string; source: string; format: 'json' | 'toml'; sections: string[][]; base: string }> = [
    { path: join(home, '.claude.json'), source: 'Claude Code', format: 'json', sections: [['mcpServers'], ['projects', project, 'mcpServers']], base: project },
    { path: join(project, '.mcp.json'), source: 'Portable project MCP', format: 'json', sections: [['mcpServers']], base: project },
    { path: join(home, '.cursor', 'mcp.json'), source: 'Cursor', format: 'json', sections: [['mcpServers']], base: project },
    { path: join(project, '.cursor', 'mcp.json'), source: 'Cursor project', format: 'json', sections: [['mcpServers']], base: project },
    { path: join(home, '.codex', 'config.toml'), source: 'Codex', format: 'toml', sections: [['mcp_servers']], base: project },
    { path: join(project, '.codex', 'config.toml'), source: 'Codex project', format: 'toml', sections: [['mcp_servers']], base: project },
    { path: join(home, '.copilot', 'mcp-config.json'), source: 'Copilot', format: 'json', sections: [['mcpServers']], base: project },
    { path: join(project, '.github', 'mcp.json'), source: 'Copilot project', format: 'json', sections: [['mcpServers']], base: project },
    { path: join(project, '.vscode', 'mcp.json'), source: 'VS Code', format: 'json', sections: [['servers']], base: project },
    { path: process.platform === 'win32' ? join(process.env.APPDATA ?? join(home, 'AppData', 'Roaming'), 'Claude', 'claude_desktop_config.json') : process.platform === 'darwin' ? join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json') : join(home, '.config', 'Claude', 'claude_desktop_config.json'), source: 'Claude Desktop', format: 'json', sections: [['mcpServers']], base: project },
    { path: join(home, '.config', 'mcp', 'config.json'), source: 'Generic MCP', format: 'json', sections: [['mcpServers'], ['servers']], base: project },
  ];
  const servers: McpServer[] = [];
  for (const loc of locations) {
    if (!existsSync(loc.path)) continue;
    try {
      const original = readFileSync(loc.path, 'utf8');
      const doc = parseDocument(original, loc.format);
      for (const containerPath of loc.sections) {
        for (const [name, def] of Object.entries(atPath(doc, containerPath) ?? {})) {
          if (!def || typeof def !== 'object' || Array.isArray(def)) continue;
          const definition = normalize(def as Document, loc.base);
          if (!definition) { warn(`Skipped ${loc.source}: ${name} (already protected, disabled, or requires manual configuration)`); continue; }
          const hash = createHash('sha256').update(JSON.stringify([loc.path, containerPath, name])).digest('hex').slice(0, 12);
          servers.push({ name, proxyName: `${name}-${hash}`, definition, source: loc.source, configPath: loc.path, containerPath, original, format: loc.format });
        }
      }
    } catch { warn(`Could not parse ${loc.source}: ${loc.path}`); }
  }
  return servers;
}

/** Patches only entries imported from this file. Returns the private backup path. */
export function patchMcpConfig(configPath: string, servers: McpServer[], agentWallConfigPath: string): string {
  const selected = servers.filter((server) => server.configPath === configPath);
  if (!selected.length) throw new Error('No selected entries belong to this file');
  const text = readFileSync(configPath, 'utf8');
  if (selected.some((server) => server.original !== text)) throw new Error('Configuration changed since discovery; rerun setup');
  const format = selected[0].format;
  const doc = parseDocument(text, format);
  let output = text;
  const transportKeys = ['command', 'args', 'env', 'cwd', 'type', 'url', 'headers', 'http_headers', 'env_http_headers', 'bearer_token_env_var'];
  for (const server of selected) {
    const section = atPath(doc, server.containerPath);
    if (!section?.[server.name]) throw new Error(`Missing original server ${server.name}`);
    const replacement = { ...section[server.name] };
    for (const key of transportKeys) delete replacement[key];
    Object.assign(replacement, { command: 'agentwall', args: ['proxy', '--server', server.proxyName, '--config', resolve(agentWallConfigPath)] });
    if (format === 'json') replacement.type = 'stdio';
    if (format === 'toml') {
      const credentials = [server.definition.bearer_token_env_var, ...Object.values(server.definition.env_headers ?? {})].filter(Boolean);
      if (credentials.length) replacement.env_vars = [...new Set([...(replacement.env_vars ?? []), ...credentials])];
    }
    section[server.name] = replacement;
    if (format === 'json') output = applyEdits(output, modify(output, [...server.containerPath, server.name], replacement, { formattingOptions: { insertSpaces: true, tabSize: 2 } }));
  }
  if (format === 'toml') output = stringifyToml(doc);
  const backup = join(dirname(configPath), `${basename(configPath)}.agentwall-${Date.now()}.bak`);
  copyFileSync(configPath, backup, 1); // exclusive, no accidental backup overwrite
  const mode = statSync(configPath).mode & 0o777;
  // Backup may contain credentials, independently of the original file's mode.
  chmodSync(backup, 0o600);
  writeFileSync(configPath, output, { mode });
  return backup;
}
