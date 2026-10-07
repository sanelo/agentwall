import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { Server } from '../policy/parser.js';

export function expandEnvironment(value: string): string {
  return value.replace(/\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}/g, (_match, name: string, fallback?: string) => {
    const resolved = process.env[name] ?? fallback;
    if (resolved === undefined) throw new Error(`Missing environment variable: ${name}`);
    return resolved;
  });
}

export function createUpstreamTransport(definition: Server): Transport {
  const server: Server = JSON.parse(JSON.stringify(definition), (_key, value) => typeof value === 'string' ? expandEnvironment(value) : value);
  if (server.transport === 'stdio') {
    const env = Object.fromEntries(Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined));
    return new StdioClientTransport({ command: server.command!, args: server.args, cwd: server.cwd, env: { ...env, ...server.env }, stderr: 'inherit' });
  }
  const headers = { ...server.headers };
  for (const [header, variable] of Object.entries(server.env_headers ?? {})) {
    const value = process.env[variable];
    if (!value) throw new Error(`Missing environment variable for upstream header: ${variable}`);
    headers[header] = value;
  }
  if (server.bearer_token_env_var) {
    const token = process.env[server.bearer_token_env_var];
    if (!token) throw new Error(`Missing bearer token environment variable: ${server.bearer_token_env_var}`);
    headers.Authorization = `Bearer ${token}`;
  }
  const options = { requestInit: { headers } };
  return server.transport === 'sse'
    ? new SSEClientTransport(new URL(server.url!), options)
    : new StreamableHTTPClientTransport(new URL(server.url!), options);
}
