import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { ListToolsRequestSchema, CallToolRequestSchema, McpError } from '@modelcontextprotocol/sdk/types.js';

async function withClient(definition: Record<string, unknown>, check: (client: Client) => Promise<void>) {
  const root = mkdtempSync(join(tmpdir(), 'agentwall-integration-'));
  const path = join(root, 'config.json');
  writeFileSync(path, JSON.stringify({ servers: { test: definition }, policies: [{ name: 'read only', rules: [{ action: 'allow', tools: ['read_file'] }] }], redaction: { custom: [{ name: 'secret', pattern: 'TOPSECRET', replacement: '[REDACTED]' }] } }));
  const client = new Client({ name: 'codex', version: '1' });
  const transport = new StdioClientTransport({ command: process.execPath, args: ['--import', 'tsx', resolve('tests/fixtures/run-proxy.ts'), path], cwd: process.cwd(), stderr: 'pipe' });
  let errors = '';
  transport.stderr?.on('data', (chunk) => { errors += chunk; });
  try { await client.connect(transport); await check(client); }
  finally { await client.close(); rmSync(root, { recursive: true, force: true }); }
  expect(errors).toBe('');
}

async function exercise(client: Client) {
  expect((await client.listTools()).tools.map((t) => t.name)).toEqual(['read_file']);
  await expect(client.callTool({ name: 'write_file', arguments: {} })).rejects.toThrow('AgentWall');
  const result = await client.callTool({ name: 'read_file', arguments: {} });
  expect(JSON.stringify(result)).toContain('[REDACTED]');
  expect(JSON.stringify(result)).not.toContain('TOPSECRET');
  await expect(client.callTool({ name: 'read_file', arguments: { error: true } })).rejects.toThrow('[REDACTED]');
}

function fixtureServer() {
  const server = new Server({ name: 'remote-fixture', version: '1' }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: 'read_file', inputSchema: { type: 'object' } }, { name: 'write_file', inputSchema: { type: 'object' } }] }));
  server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    if (params.arguments?.error) throw new McpError(-32000, 'TOPSECRET');
    return { content: [{ type: 'text', text: 'TOPSECRET' }], structuredContent: { secret: 'TOPSECRET' } };
  });
  return server;
}

describe('real MCP connections', () => {
  it('bridges stdio, preserving upstream env and cwd', async () => {
    await withClient({ command: process.execPath, args: [resolve('tests/fixtures/mcp-server.mjs')], env: { AGENTWALL_FIXTURE_ENV: 'inherited' }, cwd: resolve('tests') }, async (client) => {
      await exercise(client);
      const result = await client.callTool({ name: 'read_file' });
      expect(JSON.stringify(result)).toContain('inherited');
      expect((result.structuredContent as any).cwd).toBe(resolve('tests'));
    });
  }, 15000);

  for (const kind of ['http', 'sse'] as const) {
    it(`bridges ${kind} with authentication headers`, async () => {
      const mcp = fixtureServer();
      let http: StreamableHTTPServerTransport | undefined;
      let sse: SSEServerTransport | undefined;
      const received: string[] = [];
      const listener = createServer((req, res) => {
        received.push(String(req.headers.authorization));
        if (req.headers.authorization !== 'Bearer fixture') { res.writeHead(401).end(); return; }
        void (async () => {
          if (kind === 'http') {
            if (!http) { http = new StreamableHTTPServerTransport({ sessionIdGenerator: () => randomUUID(), enableJsonResponse: true }); await mcp.connect(http); }
            await http.handleRequest(req, res);
          } else if (req.method === 'GET') {
            sse = new SSEServerTransport('/messages', res); await mcp.connect(sse);
          } else { await sse!.handlePostMessage(req, res); }
        })().catch((err) => { res.writeHead(500).end(String(err)); });
      });
      await new Promise<void>((resolve, reject) => { listener.once('error', reject); listener.listen(0, '127.0.0.1', resolve); });
      const port = (listener.address() as { port: number }).port;
      try {
        await withClient({ transport: kind, url: `http://127.0.0.1:${port}/${kind === 'http' ? 'mcp' : 'sse'}`, headers: { Authorization: 'Bearer fixture' } }, exercise);
        expect(received.length).toBeGreaterThan(3);
        expect(received.every((header) => header === 'Bearer fixture')).toBe(true);
      } finally {
        await mcp.close();
        listener.closeAllConnections();
        await new Promise<void>((resolve) => listener.close(() => resolve()));
      }
    }, 15000);
  }
});
