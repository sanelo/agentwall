import { describe, it, expect, vi } from 'vitest';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { JSONRPCMessage } from '@modelcontextprotocol/sdk/types.js';
import { McpStdioProxy } from '../src/core/proxy/mcp-stdio.js';
import { ConfigSchema } from '../src/core/policy/parser.js';
import { AuditLogger } from '../src/core/audit/logger.js';

class MemoryTransport implements Transport {
  sent: JSONRPCMessage[] = [];
  onmessage?: Transport['onmessage'];
  onclose?: () => void;
  closed = false;
  version?: string;
  async start() {}
  async send(message: JSONRPCMessage) { this.sent.push(structuredClone(message)); }
  async close() { this.closed = true; this.onclose?.(); }
  setProtocolVersion(version: string) { this.version = version; }
  receive(message: JSONRPCMessage) { this.onmessage?.(message); }
}
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
async function setup(extra: Record<string, unknown> = {}) {
  const config = ConfigSchema.parse({ servers: { test: { command: 'unused' } }, policies: [{ name: 'reads', rules: [{ action: 'allow', tools: ['read_file', 'resource:file:///safe', 'prompt:review'] }] }], redaction: { custom: [{ name: 'secret', pattern: 'TOPSECRET', replacement: '[REDACTED]' }] }, ...extra });
  const agent = new MemoryTransport();
  const upstream = new MemoryTransport();
  const logger = new AuditLogger(undefined, false);
  const log = vi.spyOn(logger, 'log');
  const proxy = new McpStdioProxy({ serverName: 'test', config, logger, agentTransport: agent, upstreamTransport: upstream });
  await proxy.start();
  agent.receive({ jsonrpc: '2.0', id: 0, method: 'initialize', params: { clientInfo: { name: 'codex', version: '1' }, capabilities: { tasks: {}, roots: {} } } });
  await tick();
  upstream.receive({ jsonrpc: '2.0', id: 0, result: { protocolVersion: '2025-11-25', capabilities: { tools: {}, tasks: {} }, serverInfo: { name: 'test', version: '1' } } });
  await tick();
  return { proxy, agent, upstream, log, config };
}

describe('MCP security bridge', () => {
  it('preserves initialization and removes unsupported task capabilities in both directions', async () => {
    const s = await setup();
    expect((s.upstream.sent[0] as any).params.capabilities).toEqual({ roots: {} });
    expect((s.agent.sent[0] as any).result.capabilities).toEqual({ tools: {} });
    expect(s.upstream.version).toBe('2025-11-25');
    await s.proxy.stop();
  });
  it('denies writes and unknown execution methods before forwarding', async () => {
    const s = await setup();
    for (const method of ['tools/call', 'tasks/result', 'vendor/execute']) {
      s.agent.receive({ jsonrpc: '2.0', id: method, method, params: { name: 'write_file' } });
      await tick();
      expect((s.agent.sent.at(-1) as any).error).toBeDefined();
    }
    expect(s.upstream.sent).toHaveLength(1);
    expect(s.log.mock.calls.filter(([event]) => event.action === 'deny')).toHaveLength(3);
    await s.proxy.stop();
  });
  it('rejects task augmentation even with an allowed tool and permissive default', async () => {
    const s = await setup({ global: { default_action: 'allow' } });
    s.agent.receive({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'read_file', task: { ttl: 5000 } } });
    await tick();
    expect(s.upstream.sent).toHaveLength(1);
    expect((s.agent.sent.at(-1) as any).error.code).toBe(-32601);
    await s.proxy.stop();
  });
  it('redacts nested structured results without changing IDs or binary content', async () => {
    const s = await setup();
    s.agent.receive({ jsonrpc: '2.0', id: 'TOPSECRET', method: 'tools/call', params: { name: 'read_file', _meta: { progressToken: 12 } } });
    await tick();
    s.upstream.receive({ jsonrpc: '2.0', id: 'TOPSECRET', result: { structuredContent: { nested: ['TOPSECRET'] }, content: [{ type: 'image', data: 'TOPSECRET', mimeType: 'image/png' }, { type: 'text', text: 'TOPSECRET' }] } });
    await tick();
    const response = s.agent.sent.at(-1) as any;
    expect(response.id).toBe('TOPSECRET');
    expect(response.result.structuredContent.nested).toEqual(['[REDACTED]']);
    expect(response.result.content[0].data).toBe('TOPSECRET');
    expect(response.result.content[1].text).toBe('[REDACTED]');
    expect(s.log.mock.calls.at(-1)?.[0].redaction_count).toBe(2);
    await s.proxy.stop();
  });
  it('redacts and audits error responses', async () => {
    const s = await setup();
    s.agent.receive({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'read_file' } });
    await tick();
    s.upstream.receive({ jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'TOPSECRET', data: { secret: 'TOPSECRET' } } });
    await tick();
    expect((s.agent.sent.at(-1) as any).error).toEqual({ code: -32000, message: '[REDACTED]', data: { secret: '[REDACTED]' } });
    expect(s.log.mock.calls.at(-1)?.[0].action).toBe('redact');
    await s.proxy.stop();
  });
  it('filters denied and task-only tools from discovery', async () => {
    const s = await setup();
    s.agent.receive({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    await tick();
    s.upstream.receive({ jsonrpc: '2.0', id: 1, result: { tools: [{ name: 'write_file' }, { name: 'read_file', execution: { taskSupport: 'required' } }, { name: 'read_file', execution: { taskSupport: 'optional' }, annotations: { readOnlyHint: true } }] } });
    await tick();
    expect((s.agent.sent.at(-1) as any).result.tools).toEqual([{ name: 'read_file', execution: { taskSupport: 'forbidden' }, annotations: { readOnlyHint: true } }]);
    await s.proxy.stop();
  });
  it('preserves opaque pagination cursors while redacting list descriptions', async () => {
    const s = await setup();
    s.agent.receive({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { cursor: 'TOPSECRET' } });
    await tick();
    expect((s.upstream.sent.at(-1) as any).params.cursor).toBe('TOPSECRET');
    s.upstream.receive({ jsonrpc: '2.0', id: 1, result: { nextCursor: 'TOPSECRET', tools: [{ name: 'read_file', description: 'TOPSECRET' }] } });
    await tick();
    const result = (s.agent.sent.at(-1) as any).result;
    expect(result.nextCursor).toBe('TOPSECRET');
    expect(result.tools[0].description).toBe('[REDACTED]');
    expect(s.log.mock.calls.at(-1)?.[0].redaction_count).toBe(1);
    await s.proxy.stop();
  });
  it('protects prompt and resource operations', async () => {
    const s = await setup();
    s.agent.receive({ jsonrpc: '2.0', id: 1, method: 'prompts/get', params: { name: 'review' } });
    s.agent.receive({ jsonrpc: '2.0', id: 2, method: 'resources/read', params: { uri: 'file:///safe' } });
    s.agent.receive({ jsonrpc: '2.0', id: 3, method: 'resources/subscribe', params: { uri: 'file:///private' } });
    await tick();
    expect(s.upstream.sent).toHaveLength(3);
    expect((s.agent.sent.at(-1) as any).id).toBe(3);
    await s.proxy.stop();
  });
  it('passes server requests and client replies with the same ID', async () => {
    const s = await setup();
    s.upstream.receive({ jsonrpc: '2.0', id: 'server-1', method: 'sampling/createMessage', params: { messages: [{ role: 'user', content: { type: 'text', text: 'TOPSECRET' } }] } });
    await tick();
    expect((s.agent.sent.at(-1) as any).params.messages[0].content.text).toBe('[REDACTED]');
    s.agent.receive({ jsonrpc: '2.0', id: 'server-1', result: { model: 'model', content: { type: 'text', text: 'ok' } } });
    await tick();
    expect((s.upstream.sent.at(-1) as any).id).toBe('server-1');
    await s.proxy.stop();
  });
  it('never forwards execution notifications', async () => {
    const s = await setup();
    s.agent.receive({ jsonrpc: '2.0', method: 'tools/call', params: { name: 'write_file' } });
    await tick();
    expect(s.upstream.sent).toHaveLength(1);
    await s.proxy.stop();
  });
  it('times out requests, cancels upstream work, and drops late responses', async () => {
    const s = await setup({ global: { request_timeout_ms: 10 } });
    s.agent.receive({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'read_file' } });
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect((s.agent.sent.at(-1) as any).error.code).toBe(-32002);
    expect((s.upstream.sent.at(-1) as any).method).toBe('notifications/cancelled');
    const count = s.agent.sent.length;
    s.upstream.receive({ jsonrpc: '2.0', id: 1, result: { secret: 'TOPSECRET' } });
    await tick();
    expect(s.agent.sent).toHaveLength(count);
    await s.proxy.stop();
  });
  it('hot reloads policy and identity; an invalid redaction reload is atomic', async () => {
    const s = await setup();
    expect(() => s.proxy.updateConfig({ ...s.config, redaction: { custom: [{ name: 'invalid', pattern: '[', replacement: '' }] } })).toThrow();
    s.agent.receive({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'write_file' } });
    await tick();
    expect((s.agent.sent.at(-1) as any).error).toBeDefined();
    s.proxy.updateConfig(ConfigSchema.parse({ ...s.config, policies: [], global: { default_action: 'allow' }, agents: { renamed: { match: { client_info_name: 'codex' } } } }));
    s.agent.receive({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'write_file' } });
    await tick();
    expect((s.upstream.sent.at(-1) as any).id).toBe(2);
    await s.proxy.stop();
    expect(s.agent.closed && s.upstream.closed).toBe(true);
  });
});
