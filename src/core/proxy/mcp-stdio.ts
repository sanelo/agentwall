import { EventEmitter } from 'node:events';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { JSONRPCMessageSchema, type JSONRPCMessage, type RequestId } from '@modelcontextprotocol/sdk/types.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { AgentWallConfig } from '../policy/parser.js';
import { PolicyEngine, type PolicyDecision } from '../policy/engine.js';
import { RedactionEngine } from '../redact/engine.js';
import { AuditLogger } from '../audit/logger.js';
import { AgentFingerprint, type AgentIdentity, type ClientInfo } from '../identity/fingerprint.js';
import { createUpstreamTransport } from './transport.js';

export interface ProxyOptions {
  serverName: string;
  config: AgentWallConfig;
  logger: AuditLogger;
  /** Injectable transports for embedding/testing; agent side defaults to stdio. */
  agentTransport?: Transport;
  upstreamTransport?: Transport;
}

type Pending = { method: string; tool: string; decision?: PolicyDecision; timer: ReturnType<typeof setTimeout>; startTime: number };
const CONTROL_METHODS = new Set(['initialize', 'ping', 'tools/list', 'resources/list', 'resources/templates/list', 'prompts/list', 'logging/setLevel']);
const GUARDED_METHODS = new Set(['tools/call', 'resources/read', 'resources/subscribe', 'resources/unsubscribe', 'prompts/get', 'completion/complete']);
const CLIENT_NOTIFICATIONS = new Set(['notifications/initialized', 'notifications/cancelled', 'notifications/progress', 'notifications/roots/list_changed']);

/** Stdio-facing security bridge to local or remote MCP servers. */
export class McpStdioProxy extends EventEmitter {
  private config: AgentWallConfig;
  private policyEngine: PolicyEngine;
  private redactEngine: RedactionEngine;
  private fingerprint: AgentFingerprint;
  private agentIdentity?: AgentIdentity;
  private clientInfo?: ClientInfo;
  private agent: Transport;
  private upstream?: Transport;
  private pending = new Map<RequestId, Pending>();
  private stopping = false;
  private initialized = false;
  private onInputEnd = () => { void this.stop(); };

  constructor(private options: ProxyOptions) {
    super();
    this.config = options.config;
    this.policyEngine = new PolicyEngine(this.config);
    this.redactEngine = new RedactionEngine(this.config);
    this.fingerprint = new AgentFingerprint(this.config);
    this.agent = options.agentTransport ?? new StdioServerTransport();
    this.upstream = options.upstreamTransport;
  }

  async start(): Promise<void> {
    const server = this.config.servers?.[this.options.serverName];
    if (!server) throw new Error(`Server "${this.options.serverName}" not found in config`);
    this.upstream ??= createUpstreamTransport(server);
    this.agent.onmessage = (message) => { void this.handleAgentMessage(message).catch(() => this.fail()); };
    this.upstream.onmessage = (message) => { void this.handleUpstreamMessage(message).catch(() => this.fail()); };
    this.agent.onclose = () => { void this.stop(); };
    this.upstream.onclose = () => { void this.stop(); };
    this.agent.onerror = () => { process.stderr.write('[agentwall] invalid client message or transport error\n'); };
    this.upstream.onerror = () => { if (!this.stopping) process.stderr.write('[agentwall] upstream transport error\n'); };
    if (!this.options.agentTransport) process.stdin.once('end', this.onInputEnd);
    try {
      await this.upstream.start();
      await this.agent.start();
    } catch (error) {
      await this.stop();
      throw error;
    }
  }

  private async fail(): Promise<void> {
    process.stderr.write('[agentwall] proxy transport failed\n');
    await this.stop(1);
  }

  private async reject(id: RequestId, reason: string, code = -32001): Promise<void> {
    await this.agent.send({ jsonrpc: '2.0', id, error: { code, message: `[AgentWall] ${reason}` } });
  }

  private toolName(method: string, params?: Record<string, unknown>): string {
    if (method === 'tools/call') return typeof params?.name === 'string' ? params.name : 'unknown';
    if (method.startsWith('resources/')) return `resource:${params?.uri ?? 'unknown'}`;
    if (method === 'prompts/get') return `prompt:${params?.name ?? 'unknown'}`;
    return method;
  }

  private evaluate(method: string, tool: string, params?: Record<string, unknown>): PolicyDecision {
    return this.policyEngine.evaluate({ agentName: this.agentIdentity?.name ?? 'unknown', serverName: this.options.serverName, toolName: tool, method, params });
  }

  private audit(method: string, tool: string, action: 'allow' | 'deny' | 'redact' | 'error', startTime: number, count = 0, decision?: PolicyDecision): void {
    const safe = (value: string) => this.redactEngine.redact(value).text;
    this.options.logger.log({ agent_name: this.agentIdentity?.name ?? 'unknown', agent_trust: this.agentIdentity?.trustLevel, server: this.options.serverName, method, tool: safe(tool), action, redaction_count: count, request_summary: safe(`${method}:${tool}`), policy_matched: decision?.policy?.name, latency_ms: Date.now() - startTime });
    this.emit('request', { agent: this.agentIdentity?.name ?? 'unknown', server: this.options.serverName, tool, action, redactionCount: count });
  }

  private async handleAgentMessage(input: JSONRPCMessage): Promise<void> {
    const msg = JSONRPCMessageSchema.parse(input);
    if (!('method' in msg)) { await this.upstream!.send(msg); return; }
    if (!('id' in msg)) {
      if (CLIENT_NOTIFICATIONS.has(msg.method)) await this.upstream!.send(msg);
      return; // execution methods must be requests, never notifications
    }
    const { id, method, params } = msg;
    const tool = this.toolName(method, params);
    const startTime = Date.now();
    if (this.pending.has(id)) { await this.reject(id, 'Duplicate in-flight request ID', -32600); return; }
    let decision: PolicyDecision | undefined;
    if (method === 'initialize') {
      if (this.initialized) { await this.reject(id, 'Session is already initialized', -32600); return; }
      this.initialized = true;
      this.clientInfo = params?.clientInfo as ClientInfo | undefined;
      this.agentIdentity = this.fingerprint.identify(this.clientInfo);
      this.emit('agent-identified', this.agentIdentity);
      const capabilities = { ...(params?.capabilities as Record<string, unknown> ?? {}) };
      delete capabilities.tasks;
      msg.params = { ...params, capabilities };
    } else if (!this.initialized) {
      await this.reject(id, 'Initialize the session first', -32600); return;
    } else if (GUARDED_METHODS.has(method)) {
      decision = this.evaluate(method, tool, params);
    }
    const unsupported = (!CONTROL_METHODS.has(method) && !GUARDED_METHODS.has(method)) || params?.task !== undefined;
    if (unsupported || decision?.action === 'deny') {
      this.audit(method, tool, 'deny', startTime, 0, decision);
      await this.reject(id, unsupported ? 'Unsupported method or experimental task execution' : decision!.reason, unsupported ? -32601 : -32001);
      return;
    }
    const timer = setTimeout(() => {
      const pending = this.pending.get(id);
      if (!pending) return;
      this.pending.delete(id);
      this.audit(method, tool, 'error', startTime, 0, decision);
      void this.reject(id, 'Upstream request timed out', -32002).catch(() => this.fail());
      void this.upstream!.send({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: id, reason: 'AgentWall timeout' } }).catch(() => this.fail());
    }, this.config.global.request_timeout_ms ?? 120000);
    timer.unref();
    this.pending.set(id, { method, tool, decision, startTime, timer });
    try { await this.upstream!.send(msg); }
    catch {
      const pending = this.pending.get(id);
      if (pending) {
        clearTimeout(pending.timer);
        this.pending.delete(id);
        this.audit(method, tool, 'error', startTime, 0, decision);
        await this.reject(id, 'Upstream request failed', -32002);
      }
    }
  }

  private async handleUpstreamMessage(input: JSONRPCMessage): Promise<void> {
    const msg = JSONRPCMessageSchema.parse(input);
    if ('method' in msg) {
      if (msg.method.startsWith('tasks/') || msg.params?.task !== undefined) {
        if ('id' in msg) await this.upstream!.send({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: '[AgentWall] Experimental tasks are unsupported' } });
        return;
      }
      // Preserve routing fields; scan data-bearing notifications and server requests.
      if (msg.params) {
        const params = { ...msg.params };
        let count = 0;
        for (const field of ['data', 'message', 'messages', 'systemPrompt', 'requestedSchema']) {
          if (field in params) { const r = this.redactEngine.redactObject(params[field]); params[field] = r.value; count += r.count; }
        }
        msg.params = params;
        if (count) this.audit(msg.method, msg.method, 'redact', Date.now(), count);
      }
      await this.agent.send(msg); return;
    }
    if (msg.id === null || msg.id === undefined) return;
    const pending = this.pending.get(msg.id);
    if (!pending) return; // late/unmatched responses must not leak
    clearTimeout(pending.timer);
    this.pending.delete(msg.id);
    if ('result' in msg && pending.method === 'initialize') {
      const result = msg.result as Record<string, unknown>;
      this.upstream!.setProtocolVersion?.(String(result.protocolVersion));
      const capabilities = { ...(result.capabilities as Record<string, unknown> ?? {}) };
      delete capabilities.tasks;
      msg.result = { ...result, capabilities };
    }
    if ('result' in msg && pending.method === 'tools/list') {
      const result = msg.result as { tools?: Array<{ name: string; execution?: { taskSupport?: string } }> };
      if (Array.isArray(result.tools)) result.tools = result.tools.filter((tool) => tool.execution?.taskSupport !== 'required' && this.evaluate('tools/call', tool.name).action === 'allow').map((tool) => ({ ...tool, execution: tool.execution ? { ...tool.execution, taskSupport: 'forbidden' } : undefined }));
    }
    // Scan payload only: JSON-RPC IDs and protocol version must remain exact.
    const key = 'error' in msg ? 'error' : 'result';
    const payload = key === 'error' && 'error' in msg ? msg.error : 'result' in msg ? msg.result : undefined;
    // Pagination cursors are opaque protocol routing values, like request IDs.
    let scanPayload = payload;
    const paginated = key === 'result' && payload && typeof payload === 'object' && ['tools/list', 'resources/list', 'resources/templates/list', 'prompts/list'].includes(pending.method);
    if (paginated) {
      const { nextCursor: _cursor, ...data } = payload as Record<string, unknown>;
      scanPayload = data;
    }
    const r = pending.method === 'initialize' && key === 'result' ? { value: payload, count: 0 } : this.redactEngine.redactObject(scanPayload);
    if (paginated && r.value && typeof r.value === 'object' && 'nextCursor' in (payload as Record<string, unknown>)) {
      (r.value as Record<string, unknown>).nextCursor = (payload as Record<string, unknown>).nextCursor;
    }
    const output = { ...msg, [key]: r.value } as JSONRPCMessage;
    this.audit(pending.method, pending.tool, r.count ? 'redact' : 'error' in msg ? 'error' : 'allow', pending.startTime, r.count, pending.decision);
    await this.agent.send(output);
  }

  async stop(exitCode = 0): Promise<void> {
    if (this.stopping) return;
    this.stopping = true;
    process.stdin.off('end', this.onInputEnd);
    for (const pending of this.pending.values()) clearTimeout(pending.timer);
    this.pending.clear();
    await Promise.allSettled([this.agent.close(), this.upstream?.close()]);
    this.emit('exit', exitCode);
  }

  updateConfig(config: AgentWallConfig): void {
    // Construct first so a bad reload leaves the current policy intact.
    const redaction = new RedactionEngine(config);
    this.config = config;
    this.policyEngine.updateConfig(config);
    this.redactEngine = redaction;
    this.fingerprint.updateConfig(config);
    if (this.clientInfo) this.agentIdentity = this.fingerprint.identify(this.clientInfo);
  }
}
