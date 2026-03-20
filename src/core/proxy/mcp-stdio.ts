import { spawn, type ChildProcess } from 'child_process';
import { EventEmitter } from 'events';
import { createInterface } from 'readline';
import type { AgentWallConfig } from '../policy/parser.js';
import { PolicyEngine } from '../policy/engine.js';
import { RedactionEngine } from '../redact/engine.js';
import { AuditLogger } from '../audit/logger.js';
import { AgentFingerprint, type AgentIdentity } from '../identity/fingerprint.js';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id?: string | number;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

type JsonRpcMessage = JsonRpcRequest | JsonRpcResponse;

export interface ProxyOptions {
  serverName: string;
  config: AgentWallConfig;
  logger: AuditLogger;
}

export class McpStdioProxy extends EventEmitter {
  private serverName: string;
  private config: AgentWallConfig;
  private policyEngine: PolicyEngine;
  private redactEngine: RedactionEngine;
  private logger: AuditLogger;
  private fingerprint: AgentFingerprint;
  private childProcess?: ChildProcess;
  private agentIdentity?: AgentIdentity;
  private pendingRequests = new Map<
    string | number,
    { method: string; tool?: string; startTime: number }
  >();

  constructor(options: ProxyOptions) {
    super();
    this.serverName = options.serverName;
    this.config = options.config;
    this.logger = options.logger;
    this.policyEngine = new PolicyEngine(options.config);
    this.redactEngine = new RedactionEngine(options.config);
    this.fingerprint = new AgentFingerprint(options.config);
  }

  start(): void {
    const serverDef = this.config.servers?.[this.serverName];
    if (!serverDef) {
      throw new Error(`Server "${this.serverName}" not found in config`);
    }

    // Spawn the real MCP server
    this.childProcess = spawn(serverDef.command, serverDef.args ?? [], {
      stdio: ['pipe', 'pipe', 'inherit'],
      env: { ...process.env, ...(serverDef.env ?? {}) },
    });

    if (!this.childProcess.stdout || !this.childProcess.stdin) {
      throw new Error('Failed to create stdio streams for child process');
    }

    // Set up reading from child's stdout → forward to our stdout (after policy + redaction)
    const childReader = createInterface({ input: this.childProcess.stdout, crlfDelay: Infinity });
    childReader.on('line', (line) => this.handleChildMessage(line));

    // Set up reading from our stdin → forward to child's stdin (after policy eval)
    const agentReader = createInterface({ input: process.stdin, crlfDelay: Infinity });
    agentReader.on('line', (line) => this.handleAgentMessage(line));

    this.childProcess.on('exit', (code) => {
      this.emit('exit', code);
      process.exit(code ?? 0);
    });

    this.childProcess.on('error', (err) => {
      process.stderr.write(`[agentwall] child process error: ${err.message}\n`);
      process.exit(1);
    });
  }

  private handleAgentMessage(line: string): void {
    if (!line.trim()) return;

    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(line) as JsonRpcMessage;
    } catch {
      // Not JSON-RPC, forward as-is
      this.sendToChild(line);
      return;
    }

    // Track initialize to get agent identity
    if ('method' in msg && msg.method === 'initialize') {
      const params = msg.params as { clientInfo?: { name?: string; version?: string } } | undefined;
      this.agentIdentity = this.fingerprint.identify(params?.clientInfo);
      this.emit('agent-identified', this.agentIdentity);
      // Forward initialize through (we don't block this)
      this.sendToChild(line);
      return;
    }

    // Only evaluate policy on tool calls and resource reads
    if ('method' in msg) {
      const method = msg.method;

      if (method === 'tools/call' || method === 'resources/read' || method === 'prompts/get') {
        const tool = this.extractToolName(msg);
        const agentName = this.agentIdentity?.name ?? 'unknown';
        const startTime = Date.now();

        const decision = this.policyEngine.evaluate({
          agentName,
          serverName: this.serverName,
          toolName: tool,
          method,
          params: msg.params,
        });

        if (decision.action === 'deny') {
          // Return error to agent without forwarding to child
          const errorResponse: JsonRpcResponse = {
            jsonrpc: '2.0',
            id: 'id' in msg ? msg.id : undefined,
            error: {
              code: -32001,
              message: `[AgentWall] ${decision.reason}`,
            },
          };

          this.logger.log({
            agent_name: agentName,
            agent_trust: this.agentIdentity?.trustLevel,
            server: this.serverName,
            tool,
            method,
            action: 'deny',
            redaction_count: 0,
            request_summary: `${method}:${tool}`,
            policy_matched: decision.policy?.name,
            latency_ms: Date.now() - startTime,
          });

          this.emit('request', {
            agent: agentName,
            server: this.serverName,
            tool,
            action: 'deny',
            reason: decision.reason,
          });

          process.stdout.write(JSON.stringify(errorResponse) + '\n');
          return;
        }

        // Track request for response correlation
        if ('id' in msg && msg.id !== undefined) {
          this.pendingRequests.set(msg.id, { method, tool, startTime });
        }
      }

      this.sendToChild(line);
    } else {
      // Response from agent side (unlikely but handle it)
      this.sendToChild(line);
    }
  }

  private handleChildMessage(line: string): void {
    if (!line.trim()) {
      process.stdout.write('\n');
      return;
    }

    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(line) as JsonRpcMessage;
    } catch {
      process.stdout.write(line + '\n');
      return;
    }

    // Check if this is a response to a tracked request
    if ('result' in msg && 'id' in msg && msg.id !== undefined) {
      const pending = this.pendingRequests.get(msg.id);
      if (pending) {
        this.pendingRequests.delete(msg.id);
        const agentName = this.agentIdentity?.name ?? 'unknown';
        const latency = Date.now() - pending.startTime;

        // Run redaction on the response
        const redacted = this.redactObject(msg);
        const redactionCount = redacted.count;

        this.logger.log({
          agent_name: agentName,
          agent_trust: this.agentIdentity?.trustLevel,
          server: this.serverName,
          tool: pending.tool,
          method: pending.method,
          action: redactionCount > 0 ? 'redact' : 'allow',
          redaction_count: redactionCount,
          request_summary: `${pending.method}:${pending.tool}`,
          latency_ms: latency,
        });

        this.emit('request', {
          agent: agentName,
          server: this.serverName,
          tool: pending.tool,
          action: redactionCount > 0 ? 'redact' : 'allow',
          redactionCount,
          latency,
        });

        process.stdout.write(JSON.stringify(redacted.value) + '\n');
        return;
      }
    }

    // Forward everything else as-is
    process.stdout.write(line + '\n');
  }

  private redactObject(msg: JsonRpcMessage): { value: JsonRpcMessage; count: number } {
    const result = this.redactEngine.redactObject(msg);
    return { value: result.value as JsonRpcMessage, count: result.count };
  }

  private extractToolName(msg: JsonRpcRequest): string {
    if (msg.method === 'tools/call') {
      return (msg.params as { name?: string })?.name ?? 'unknown';
    }
    if (msg.method === 'resources/read') {
      const uri = (msg.params as { uri?: string })?.uri ?? 'unknown';
      return `resource:${uri}`;
    }
    return msg.method;
  }

  private sendToChild(line: string): void {
    if (this.childProcess?.stdin?.writable) {
      this.childProcess.stdin.write(line + '\n');
    }
  }

  stop(): void {
    if (this.childProcess) {
      this.childProcess.kill('SIGTERM');
    }
  }

  updateConfig(config: AgentWallConfig): void {
    this.config = config;
    this.policyEngine.updateConfig(config);
    this.redactEngine.updateConfig(config);
    this.fingerprint.updateConfig(config);
  }
}
