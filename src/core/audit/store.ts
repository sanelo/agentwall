import { mkdirSync, existsSync, chmodSync } from 'fs';
import { homedir } from 'os';
import { join, dirname } from 'path';
import Database from 'better-sqlite3';

export interface AuditEvent {
  id: string;
  timestamp: string;
  agent_name: string;
  agent_trust?: string;
  server: string;
  tool?: string;
  method: string;
  action: 'allow' | 'deny' | 'redact' | 'error';
  redaction_count: number;
  request_summary?: string;
  policy_matched?: string;
  latency_ms?: number;
}

export interface AuditQuery {
  last?: number;
  agent?: string;
  action?: string;
  server?: string;
  since?: string;
}

export class AuditStore {
  private db: Database.Database;

  constructor(dbPath?: string) {
    const path = dbPath || join(homedir(), '.agentwall', 'audit.db');
    const dir = dirname(path);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    this.db = new Database(path);
    if (path !== ':memory:') chmodSync(path, 0o600);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('synchronous = NORMAL');
    this.initialize();
  }

  private initialize(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        agent_name TEXT NOT NULL,
        agent_trust TEXT,
        server TEXT NOT NULL,
        tool TEXT,
        method TEXT NOT NULL,
        action TEXT NOT NULL,
        redaction_count INTEGER DEFAULT 0,
        request_summary TEXT,
        policy_matched TEXT,
        latency_ms REAL,
        created_at TEXT DEFAULT (datetime('now'))
      );

      CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
      CREATE INDEX IF NOT EXISTS idx_events_agent ON events(agent_name);
      CREATE INDEX IF NOT EXISTS idx_events_server ON events(server);
      CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);
    `);
  }

  insert(event: AuditEvent): void {
    const stmt = this.db.prepare(`
      INSERT INTO events (id, timestamp, agent_name, agent_trust, server, tool, method,
        action, redaction_count, request_summary, policy_matched, latency_ms)
      VALUES (@id, @timestamp, @agent_name, @agent_trust, @server, @tool, @method,
        @action, @redaction_count, @request_summary, @policy_matched, @latency_ms)
    `);
    stmt.run(event);
  }

  query(q: AuditQuery): AuditEvent[] {
    const conditions: string[] = [];
    const params: Record<string, unknown> = {};

    if (q.agent) {
      conditions.push('agent_name = @agent');
      params.agent = q.agent;
    }
    if (q.action) {
      conditions.push('action = @action');
      params.action = q.action;
    }
    if (q.server) {
      conditions.push('server = @server');
      params.server = q.server;
    }
    if (q.since) {
      conditions.push('timestamp >= @since');
      params.since = q.since;
    }

    const where = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const limit = q.last ? `LIMIT ${q.last}` : '';
    const sql = `SELECT * FROM events ${where} ORDER BY timestamp DESC ${limit}`;

    return this.db.prepare(sql).all(params) as AuditEvent[];
  }

  stats(): { total: number; allowed: number; denied: number; redacted: number } {
    const row = this.db
      .prepare(`
        SELECT
          COUNT(*) as total,
          SUM(CASE WHEN action = 'allow' THEN 1 ELSE 0 END) as allowed,
          SUM(CASE WHEN action = 'deny' THEN 1 ELSE 0 END) as denied,
          SUM(CASE WHEN redaction_count > 0 THEN 1 ELSE 0 END) as redacted
        FROM events
      `)
      .get() as { total: number; allowed: number; denied: number; redacted: number };
    return row;
  }

  vacuum(retentionDays = 30): number {
    const cutoff = new Date();
    cutoff.setDate(cutoff.getDate() - retentionDays);
    const result = this.db
      .prepare("DELETE FROM events WHERE created_at < ?")
      .run(cutoff.toISOString());
    return result.changes;
  }

  close(): void {
    this.db.close();
  }
}
