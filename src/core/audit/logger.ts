import { EventEmitter } from 'events';
import { monotonicFactory } from 'ulid';
import type { AuditEvent } from './store.js';
import type { AuditStore } from './store.js';

const ulid = monotonicFactory();

export interface ProxyEvent extends AuditEvent {
  redaction_types?: string[];
}

export class AuditLogger extends EventEmitter {
  private store?: AuditStore;
  private enabled: boolean;

  constructor(store?: AuditStore, enabled = true) {
    super();
    this.store = store;
    this.enabled = enabled;
  }

  log(event: Omit<AuditEvent, 'id' | 'timestamp'>): AuditEvent {
    const full: AuditEvent = {
      ...event,
      id: ulid(),
      timestamp: new Date().toISOString(),
    };

    if (this.enabled && this.store) {
      try {
        this.store.insert(full);
      } catch (err) {
        // Don't crash on audit failures
        console.error('[agentwall] audit write failed:', err);
      }
    }

    // Emit for live monitor
    this.emit('event', full);
    return full;
  }
}
