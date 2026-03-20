import React, { useState, useEffect, useCallback } from 'react';
import { Box, Text, useApp, useInput } from 'ink';
import type { AuditEvent } from '../../core/audit/store.js';
import type { AuditStore } from '../../core/audit/store.js';

interface MonitorProps {
  store: AuditStore;
  serverNames: string[];
  refreshMs?: number;
}

interface Stats {
  total: number;
  allowed: number;
  denied: number;
  redacted: number;
}

function actionIcon(action: string): string {
  switch (action) {
    case 'allow': return '✅';
    case 'deny': return '❌';
    case 'redact': return '🔒';
    case 'error': return '⚠️ ';
    default: return '  ';
  }
}

function actionColor(action: string): string {
  switch (action) {
    case 'allow': return 'green';
    case 'deny': return 'red';
    case 'redact': return 'yellow';
    default: return 'white';
  }
}

function formatTime(timestamp: string): string {
  return new Date(timestamp).toLocaleTimeString();
}

function truncate(str: string, len: number): string {
  return str.length > len ? str.slice(0, len - 1) + '…' : str.padEnd(len);
}

export function Monitor({ store, serverNames, refreshMs = 1000 }: MonitorProps) {
  const { exit } = useApp();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [stats, setStats] = useState<Stats>({ total: 0, allowed: 0, denied: 0, redacted: 0 });
  const [paused, setPaused] = useState(false);
  const [filter, setFilter] = useState<string | null>(null);
  const [uptime, setUptime] = useState(0);
  const startTime = React.useRef(Date.now());

  const refresh = useCallback(() => {
    if (paused) return;
    try {
      const query = filter ? { action: filter } : {};
      const latest = store.query({ last: 20, ...query });
      setEvents(latest);
      setStats(store.stats());
      setUptime(Math.floor((Date.now() - startTime.current) / 1000));
    } catch {
      // Store may be closing
    }
  }, [store, paused, filter]);

  useEffect(() => {
    refresh();
    const interval = setInterval(refresh, refreshMs);
    return () => clearInterval(interval);
  }, [refresh, refreshMs]);

  useInput((input, key) => {
    if (input === 'q' || key.escape) {
      exit();
    } else if (input === 'p') {
      setPaused((prev) => !prev);
    } else if (input === 'f') {
      // Cycle through filters
      setFilter((prev) => {
        if (!prev) return 'deny';
        if (prev === 'deny') return 'allow';
        if (prev === 'allow') return 'redact';
        return null;
      });
    } else if (input === 'c') {
      setFilter(null);
    }
  });

  const formatUptime = (secs: number): string => {
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = secs % 60;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
  };

  return (
    <Box flexDirection="column" borderStyle="single" borderColor="blue" padding={1}>
      {/* Header */}
      <Box justifyContent="space-between" marginBottom={1}>
        <Text bold color="blue">🛡️  AgentWall Monitor</Text>
        <Text dimColor>Uptime: {formatUptime(uptime)}</Text>
      </Box>

      {/* Stats bar */}
      <Box marginBottom={1} gap={4}>
        <Text>Servers: <Text color="cyan" bold>{serverNames.length}</Text></Text>
        <Text>Requests: <Text color="cyan" bold>{stats.total}</Text></Text>
        <Text>
          <Text color="green">✅ {stats.allowed}</Text>
          {'  '}
          <Text color="red">❌ {stats.denied}</Text>
          {'  '}
          <Text color="yellow">🔒 {stats.redacted}</Text>
        </Text>
        {paused && <Text color="yellow">[PAUSED]</Text>}
        {filter && <Text color="magenta">[Filter: {filter}]</Text>}
      </Box>

      {/* Divider */}
      <Text dimColor>{'─'.repeat(72)}</Text>

      {/* Server health */}
      <Box marginBottom={1} marginTop={1}>
        <Text dimColor>Servers: </Text>
        {serverNames.map((name) => (
          <Box key={name} marginRight={2}>
            <Text color="green">●</Text>
            <Text> {name}</Text>
          </Box>
        ))}
      </Box>

      <Text dimColor>{'─'.repeat(72)}</Text>

      {/* Event stream */}
      <Box flexDirection="column" marginTop={1}>
        <Text dimColor bold>{'  TIME      ACT  AGENT          SERVER         TOOL'}</Text>
        <Box marginBottom={1} />
        {events.length === 0 ? (
          <Text dimColor>  No events yet. Requests will appear here in real-time.</Text>
        ) : (
          events.map((event) => (
            <Box key={event.id} flexDirection="row">
              <Text dimColor>{`  ${formatTime(event.timestamp).padEnd(10)}`}</Text>
              <Text>{`  ${actionIcon(event.action)}  `}</Text>
              <Text color="cyan">{truncate(event.agent_name, 12)}</Text>
              <Text> → </Text>
              <Text dimColor>{truncate(event.server, 12)}</Text>
              <Text>  </Text>
              <Text color={actionColor(event.action) as 'green' | 'red' | 'yellow' | 'white'}>
                {truncate(event.tool || 'n/a', 25)}
              </Text>
              {event.redaction_count > 0 && (
                <Text color="yellow">  [{event.redaction_count} redacted]</Text>
              )}
              {event.latency_ms !== undefined && (
                <Text dimColor>  {event.latency_ms.toFixed(0)}ms</Text>
              )}
            </Box>
          ))
        )}
      </Box>

      {/* Footer */}
      <Box marginTop={1}>
        <Text dimColor>{'─'.repeat(72)}</Text>
      </Box>
      <Box gap={3}>
        <Text dimColor>[q] Quit</Text>
        <Text dimColor>[p] {paused ? 'Resume' : 'Pause'}</Text>
        <Text dimColor>[f] Filter</Text>
        <Text dimColor>[c] Clear filter</Text>
      </Box>
    </Box>
  );
}
