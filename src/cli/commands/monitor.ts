import { Command } from 'commander';
import { render } from 'ink';
import React from 'react';
import chalk from 'chalk';
import { AuditStore } from '../../core/audit/store.js';
import { loadConfig, getDefaultConfigPath } from '../../core/policy/parser.js';
import { Monitor } from '../tui/Monitor.js';
import { homedir } from 'os';
import { join } from 'path';
import { existsSync } from 'fs';

export function monitorCommand(): Command {
  return new Command('monitor')
    .description('Live terminal UI — real-time request visualization')
    .option('-c, --config <path>', 'Config file path', getDefaultConfigPath())
    .option('--refresh <ms>', 'Refresh interval in milliseconds', '1000')
    .action((opts: { config: string; refresh: string }) => {
      let config;
      let serverNames: string[] = [];

      if (existsSync(opts.config)) {
        try {
          config = loadConfig(opts.config);
          serverNames = Object.keys(config.servers ?? {});
        } catch {
          // Use empty config
        }
      }

      const auditPath = config?.global.audit_path?.replace(/^~(?=\/|$)/, homedir()) ?? join(homedir(), '.agentwall', 'audit.db');
      const store = new AuditStore(auditPath);

      const { unmount, waitUntilExit } = render(
        React.createElement(Monitor, {
          store,
          serverNames,
          refreshMs: parseInt(opts.refresh, 10),
        })
      );

      waitUntilExit().then(() => {
        store.close();
        process.exit(0);
      });

      process.on('SIGTERM', () => {
        unmount();
        store.close();
        process.exit(0);
      });
    });
}
