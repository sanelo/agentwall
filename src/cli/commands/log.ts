import { Command } from 'commander';
import chalk from 'chalk';
import { AuditStore } from '../../core/audit/store.js';
import { loadConfig, getDefaultConfigPath } from '../../core/policy/parser.js';
import { homedir } from 'os';
import { join } from 'path';

function actionIcon(action: string): string {
  switch (action) {
    case 'allow':
      return chalk.green('✅');
    case 'deny':
      return chalk.red('❌');
    case 'redact':
      return chalk.yellow('🔒');
    case 'error':
      return chalk.red('⚠️ ');
    default:
      return '  ';
  }
}

function formatRow(event: {
  timestamp: string;
  action: string;
  agent_name: string;
  server: string;
  tool?: string;
  redaction_count: number;
  latency_ms?: number;
  policy_matched?: string;
}): string {
  const time = new Date(event.timestamp).toLocaleTimeString();
  const icon = actionIcon(event.action);
  const agent = chalk.cyan(event.agent_name.padEnd(12).slice(0, 12));
  const server = chalk.dim(event.server.padEnd(12).slice(0, 12));
  const tool = (event.tool || 'n/a').padEnd(25).slice(0, 25);
  const redact =
    event.redaction_count > 0 ? chalk.yellow(` [${event.redaction_count} redacted]`) : '';
  const latency = event.latency_ms !== undefined ? chalk.dim(` ${event.latency_ms.toFixed(0)}ms`) : '';

  return `${chalk.dim(time)}  ${icon}  ${agent} → ${server} ${tool}${redact}${latency}`;
}

export function logCommand(): Command {
  return new Command('log')
    .description('Query the audit log')
    .option('-n, --last <N>', 'Show last N entries', '50')
    .option('-a, --agent <name>', 'Filter by agent name')
    .option('--action <action>', 'Filter by action (allow|deny|redact)')
    .option('-s, --server <name>', 'Filter by server name')
    .option('--since <date>', 'Show events since date (ISO format)')
    .option('-c, --config <path>', 'Config file path', getDefaultConfigPath())
    .option('--format <format>', 'Output format (table|json)', 'table')
    .action(
      (opts: {
        last: string;
        agent?: string;
        action?: string;
        server?: string;
        since?: string;
        config: string;
        format: string;
      }) => {
        let auditPath: string;
        try {
          const config = loadConfig(opts.config);
          auditPath =
            config.global?.audit_path?.replace('~', homedir()) ||
            join(homedir(), '.agentwall', 'audit.db');
        } catch {
          auditPath = join(homedir(), '.agentwall', 'audit.db');
        }

        const store = new AuditStore(auditPath);

        try {
          const events = store.query({
            last: parseInt(opts.last, 10),
            agent: opts.agent,
            action: opts.action,
            server: opts.server,
            since: opts.since,
          });

          if (events.length === 0) {
            console.log(chalk.dim('No events found.'));
            return;
          }

          if (opts.format === 'json') {
            console.log(JSON.stringify(events, null, 2));
            return;
          }

          // Table format
          console.log(chalk.bold(`\n  Showing ${events.length} event(s)\n`));
          console.log(
            chalk.dim(
              `  ${'TIME'.padEnd(10)}  ${'  '}  ${'AGENT'.padEnd(12)}  ${'SERVER'.padEnd(14)}${'TOOL'.padEnd(25)}`
            )
          );
          console.log(chalk.dim('  ' + '─'.repeat(80)));

          for (const event of events) {
            console.log('  ' + formatRow(event));
          }
          console.log('');
        } finally {
          store.close();
        }
      }
    );
}
