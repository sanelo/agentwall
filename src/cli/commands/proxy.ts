import { Command } from 'commander';
import { loadConfig, getDefaultConfigPath } from '../../core/policy/parser.js';
import { McpStdioProxy } from '../../core/proxy/mcp-stdio.js';
import { AuditLogger } from '../../core/audit/logger.js';
import { AuditStore } from '../../core/audit/store.js';
import { watch } from 'chokidar';

export function proxyCommand(): Command {
  return new Command('proxy')
    .description('Start proxy for a specific MCP server')
    .requiredOption('-s, --server <name>', 'Server name from config')
    .option('-c, --config <path>', 'Config file path', getDefaultConfigPath())
    .option('--no-audit', 'Disable audit logging')
    .action(async (opts: { server: string; config: string; audit: boolean }) => {
      let config = loadConfig(opts.config);

      const store = opts.audit
        ? new AuditStore(config.global?.audit_path?.replace('~', process.env.HOME ?? ''))
        : undefined;

      const logger = new AuditLogger(store, opts.audit);
      const proxy = new McpStdioProxy({
        serverName: opts.server,
        config,
        logger,
      });

      // Hot-reload config on change
      const watcher = watch(opts.config);
      watcher.on('change', () => {
        try {
          config = loadConfig(opts.config);
          proxy.updateConfig(config);
          process.stderr.write('[agentwall] config reloaded\n');
        } catch (err) {
          process.stderr.write(`[agentwall] config reload failed: ${(err as Error).message}\n`);
        }
      });

      process.on('SIGTERM', () => {
        proxy.stop();
        store?.close();
        process.exit(0);
      });

      process.on('SIGINT', () => {
        proxy.stop();
        store?.close();
        process.exit(0);
      });

      proxy.start();
    });
}
