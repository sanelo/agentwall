import { Command } from 'commander';
import { loadConfig, getDefaultConfigPath } from '../../core/policy/parser.js';
import { McpStdioProxy } from '../../core/proxy/mcp-stdio.js';
import { AuditLogger } from '../../core/audit/logger.js';
import { AuditStore } from '../../core/audit/store.js';
import { watch } from 'chokidar';
import { homedir } from 'node:os';

export function proxyCommand(): Command {
  return new Command('proxy')
    .description('Start proxy for a specific MCP server')
    .requiredOption('-s, --server <name>', 'Server name from config')
    .option('-c, --config <path>', 'Config file path', getDefaultConfigPath())
    .option('--no-audit', 'Disable audit logging')
    .action(async (opts: { server: string; config: string; audit: boolean }) => {
      let config = loadConfig(opts.config);

      const audit = opts.audit && config.global.audit;
      const store = audit
        ? new AuditStore(config.global?.audit_path?.replace(/^~(?=\/|$)/, homedir()))
        : undefined;

      const logger = new AuditLogger(store, audit);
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

      let closing = false;
      const cleanup = async () => {
        if (closing) return;
        closing = true;
        await watcher.close();
        await proxy.stop();
        store?.close();
      };
      proxy.on('exit', (code: number) => { process.exitCode = code; void cleanup(); });
      process.once('SIGTERM', () => { void cleanup(); });
      process.once('SIGINT', () => { void cleanup(); });
      try { await proxy.start(); }
      catch (err) { await cleanup(); throw err; }
    });
}
