import { Command } from 'commander';
import chalk from 'chalk';
import { AuditStore } from '../../core/audit/store.js';
import { loadConfig, getDefaultConfigPath } from '../../core/policy/parser.js';
import { homedir } from 'os';
import { join } from 'path';
import { existsSync } from 'fs';

export function statusCommand(): Command {
  return new Command('status')
    .description('Show proxy status and stats')
    .option('-c, --config <path>', 'Config file path', getDefaultConfigPath())
    .action((opts: { config: string }) => {
      console.log(chalk.bold('\n🛡️  AgentWall Status\n'));

      let auditPath = join(homedir(), '.agentwall', 'audit.db');
      // Config status
      if (existsSync(opts.config)) {
        try {
          const config = loadConfig(opts.config);
          auditPath = config.global.audit_path?.replace(/^~(?=\/|$)/, homedir()) ?? auditPath;
          const serverCount = Object.keys(config.servers ?? {}).length;
          const policyCount = (config.policies ?? []).length;
          console.log(`${chalk.green('✅')} Config: ${chalk.dim(opts.config)}`);
          console.log(
            `   ${chalk.cyan(serverCount)} server(s), ${chalk.cyan(policyCount)} polic${policyCount !== 1 ? 'ies' : 'y'}`
          );
          console.log(
            `   Default action: ${chalk.bold(config.global?.default_action ?? 'deny')}`
          );

          if (serverCount > 0) {
            console.log('\n  Configured servers:');
            for (const [name, def] of Object.entries(config.servers ?? {})) {
              console.log(`   • ${chalk.cyan(name)} — ${chalk.dim(def.command ?? def.url ?? '')}`);
            }
          }
        } catch (err) {
          console.log(`${chalk.red('❌')} Config: ${chalk.dim(opts.config)} (invalid)`);
          console.log(`   ${chalk.red((err as Error).message)}`);
        }
      } else {
        console.log(`${chalk.yellow('⚠️ ')} No config found at ${chalk.dim(opts.config)}`);
        console.log(`   Run ${chalk.cyan('agentwall init')} to get started.`);
      }

      // Audit stats
      if (existsSync(auditPath)) {
        console.log(`\n${chalk.bold('Audit Log Stats:')}`);
        const store = new AuditStore(auditPath);
        try {
          const stats = store.stats();
          console.log(`   Total requests: ${chalk.cyan(stats.total)}`);
          console.log(`   ${chalk.green('✅ Allowed:')}  ${stats.allowed}`);
          console.log(`   ${chalk.red('❌ Denied:')}   ${stats.denied}`);
          console.log(`   ${chalk.yellow('🔒 Redacted:')} ${stats.redacted}`);
        } finally {
          store.close();
        }
      }

      console.log('');
    });
}
