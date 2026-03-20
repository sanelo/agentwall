import { Command } from 'commander';
import { spawn } from 'child_process';
import chalk from 'chalk';
import { loadConfig, getDefaultConfigPath } from '../../core/policy/parser.js';

export function startCommand(): Command {
  return new Command('start')
    .description('Start all configured proxies (informational — use proxy for stdio mode)')
    .option('-c, --config <path>', 'Config file path', getDefaultConfigPath())
    .action((opts: { config: string }) => {
      const config = loadConfig(opts.config);
      const servers = Object.keys(config.servers ?? {});

      if (servers.length === 0) {
        console.log(chalk.yellow('No servers configured. Run `agentwall init` first.'));
        return;
      }

      console.log(chalk.bold('\n🛡️  AgentWall\n'));
      console.log(
        chalk.dim(
          'AgentWall works as an MCP stdio proxy. Configure your MCP client to use:\n'
        )
      );

      for (const serverName of servers) {
        console.log(`  ${chalk.cyan(serverName)}:`);
        console.log(
          `    command: ${chalk.bold('agentwall')}`
        );
        console.log(
          `    args: ["proxy", "--server", "${serverName}", "--config", "${opts.config}"]`
        );
        console.log('');
      }

      console.log(
        chalk.dim(
          'Run `agentwall init` to automatically patch your MCP client configuration.\n'
        )
      );
    });
}
