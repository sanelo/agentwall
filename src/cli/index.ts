#!/usr/bin/env node
import { Command } from 'commander';
import { initCommand } from './commands/init.js';
import { proxyCommand } from './commands/proxy.js';
import { startCommand } from './commands/start.js';
import { monitorCommand } from './commands/monitor.js';
import { logCommand } from './commands/log.js';
import { statusCommand } from './commands/status.js';
import { validateCommand } from './commands/validate.js';

const program = new Command();

program
  .name('agentwall')
  .description('🛡️  The open-source security proxy for AI agents')
  .version('0.2.0');

program.addCommand(initCommand());
program.addCommand(proxyCommand());
program.addCommand(startCommand());
program.addCommand(monitorCommand());
program.addCommand(logCommand());
program.addCommand(statusCommand());

// Config sub-commands
const configCmd = new Command('config').description('Configuration management');
configCmd.addCommand(validateCommand());
program.addCommand(configCmd);

program.parseAsync(process.argv).catch((err: Error) => {
  process.stderr.write(`[agentwall] ${err.message}\n`);
  process.exitCode = 1;
});
