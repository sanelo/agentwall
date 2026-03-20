import { Command } from 'commander';
import { readFileSync, existsSync } from 'fs';
import chalk from 'chalk';
import { validateConfig, getDefaultConfigPath } from '../../core/policy/parser.js';

export function validateCommand(): Command {
  return new Command('validate')
    .description('Validate config file')
    .option('-c, --config <path>', 'Config file path', getDefaultConfigPath())
    .action(async (opts: { config: string }) => {
      if (!existsSync(opts.config)) {
        console.error(chalk.red(`❌ Config file not found: ${opts.config}`));
        console.log(`Run ${chalk.cyan('agentwall init')} to create one.`);
        process.exit(1);
      }

      const content = readFileSync(opts.config, 'utf-8');
      const result = validateConfig(content);

      if (result.valid) {
        // Parse to get stats
        const { parseConfig } = await import('../../core/policy/parser.js');
        const config = parseConfig(content);
        const serverCount = Object.keys(config.servers ?? {}).length;
        const policyCount = (config.policies ?? []).length;
        const redactionCount =
          (config.redaction?.builtin?.length ?? 0) + (config.redaction?.custom?.length ?? 0);

        console.log(chalk.green(`\n✅ Config is valid\n`));
        console.log(`   📁 ${chalk.cyan(opts.config)}`);
        console.log(`   🖥️  ${chalk.bold(serverCount)} server(s)`);
        console.log(`   📋 ${chalk.bold(policyCount)} polic${policyCount !== 1 ? 'ies' : 'y'}`);
        console.log(`   🔒 ${chalk.bold(redactionCount)} redaction rule(s)`);
        console.log(`   ⚙️  Default action: ${chalk.bold(config.global?.default_action ?? 'deny')}`);
        console.log('');
      } else {
        console.error(chalk.red(`\n❌ Config is invalid\n`));
        for (const error of result.errors) {
          console.error(`   • ${chalk.red(error)}`);
        }
        console.log('');
        process.exit(1);
      }
    });
}
