import { Command } from 'commander';
import { existsSync, readFileSync, writeFileSync, mkdirSync, chmodSync } from 'fs';
import { homedir } from 'os';
import { join, dirname } from 'path';
import * as readline from 'readline';
import chalk from 'chalk';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));

import * as YAML from 'yaml';
import { detectMcpServers, patchMcpConfig, type McpServer } from '../mcp-config.js';
import { parseConfig, getDefaultConfigPath } from '../../core/policy/parser.js';
import { resolve } from 'node:path';

function question(rl: readline.Interface, prompt: string): Promise<string> {
  return new Promise((resolve) => rl.question(prompt, resolve));
}

export function generateConfig(selectedServers: McpServer[], preset: string): string {
  const presetPath = [
    join(__dirname, '..', '..', 'presets', `${preset}.yaml`),
    join(__dirname, '..', '..', 'src', 'presets', `${preset}.yaml`),
  ].find(existsSync);
  if (!presetPath) throw new Error(`Bundled preset not found: ${preset}`);
  const presetData = YAML.parse(readFileSync(presetPath, 'utf8'));
  presetData.servers = Object.fromEntries(selectedServers.map((server) => [server.proxyName, server.definition]));
  const content = YAML.stringify(presetData);
  parseConfig(content);
  return `# AgentWall configuration (${preset})\n` + content;
}

export function initCommand(): Command {
  return new Command('init')
    .description('Interactive setup wizard')
    .option('-c, --config <path>', 'Config output path')
    .option('--preset <preset>', 'Preset to use (paranoid|balanced|permissive)')
    .action(async (opts: { config?: string; preset?: string }) => {
      console.log(chalk.bold('\n🛡️  AgentWall Setup Wizard\n'));

      const configPath =
        resolve(opts.config || getDefaultConfigPath());

      if (existsSync(configPath)) throw new Error(`Config already exists: ${configPath}. Use a different --config path to avoid overwriting it.`);

      const rl = readline.createInterface({
        input: process.stdin,
        output: process.stdout,
      });

      try {
        // Step 1: Detect MCP servers
        console.log(chalk.dim('Scanning for MCP configurations...\n'));
        const allServers = detectMcpServers(homedir(), process.cwd(), (message) => console.log(chalk.yellow(message)));

        let selectedServers: McpServer[] = [];

        if (allServers.length === 0) {
          console.log(
            chalk.yellow(
              'No MCP servers found in common locations.\nYou can add them manually to the config.\n'
            )
          );
        } else {
          console.log(chalk.green(`Found ${allServers.length} MCP server(s):\n`));
          allServers.forEach((s, i) => {
            console.log(
              `  ${chalk.bold(i + 1)}. ${chalk.cyan(s.name)} (${s.definition.command ?? s.definition.url}) — from ${chalk.dim(s.source)}`
            );
          });

          const answer = await question(
            rl,
            '\nWhich servers should AgentWall protect? (comma-separated numbers, or "all"): '
          );

          if (answer.trim().toLowerCase() === 'all') {
            selectedServers = allServers;
          } else {
            const indices = answer
              .split(',')
              .map((s) => parseInt(s.trim(), 10) - 1)
              .filter((i) => i >= 0 && i < allServers.length);
            selectedServers = [...new Set(indices)].map((i) => allServers[i]);
          }
        }

        // Step 2: Pick a preset
        let preset = opts.preset || '';
        if (!['paranoid', 'balanced', 'permissive'].includes(preset)) {
          console.log('\nChoose a security preset:');
          console.log(
            `  ${chalk.bold('1')}. ${chalk.red('paranoid')}   — Everything denied unless explicitly allowed`
          );
          console.log(
            `  ${chalk.bold('2')}. ${chalk.yellow('balanced')}   — Read operations allowed, writes denied (recommended)`
          );
          console.log(
            `  ${chalk.bold('3')}. ${chalk.green('permissive')} — Allow everything, just log and redact secrets`
          );

          const presetAnswer = await question(rl, '\nPreset [1/2/3, default: 2]: ');
          const presetMap: Record<string, string> = {
            '1': 'paranoid',
            '2': 'balanced',
            '3': 'permissive',
            paranoid: 'paranoid',
            balanced: 'balanced',
            permissive: 'permissive',
          };
          preset = presetMap[presetAnswer.trim()] || 'balanced';
        }

        // Step 3: Generate config
        const configDir = dirname(configPath);
        if (!existsSync(configDir)) {
          mkdirSync(configDir, { recursive: true, mode: 0o700 });
        }

        const configContent = generateConfig(selectedServers, preset);
        writeFileSync(configPath, configContent, { encoding: 'utf-8', mode: 0o600, flag: 'wx' });
        chmodSync(configPath, 0o600);


        console.log(`\n${chalk.green('✅ Config written to')} ${chalk.bold(configPath)}`);

        // Step 4: Offer to patch MCP client configs
        if (selectedServers.length > 0) {
          const patchAnswer = await question(
            rl,
            '\nPatch your MCP client configs to route through AgentWall? [Y/n]: '
          );

          if (patchAnswer.trim().toLowerCase() !== 'n') {
            for (const sourcePath of new Set(selectedServers.map((server) => server.configPath))) {
              try {
                const backup = patchMcpConfig(sourcePath, selectedServers, configPath);
                console.log(`${chalk.green('✅ Patched')} ${sourcePath} (backup: ${backup})`);
              } catch (err) {
                console.log(`${chalk.yellow('⚠️ Could not patch')} ${sourcePath}: ${(err as Error).message}`);
              }
            }
          }
        }

        console.log(`
${chalk.bold.green('🛡️  AgentWall is ready!')}

${chalk.dim('Protecting')} ${chalk.bold(selectedServers.length)} ${chalk.dim('server(s) with the')} ${chalk.bold(preset)} ${chalk.dim('preset.')}

Next steps:
  ${chalk.cyan('agentwall monitor')}  — Watch requests in real-time
  ${chalk.cyan('agentwall log')}      — Query the audit log
  ${chalk.cyan('agentwall status')}   — Check proxy status

Docs: ${chalk.underline('https://github.com/sanelo/agentwall')}
`);
      } finally {
        rl.close();
      }
    });
}
