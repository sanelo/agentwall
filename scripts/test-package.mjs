import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, symlinkSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const root = mkdtempSync(join(tmpdir(), 'agentwall-package-'));
try {
  const packed = JSON.parse(execFileSync('npm', ['pack', '--json', '--pack-destination', root, '--cache', join(root, 'cache')], { encoding: 'utf8' }));
  execFileSync('tar', ['-xzf', join(root, packed[0].filename), '-C', root]);
  const pkg = join(root, 'package');
  symlinkSync(resolve('node_modules'), join(pkg, 'node_modules'), 'dir');
  const cli = join(pkg, 'dist/cli/index.js');
  const home = join(root, 'home'); mkdirSync(home);
  const env = { ...process.env, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: join(home, '.agentwall') };
  assert.equal(execFileSync(process.execPath, [cli, '--version'], { encoding: 'utf8', env }).trim(), '0.2.0');
  const configPath = join(root, 'config.yaml');
  execFileSync(process.execPath, [cli, 'init', '--preset', 'balanced', '--config', configPath], { cwd: root, env, encoding: 'utf8', input: '' });
  const generated = readFileSync(configPath, 'utf8');
  assert.match(generated, /default_action: deny/);
  assert.match(generated, /secrets\.\*/);
  const overwrite = spawn(process.execPath, [cli, 'init', '--preset', 'balanced', '--config', configPath], { env, stdio: 'pipe' });
  let overwriteError = ''; overwrite.stderr.on('data', (chunk) => { overwriteError += chunk; });
  const code = await new Promise((resolve) => overwrite.on('close', resolve));
  assert.equal(code, 1); assert.match(overwriteError, /already exists/);
  assert.equal(readFileSync(configPath, 'utf8'), generated);
  // Test both config-level audit disablement and native SQLite audit operation.
  for (const audit of [false, true]) {
    const auditPath = join(root, `audit-${audit}.db`);
    writeFileSync(configPath, JSON.stringify({ global: { audit, audit_path: auditPath }, servers: { test: { command: process.execPath, args: [resolve('tests/fixtures/mcp-server.mjs')] } }, policies: [{ name: 'read', rules: [{ action: 'allow', tools: ['read_file'] }] }], redaction: { custom: [{ name: 'secret', pattern: 'TOPSECRET', replacement: '[REDACTED]' }] } }));
    const client = new Client({ name: 'codex', version: '1' });
    const transport = new StdioClientTransport({ command: process.execPath, args: [cli, 'proxy', '--server', 'test', '--config', configPath], env, stderr: 'pipe' });
    let errors = ''; transport.stderr.on('data', (chunk) => { errors += chunk; });
    try {
      await client.connect(transport);
      assert.deepEqual((await client.listTools()).tools.map((tool) => tool.name), ['read_file']);
      await assert.rejects(client.callTool({ name: 'write_file' }), /AgentWall/);
      assert.match(JSON.stringify(await client.callTool({ name: 'read_file' })), /\[REDACTED\]/);
    } finally { await client.close(); }
    assert.equal(errors, '');
    assert.equal(existsSync(auditPath), audit);
    if (audit) {
      const log = JSON.parse(execFileSync(process.execPath, [cli, 'log', '--config', configPath, '--format', 'json'], { env, encoding: 'utf8' }));
      assert(log.some((event) => event.action === 'deny'));
      assert(log.some((event) => event.action === 'redact'));
      assert(!JSON.stringify(log).includes('TOPSECRET'));
    }
  }
  // An agent may disconnect by closing stdin without sending a signal.
  const disconnected = spawn(process.execPath, [cli, 'proxy', '--server', 'test', '--config', configPath, '--no-audit'], { env, stdio: 'pipe' });
  const exited = new Promise((resolve) => disconnected.once('close', resolve));
  disconnected.stdin.end();
  let timeout;
  const outcome = await Promise.race([exited, new Promise((resolve) => { timeout = setTimeout(() => resolve('timeout'), 3000); })]);
  clearTimeout(timeout);
  if (outcome === 'timeout') disconnected.kill('SIGKILL');
  assert.equal(outcome, 0, 'stdin EOF must close the proxy and upstream');
  console.log('Package smoke test passed: version, bundled presets, overwrite protection, MCP enforcement, redaction, and SQLite audit.');
} finally { rmSync(root, { recursive: true, force: true }); }
