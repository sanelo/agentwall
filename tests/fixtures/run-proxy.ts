import { readFileSync } from 'node:fs';
import { McpStdioProxy } from '../../src/core/proxy/mcp-stdio.js';
import { ConfigSchema } from '../../src/core/policy/parser.js';
import { AuditLogger } from '../../src/core/audit/logger.js';
const proxy = new McpStdioProxy({ serverName: 'test', config: ConfigSchema.parse(JSON.parse(readFileSync(process.argv[2], 'utf8'))), logger: new AuditLogger(undefined, false) });
await proxy.start();
