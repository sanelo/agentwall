import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema, CallToolRequestSchema, McpError } from '@modelcontextprotocol/sdk/types.js';
const server = new Server({ name: 'fixture', version: '1.0.0' }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [
  { name: 'read_file', inputSchema: { type: 'object', properties: {} } },
  { name: 'write_file', inputSchema: { type: 'object', properties: {} } },
] }));
server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
  if (params.arguments?.error) throw new McpError(-32000, 'TOPSECRET');
  return { content: [{ type: 'text', text: `TOPSECRET ${process.env.AGENTWALL_FIXTURE_ENV ?? ''}` }], structuredContent: { secret: 'TOPSECRET', cwd: process.cwd() } };
});
await server.connect(new StdioServerTransport());
