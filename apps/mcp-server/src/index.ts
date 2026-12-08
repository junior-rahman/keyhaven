import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { LazyCoreClient } from './core-client.js';
import { createKeyhavenMcpServer } from './server.js';

const profile = process.env['KEYHAVEN_PROFILE']?.trim();
if (!profile) {
  console.error('KEYHAVEN_PROFILE is required (for example KEYHAVEN_PROFILE=claude-code).');
  process.exit(1);
}

const core = new LazyCoreClient(profile);
const server = createKeyhavenMcpServer(core);

await server.connect(new StdioServerTransport());
console.error(`keyhaven-mcp ready (profile=${profile})`); // stderr only: stdout carries MCP stdio messages
