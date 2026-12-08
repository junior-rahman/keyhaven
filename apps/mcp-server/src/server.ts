import { McpServer } from '@modelcontextprotocol/server';
import type { CoreRpc } from './core-client.js';
import { registerFillLogin } from './tools/fill-login.js';
import { registerGeneratePassword } from './tools/generate-password.js';
import { registerRevealField } from './tools/reveal-field.js';
import { registerSaveLogin } from './tools/save-login.js';
import { registerSearchItems } from './tools/search-items.js';
import { registerUpdateItem } from './tools/update-item.js';

export function createKeyhavenMcpServer(core: CoreRpc): McpServer {
  const server = new McpServer({ name: 'keyhaven', version: '0.4.0' });
  // Fixed registration order so MCP clients can cache the tool list cleanly.
  registerSearchItems(server, core);
  registerFillLogin(server, core);
  registerGeneratePassword(server, core);
  registerSaveLogin(server, core);
  registerUpdateItem(server, core);
  registerRevealField(server, core);
  return server;
}
