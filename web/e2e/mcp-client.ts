import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createInterface } from 'node:readline';

/**
 * A minimal MCP client for `qshare mcp` over stdio: newline-delimited JSON-RPC, as the spec's
 * stdio transport defines it. `2026-07-28` sends the protocol version and capabilities in each
 * request's `_meta`, with no handshake; `2025-11-25` uses the `initialize` handshake that older
 * clients still send.
 */
export type Protocol = '2026-07-28' | '2025-11-25';

export interface ToolResult {
  isError: boolean;
  text: string;
  structured: Record<string, any>;
}

const CLIENT = { name: 'quantum-share-e2e', version: '1.0.0' };

export class McpClient {
  /** Everything the server wrote to stderr, to check that no secret ends up there. */
  stderr = '';
  private nextId = 1;
  private pending = new Map<number, (msg: any) => void>();

  private constructor(
    private proc: ChildProcessWithoutNullStreams,
    private protocol: Protocol,
  ) {
    createInterface({ input: proc.stdout }).on('line', (line) => {
      const msg = JSON.parse(line);
      this.pending.get(msg.id)?.(msg);
      this.pending.delete(msg.id);
    });
    proc.stderr.on('data', (d) => (this.stderr += d));
  }

  static async start(bin: string, server: string, dataDir: string, protocol: Protocol = '2026-07-28') {
    const proc = spawn(bin, ['--server', server, 'mcp'], {
      env: { ...process.env, QSHARE_DATA_DIR: dataDir },
    });
    const client = new McpClient(proc, protocol);
    if (protocol === '2025-11-25') {
      const init = await client.request('initialize', { protocolVersion: protocol, capabilities: {}, clientInfo: CLIENT });
      if (init.result?.protocolVersion !== protocol) throw new Error(`handshake failed: ${JSON.stringify(init)}`);
      client.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    }
    return client;
  }

  private send(msg: object) {
    this.proc.stdin.write(`${JSON.stringify(msg)}\n`);
  }

  request(method: string, params: Record<string, unknown> = {}): Promise<any> {
    const id = this.nextId++;
    const meta =
      this.protocol === '2026-07-28'
        ? {
            _meta: {
              'io.modelcontextprotocol/protocolVersion': this.protocol,
              'io.modelcontextprotocol/clientCapabilities': {},
              'io.modelcontextprotocol/clientInfo': CLIENT,
            },
          }
        : {};
    return new Promise((resolve) => {
      this.pending.set(id, resolve);
      this.send({ jsonrpc: '2.0', id, method, params: { ...params, ...meta } });
    });
  }

  async tools(): Promise<any[]> {
    const msg = await this.request('tools/list');
    if (msg.error) throw new Error(JSON.stringify(msg.error));
    return msg.result.tools;
  }

  async call(name: string, args: Record<string, unknown> = {}): Promise<ToolResult> {
    const msg = await this.request('tools/call', { name, arguments: args });
    if (msg.error) throw new Error(`${name}: ${JSON.stringify(msg.error)}`);
    return {
      isError: msg.result.isError === true,
      text: msg.result.content?.[0]?.text ?? '',
      structured: msg.result.structuredContent ?? {},
    };
  }

  /** Calls a tool that must succeed and returns its structured result. */
  async ok(name: string, args: Record<string, unknown> = {}) {
    const r = await this.call(name, args);
    if (r.isError) throw new Error(`${name} failed: ${r.text}`);
    return r.structured;
  }

  /** Closes stdin, which ends the session, and waits for the process to exit. */
  async close(): Promise<number | null> {
    const exited = new Promise<number | null>((resolve) => this.proc.on('exit', resolve));
    this.proc.stdin.end();
    return exited;
  }
}
