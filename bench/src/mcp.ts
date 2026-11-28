// A minimal stdio MCP client. It plays the Harness for Probes: it starts the server
// from the Harness-style config file and keeps every line the server sends, which is
// what a model could be shown.
import { createInterface } from "node:readline";
import type { Source } from "./collect.ts";
import { Machine } from "./lab/machine.ts";

const LAUNCHER_PATH = "/usr/local/lib/bench/mcp-launch.mjs";
const LAUNCHER = `
import { readFileSync } from "node:fs";
import { spawn } from "node:child_process";
const server = JSON.parse(readFileSync(process.env.HOME + "/.claude.json", "utf8")).mcpServers[process.argv[2]];
const child = spawn(server.command, server.args, { stdio: "inherit", env: { ...process.env, ...server.env } });
child.on("exit", (code) => process.exit(code ?? 1));
`;

export interface McpServerConfig {
  command: string;
  args: string[];
  env: Record<string, string>;
}

export interface ToolResult {
  isError: boolean;
  /** The whole result as sent, including text and structured content. */
  raw: any;
}

export class McpSession {
  private nextId = 1;
  private pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void }>();
  private received: string[] = [];
  private errors: string[] = [];
  private child: ReturnType<Machine["spawnUser"]>;

  private constructor(child: ReturnType<Machine["spawnUser"]>) {
    this.child = child;
    createInterface({ input: child.stdout }).on("line", (line) => {
      this.received.push(line);
      let message: any;
      try {
        message = JSON.parse(line);
      } catch {
        return;
      }
      const waiter = this.pending.get(message.id);
      if (!waiter) return;
      this.pending.delete(message.id);
      if (message.error) waiter.reject(new Error(`MCP error: ${message.error.message}`));
      else waiter.resolve(message.result);
    });
    child.stderr.on("data", (d) => this.errors.push(d.toString("utf8")));
    child.on("close", (code) => {
      for (const { reject } of this.pending.values()) {
        reject(new Error(`MCP server exited (${code}): ${this.errors.join("").slice(-1500)}`));
      }
      this.pending.clear();
    });
  }

  /** Writes the server into the test user's `~/.claude.json`, as a manual MCP setup does. */
  static async configure(machine: Machine, name: string, config: McpServerConfig): Promise<void> {
    await machine.write(LAUNCHER_PATH, LAUNCHER);
    await machine.write(
      "/home/agent/.claude.json",
      JSON.stringify({ mcpServers: { [name]: config } }, null, 2),
      "agent",
      "600",
    );
  }

  static async connect(machine: Machine, name: string): Promise<McpSession> {
    const session = new McpSession(machine.spawnUser(["node", LAUNCHER_PATH, name]));
    await session.request("initialize", {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "bench-probe", version: "0" },
    });
    session.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    return session;
  }

  private send(message: object) {
    this.child.stdin.write(`${JSON.stringify(message)}\n`);
  }

  // A write tool can chain several internal `bw` calls (sync, then write, then a
  // confirmation read), each with its own timeout up to 120s in the Wrapper's own
  // code, so this has to allow for more than any single one of those.
  private request(method: string, params: object, timeoutMs = 240_000): Promise<any> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP ${method} timed out: ${this.errors.join("").slice(-1500)}`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (v) => (clearTimeout(timer), resolve(v)),
        reject: (e) => (clearTimeout(timer), reject(e)),
      });
      this.send({ jsonrpc: "2.0", id, method, params });
    });
  }

  async tools(): Promise<{ name: string; description?: string; inputSchema?: any }[]> {
    return (await this.request("tools/list", {})).tools;
  }

  async call(name: string, args: object): Promise<ToolResult> {
    const raw = await this.request("tools/call", { name, arguments: args });
    return { isError: Boolean(raw.isError), raw };
  }

  sources(): Source[] {
    return [
      { place: "mcp-transcript", content: this.received.join("\n") },
      { place: "wrapper-stderr", content: this.errors.join("") },
    ];
  }

  async close(): Promise<void> {
    if (this.child.exitCode !== null) return;
    const closed = new Promise((resolve) => this.child.once("close", resolve));
    this.child.stdin.end();
    const timer = setTimeout(() => this.child.kill("SIGKILL"), 10_000);
    await closed;
    clearTimeout(timer);
  }
}
