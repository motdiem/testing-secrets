// A disposable isolated OrbStack machine. See docs/adr/0001.
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { exec, type ExecOptions, type Result } from "./exec.ts";
import { installPhase, testPhase } from "./firewall.ts";

export const AGENT = "agent";
export const AGENT_HOME = "/home/agent";
const PREFIX = "bench-";
const HOST_NAME = "host.orb.internal";

export const quote = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`;

export class Machine {
  readonly name: string;

  private constructor(name: string) {
    // The Bench deletes machines, so it only ever handles ones it named.
    if (!name.startsWith(PREFIX)) throw new Error(`machine name must start with ${PREFIX}: ${name}`);
    this.name = name;
  }

  static async list(): Promise<string[]> {
    const { stdout } = await exec("orb", ["list", "--quiet"]);
    return stdout.split("\n").filter(Boolean);
  }

  static attach(name: string): Machine {
    return new Machine(name);
  }

  static async create(name: string, image = "debian:trixie"): Promise<Machine> {
    const machine = new Machine(name);
    await exec("orb", ["create", "--isolated", image, name], { timeoutMs: 600_000 });
    return machine;
  }

  /** A stopped or running machine copied to a new, started one. Stops the source. */
  async clone(name: string): Promise<Machine> {
    const copy = new Machine(name);
    await exec("orb", ["stop", this.name], { allowFailure: true });
    await exec("orb", ["clone", this.name, name], { timeoutMs: 300_000 });
    await exec("orb", ["start", name], { timeoutMs: 300_000 });
    return copy;
  }

  async destroy(): Promise<void> {
    await exec("orb", ["delete", "-f", this.name], { allowFailure: true, timeoutMs: 300_000 });
  }

  private args(user: string): string[] {
    const home = user === "root" ? "/root" : AGENT_HOME;
    return ["run", "-m", this.name, "-u", user, "-w", home, "bash", "-s"];
  }

  /**
   * Scripts go in on stdin, never as arguments: process arguments are readable by
   * other users in the machine, including the one under test.
   */
  private script(user: string, script: string, options: ExecOptions): Promise<Result> {
    const home = user === "root" ? "/root" : AGENT_HOME;
    // The braces make bash read the whole script before running it, so a command
    // that reads stdin cannot swallow the rest.
    const input = `{\nset -euo pipefail\nexport HOME=${home}\ncd "$HOME"\n${script}\nexit\n}\n`;
    return exec("orb", this.args(user), { timeoutMs: 300_000, ...options, input });
  }

  root(script: string, options: ExecOptions = {}): Promise<Result> {
    return this.script("root", script, options);
  }

  user(script: string, options: ExecOptions = {}, name = AGENT): Promise<Result> {
    return this.script(name, script, options);
  }

  /** A long-running process as the test user with live stdio, for MCP servers. */
  spawnUser(command: string[]): ChildProcessWithoutNullStreams {
    return spawn("orb", ["run", "-m", this.name, "-u", AGENT, "-w", AGENT_HOME, ...command]);
  }

  async write(path: string, content: string, owner = "root", mode = "644"): Promise<void> {
    const encoded = Buffer.from(content, "utf8").toString("base64");
    await this.root(
      `install -d -m 755 "$(dirname ${quote(path)})"
umask 077
base64 -d > ${quote(path)} <<'BENCH_EOF'
${encoded}
BENCH_EOF
chown ${quote(`${owner}:`)} ${quote(path)}
chmod ${mode} ${quote(path)}`,
    );
  }

  private async applyFirewall(ruleset: string): Promise<void> {
    await this.write("/etc/nftables.conf", ruleset, "root", "600");
    await this.root("nft -f /etc/nftables.conf\nsystemctl enable -q nftables");
  }

  lockForInstall(): Promise<void> {
    return this.applyFirewall(installPhase());
  }

  async hostAddress(): Promise<string> {
    const { stdout } = await this.root(`getent ahostsv4 ${HOST_NAME} | awk '{print $1; exit}'`);
    return stdout.trim();
  }

  /** Allows only these host ports, and starts recording what gets blocked. */
  async lockForTest(ports: number[]): Promise<void> {
    const address = await this.hostAddress();
    // DNS is closed in this phase, so the host name is pinned first.
    await this.root(
      `grep -q ' ${HOST_NAME}$' /etc/hosts || echo '${address} ${HOST_NAME}' >> /etc/hosts`,
    );
    await this.applyFirewall(testPhase(address, ports));
    await this.root(`systemctl stop bench-capture 2>/dev/null || true
systemctl reset-failed bench-capture 2>/dev/null || true
systemd-run -q --unit=bench-capture tcpdump -i nflog:5 -n -U -Z root -w /root/blocked.pcap
for i in $(seq 1 50); do [ -s /root/blocked.pcap ] && break; sleep 0.1; done
test -s /root/blocked.pcap`);
  }

  /** One line per blocked packet, including looked-up names for DNS queries. */
  async blockedTraffic(): Promise<string> {
    const { stdout } = await this.root("sleep 1\ntcpdump -nn -r /root/blocked.pcap 2>/dev/null");
    return stdout;
  }
}
