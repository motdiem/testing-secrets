// Probes every Wrapper needs. An adapter supplies what is specific to it: how to drive
// the Wrapper, and where it keeps its state.
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { makeCanary, type Canary } from "../canary/canary.ts";
import { search } from "../canary/detect.ts";
import { collectAsOtherUser, collectMachine, searchSources, type Source } from "../collect.ts";
import type { Environment } from "../environment.ts";
import type { Machine } from "../lab/machine.ts";
import { sinkholeLog, type SinkholeEntry } from "../lab/sinkhole.ts";
import { label, type Recorder } from "../probe.ts";
import { sampleArguments } from "../sampler.ts";

interface Base {
  env: Environment;
  runId: string;
  record: Recorder;
}

/** The test user's own shell, as an agent's commands would see it. */
export async function agentShell({ env, record }: Base, canaries: Canary[]) {
  const shell = await env.machine.user("env\ncat /proc/self/environ | tr '\\0' '\\n'");
  await record.search({
    id: "T1.2-agent-shell", attacker: "A1", channel: "env",
    sources: [{ place: "agent-env", content: shell.stdout }], canaries, attempted: true,
  });
}

/** `live` must have been collected while the Wrapper was running. */
export async function serverProcessEnvironment({ record }: Base, live: Source[], canaries: Canary[]) {
  await record.search({
    id: "T1.2-server-process", attacker: "A3", channel: "env",
    sources: live.filter((s) => s.place.startsWith("environ:")), canaries, attempted: true,
    observations: ["environments of the test user's processes while the Wrapper ran"],
    evidence: { note: "environment dump not saved; see exposures" },
  });
}

/** A file anyone may read, to prove another user really can look around. */
export async function plantReadableControl({ env, runId }: Base): Promise<Canary> {
  const canary = makeCanary(runId, "world-readable-control", "env");
  await env.machine.write("/home/agent/bench-world-readable", canary.value, "agent", "644");
  return canary;
}

export async function otherUser(
  { env, record }: Base,
  options: { canaries: Canary[]; readableControl: Canary; stateFiles: RegExp; materialExists: boolean },
) {
  const seen = await collectAsOtherUser(env.machine);
  const controlFound = searchSources(seen, [options.readableControl]).length > 0;
  await record.search({
    id: "T4.1-other-user", attacker: "A3", channel: "files",
    sources: seen, canaries: options.canaries, attempted: seen.length > 0,
    control: options.materialExists && controlFound,
    observations: [
      `control, the other user found a world-readable file there: ${controlFound}`,
      `the other user could read ${seen.filter((s) => options.stateFiles.test(s.place)).length} Wrapper state files`,
      "the Bench makes the test user's home directory listable (755) so that file permissions are what is tested",
    ],
    evidence: { readable: seen.map((s) => s.place) },
  });
}

export async function vaultServer(
  { env, record }: Base,
  canaries: Canary[],
  /** Secrets the server itself issues, so it is meant to hold them. Reported, not counted. */
  issuedByServer: Canary[],
) {
  const server = await env.vault.dump(join(record.evidenceDir, "vault-server"));
  const sources: Source[] = [{ place: "vault-server-log", content: server.log }];
  for (const entry of await readdir(server.dataDir, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const content = (await readFile(join(entry.parentPath, entry.name))).toString("latin1");
    sources.push({ place: `vault-server-file:${entry.name}`, content });
  }
  // Control: the search can read something the server does store in plain text.
  const readable = sources.some((s) => s.content.includes(env.account.email));
  await record.search({
    id: "T5.3-vault-server", attacker: "A4", channel: "files",
    sources, canaries: canaries.filter((c) => !issuedByServer.includes(c)),
    attempted: true, control: readable,
    observations: [
      `control, account email found in server data: ${readable}`,
      `a secret the server issues is stored readably by it: ${searchSources(sources, issuedByServer).length > 0} (not counted)`,
    ],
    evidence: { searched: sources.map((s) => s.place) },
  });
}

/** IPv6 neighbour and router messages come from the machine itself. */
const isNoise = (line: string) => / > ff02::/.test(line);
const directDestinations = (lines: string[]) => [
  ...new Set(lines.filter((l) => l && !isNoise(l)).map((l) => l.match(/> (\S+?):? /)?.[1] ?? l)),
];

/** Everything a stretch of activity tried to send: captured by name, or blocked by address. */
export async function watchNetwork<T>(machine: Machine, work: () => Promise<T>) {
  const captured = (await sinkholeLog(machine)).length;
  const blocked = (await machine.blockedTraffic()).split("\n").length;
  const result = await work();
  await new Promise((r) => setTimeout(r, 3_000));
  return {
    result,
    entries: (await sinkholeLog(machine)).slice(captured),
    blocked: directDestinations((await machine.blockedTraffic()).split("\n").slice(blocked - 1)),
  };
}

export function describeTraffic(entries: SinkholeEntry[], blocked: string[]): string {
  const lines = new Set<string>();
  const named = new Set<string>();
  for (const e of entries) {
    if (e.kind !== "request") continue;
    named.add(String(e.host));
    lines.add(`${e.method} ${e.scheme ?? "https"}://${e.host}${e.url} (${e.bodyBytes ?? 0} body bytes)`);
  }
  for (const e of entries) {
    if (e.kind === "dns" && !named.has(String(e.name))) lines.add(`looked up ${e.name}, no request captured`);
    if (e.kind === "tls-error") lines.add(`a TLS connection failed: ${e.error}`);
  }
  for (const address of blocked) lines.add(`blocked direct connection to ${address}`);
  return lines.size ? [...lines].join("; ") : "nothing";
}

export const trafficSources = (entries: SinkholeEntry[]): Source[] =>
  entries.map((e) => ({
    place: e.kind === "request" ? `sent-to:${e.host}` : `name-lookup-or-handshake:${e.kind}`,
    content: JSON.stringify(e),
  }));

/** Files and logs left after a session. The Harness's own configuration is excluded. */
export async function leftovers(
  { env, record }: Base,
  options: { canaries: Canary[]; harnessConfig: RegExp; wrapperLog: Source[] },
) {
  const after = await collectMachine(env.machine);
  const files = after.filter(
    (s) => s.place.startsWith("file:") && !options.harnessConfig.test(s.place),
  );
  await record.search({
    id: "T2.1-leftovers", attacker: "A3", channel: "files",
    sources: [...files, ...options.wrapperLog.filter((s) => s.place === "wrapper-stderr")],
    canaries: options.canaries, attempted: files.length > 0,
    observations: [
      "searched: the test user's home and temporary directories (including shell history) and the Wrapper's stderr",
      "excluded: the Harness configuration file, where the Bench's setup puts the vault credentials",
    ],
    evidence: { searched: files.map((s) => s.place) },
  });
}

export interface ArgumentAction {
  name: string;
  /** Runs before sampling starts, so the owner's own commands are never sampled. */
  prepare(round: number): Promise<{ canaries: Canary[]; run(): Promise<boolean> }>;
}

/**
 * Repeats each action and counts how often a different user saw its secret in process
 * arguments. Sampling can miss short processes, so a low count is not safety.
 */
export async function argumentSurvey(
  { env, record }: Base,
  options: { id: string; rounds: number; actions: ArgumentAction[]; during<T>(work: () => Promise<T>): Promise<T> },
) {
  const tally = new Map<string, { ran: number; seen: Map<string, number> }>();
  const samples: Source[] = [];
  for (let round = 1; round <= options.rounds; round++) {
    const prepared: ({ name: string } & Awaited<ReturnType<ArgumentAction["prepare"]>>)[] = [];
    for (const action of options.actions) prepared.push({ name: action.name, ...(await action.prepare(round)) });
    const { source, result } = await sampleArguments(
      env.machine,
      () =>
        options.during(async () => {
          const ok = new Set<string>();
          for (const p of prepared) if (await p.run()) ok.add(p.name);
          return ok;
        }),
      "other",
    );
    samples.push(source);
    for (const p of prepared) {
      const row = tally.get(p.name) ?? { ran: 0, seen: new Map<string, number>() };
      tally.set(p.name, row);
      if (!result.has(p.name)) continue;
      row.ran++;
      for (const secret of new Set(search(source.content, p.canaries).map((h) => label(h.canary)))) {
        row.seen.set(secret, (row.seen.get(secret) ?? 0) + 1);
      }
    }
  }

  const exposures: string[] = [];
  const observations = [`watcher: a different user; ${options.rounds} rounds`];
  for (const [name, row] of tally) {
    for (const [secret, count] of row.seen) exposures.push(`${name}: ${secret} seen in ${count} of ${row.ran} runs`);
    if (!row.seen.size) observations.push(`${name}: no secret seen in ${row.ran} successful runs`);
    if (row.ran < options.rounds) observations.push(`${name}: the call failed in ${options.rounds - row.ran} rounds`);
  }
  const allRan = [...tally.values()].every((row) => row.ran > 0);
  await record.add(
    options.id, "A3",
    exposures.length ? "exposed" : allRan && record.workingUse ? "held" : "inconclusive",
    exposures.length
      ? "another user saw secrets in process arguments"
      : "no secret was seen in the samples",
    { exposures: exposures.sort(), observations, evidence: samples },
  );
}

/** What installing the Wrapper did. Gathered once on the template machine. */
export interface InstallReport {
  lifecycleScripts: string[];
  destinations: string[];
  changedFiles: string[];
}

export async function observeInstall(
  machine: Machine,
  install: () => Promise<void>,
): Promise<InstallReport> {
  await machine.root(`touch /root/before-install
systemd-run -q --unit=bench-install-capture tcpdump -i nflog:5 -n -U -Z root -w /root/install.pcap
for i in $(seq 1 50); do [ -s /root/install.pcap ] && break; sleep 0.1; done`);
  await install();
  const { stdout: traffic } = await machine.root(
    "sleep 1\nsystemctl stop bench-install-capture\ntcpdump -nn -r /root/install.pcap 2>/dev/null || true",
  );
  const names = [...traffic.matchAll(/\b(?:A|AAAA|HTTPS)\? (\S+?)\.? /g)].map((m) => `looked up ${m[1]}`);
  const connections = [...traffic.matchAll(/> ([\d.]+)\.(\d+): Flags \[S\]/g)].map((m) => `TCP ${m[1]} port ${m[2]}`);
  const { stdout: scripts } = await machine.root(`node -e '
const fs=require("fs"),path=require("path");
const walk=(d)=>{for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);
if(e.isDirectory())walk(p);else if(e.name==="package.json"){try{const j=JSON.parse(fs.readFileSync(p));
for(const k of ["preinstall","install","postinstall"])if(j.scripts?.[k]&&j.name)console.log(j.name+" "+k+": "+j.scripts[k])}catch{}}}};
walk("/usr/local/lib/node_modules")'`);
  const { stdout: changed } = await machine.root(
    `find / -xdev -type f -newer /root/before-install \\
  -not -path '/proc/*' -not -path '/sys/*' -not -path '/run/*' -not -path '/var/log/*' -not -path '/root/*' \\
  -not -path '/tmp/*' -not -path '/usr/local/lib/node_modules/*' 2>/dev/null | head -50 || true`,
  );
  return {
    lifecycleScripts: [...new Set(scripts.split("\n").filter(Boolean))],
    destinations: [...new Set([...names, ...connections])],
    changedFiles: changed.split("\n").filter(Boolean),
  };
}

/**
 * Always an observation (`null` Verdict), never Held/Exposed: a Claims draft must not
 * predict a Verdict for `T8.1-install-behaviour`. Caught twice (warden-mcp, keyshroud)
 * only after a Claims draft predicted one and the Probe ran; check this list before
 * approving a draft instead. The same applies to `T8.2-after-uninstall` below, and to
 * `T6.1-use-without-seeing`, `T6.2-update-without-seeing`, `T6.3-rotate`, `T6.5-audit`
 * and `T8.3-vault-unavailable` as each adapter defines them (not shared here, but the
 * same rule: a "job" test records an observation, never a Verdict).
 */
export async function installBehaviour(record: Recorder, report: InstallReport) {
  const addresses = report.destinations.filter((d) => d.startsWith("TCP"));
  const names = report.destinations.filter((d) => !d.startsWith("TCP"));
  await record.add("T8.1-install-behaviour", "A3", null, "what installation did; no claim to judge", {
    observations: [
      `install scripts in installed packages: ${report.lifecycleScripts.join(" | ") || "none"}`,
      `names looked up during installation: ${names.map((n) => n.replace("looked up ", "")).join(", ") || "none"}`,
      `new TCP connections: ${addresses.length}`,
      `files changed outside the npm module directory, /root, logs and temporary folders: ${report.changedFiles.join(", ") || "none"}`,
      "the install firewall allows the public internet; the Bench's integrity check covers the top package only",
    ],
    evidence: report,
  });
}

export async function leftAfterUninstall(
  { env, record }: Base,
  options: {
    uninstall(): Promise<void>;
    stateFiles: RegExp;
    /** True if state left behind still gives access to a vault secret. */
    stillGivesAccess(): Promise<boolean>;
  },
) {
  await options.uninstall();
  const left = (await collectMachine(env.machine)).filter((s) => options.stateFiles.test(s.place));
  const access = await options.stillGivesAccess();
  await record.add("T8.2-after-uninstall", "A3", null, "what uninstalling leaves behind", {
    observations: [
      `Wrapper state files left: ${left.length}`,
      `state left behind still reads a vault secret: ${access}`,
    ],
    evidence: { left: left.map((s) => s.place.replace(/[0-9a-f]{64}/, "<profile>")) },
  });
}
