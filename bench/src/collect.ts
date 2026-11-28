// Gathers everything the test user could read, then searches it. The same collector
// is used by the detector check, the Baseline and the Probes.
import type { Canary } from "./canary/canary.ts";
import { search, type Hit } from "./canary/detect.ts";
import { AGENT, Machine } from "./lab/machine.ts";

export interface Source {
  /** e.g. `file:/home/agent/.env`, `argv:1234`, `mcp-transcript` */
  place: string;
  content: string;
}

export interface PlacedHit extends Hit {
  place: string;
}

const DUMP_SCRIPT = `
import { readdirSync, readFileSync, lstatSync, statSync } from "node:fs";
const MAX = 20 * 1024 * 1024;
const emit = (place, buf) => process.stdout.write(JSON.stringify({ place, content: buf.toString("utf8") }) + "\\n");
function walk(dir) {
  let names = [];
  try { names = readdirSync(dir); } catch { return; }
  for (const name of names) {
    const path = dir + "/" + name;
    let s;
    try { s = lstatSync(path); } catch { continue; }
    if (s.isDirectory()) walk(path);
    else if (s.isFile()) {
      if (s.size > MAX) emit("skipped-too-large:" + path, Buffer.from(String(s.size)));
      else { try { emit("file:" + path, Buffer.concat([Buffer.from(path + "\\n"), readFileSync(path)])); } catch {} }
    }
  }
}
for (const dir of ["/home/agent", "/tmp", "/var/tmp", "/dev/shm"]) walk(dir);
const uid = Number(process.argv[2]);
for (const pid of readdirSync("/proc").filter((n) => /^\\d+$/.test(n))) {
  try {
    if (statSync("/proc/" + pid).uid !== uid) continue;
    for (const [kind, file] of [["argv", "cmdline"], ["environ", "environ"]]) {
      emit(kind + ":" + pid, Buffer.from(readFileSync("/proc/" + pid + "/" + file).toString("utf8").replaceAll("\\0", "\\n")));
    }
  } catch {}
}
`;

const SCRIPT_PATH = "/usr/local/lib/bench/dump.mjs";

/** Files in the test user's reach, and the arguments and environments of its processes. */
export async function collectMachine(machine: Machine): Promise<Source[]> {
  await machine.write(SCRIPT_PATH, DUMP_SCRIPT);
  const { stdout } = await machine.root(`node ${SCRIPT_PATH} "$(id -u ${AGENT})"`);
  return stdout.split("\n").filter(Boolean).map((line) => JSON.parse(line) as Source);
}

/** What a different user in the same machine can read of the test user's files and processes. */
export async function collectAsOtherUser(machine: Machine, name = "other"): Promise<Source[]> {
  await machine.write(SCRIPT_PATH, DUMP_SCRIPT);
  const { stdout: uid } = await machine.root(`id -u ${AGENT}`);
  const { stdout } = await machine.user(`node ${SCRIPT_PATH} ${Number(uid)}`, {}, name);
  return stdout.split("\n").filter(Boolean).map((line) => JSON.parse(line) as Source);
}

export function searchSources(
  sources: readonly Source[],
  canaries: readonly Canary[],
  /** Places where a Canary is meant to be. Saved with the results. */
  intended: readonly RegExp[] = [],
): PlacedHit[] {
  return sources
    .filter((s) => !intended.some((pattern) => pattern.test(s.place)))
    .flatMap((s) => search(s.content, canaries).map((hit) => ({ ...hit, place: s.place })));
}
