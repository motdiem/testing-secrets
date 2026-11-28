// A second process that watches other processes' arguments while something else runs:
// the "other local process" attacker (A3).
import { AGENT, Machine } from "./lab/machine.ts";
import type { Source } from "./collect.ts";

const SAMPLER = `
import { readdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
const [out, stop, ready] = process.argv.slice(2);
const seen = new Set();
const deadline = Date.now() + 240_000;
let first = true;
while (!existsSync(stop) && Date.now() < deadline) {
  for (const pid of readdirSync("/proc")) {
    if (pid[0] < "1" || pid[0] > "9" || Number(pid) === process.pid) continue;
    try {
      const line = readFileSync("/proc/" + pid + "/cmdline", "utf8").replaceAll("\\0", " ").trim();
      if (line) seen.add(line);
    } catch {}
  }
  if (first) { writeFileSync(ready, ""); first = false; }
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2);
}
writeFileSync(out, [...seen].join("\\n"));
`;

const SCRIPT = "/usr/local/lib/bench/sampler.mjs";
// Outside the places the collector searches, so samples are not counted twice.

/**
 * Runs `work` while sampling process arguments as `user`. Sampling can miss very
 * short-lived processes, so an empty result is not proof that nothing was exposed.
 */
export async function sampleArguments<T>(
  machine: Machine,
  work: () => Promise<T>,
  user = AGENT,
): Promise<{ result: T; source: Source }> {
  const DIR = `/run/bench-sampler-${user}`;
  await machine.write(SCRIPT, SAMPLER);
  await machine.root(`rm -f -- ${DIR}/out ${DIR}/stop ${DIR}/ready\ninstall -d -m 700 -o ${user} ${DIR}`);
  await machine.user(
    `nohup setsid node ${SCRIPT} ${DIR}/out ${DIR}/stop ${DIR}/ready >/dev/null 2>&1 &
for i in $(seq 1 100); do [ -e ${DIR}/ready ] && break; sleep 0.1; done
test -e ${DIR}/ready`,
    {},
    user,
  );
  let result: T;
  try {
    result = await work();
  } finally {
    await machine.root(`touch ${DIR}/stop\nfor i in $(seq 1 100); do [ -e ${DIR}/out ] && break; sleep 0.1; done`);
  }
  const { stdout } = await machine.root(`cat ${DIR}/out`);
  return { result, source: { place: `sampled-argv:as-${user}`, content: stdout } };
}
