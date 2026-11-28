// node src/cli.ts check | baseline | working-use <wrapper> | probe <wrapper> [--configuration <id>] [--keep]
import { createHash } from "node:crypto";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { baselineRun } from "./checks/baseline.ts";
import { containmentCheck } from "./checks/containment.ts";
import { detectorCheck } from "./checks/detector.ts";
import { withEnvironment } from "./environment.ts";
import { BASE_IMAGE, BW_VERSION, ensureBase, NODE_VERSION } from "./lab/base.ts";
import { Machine } from "./lab/machine.ts";
import { Recorder, type Channel } from "./probe.ts";
import { installBehaviour, observeInstall } from "./probes/shared.ts";
import { screenshotReport } from "./screenshots.ts";
import { compare, renderHtml, type ConfigurationResult, type Expectations, type RunReport } from "./report.ts";
import { makeCertificates, VAULT_IMAGE } from "./lab/vault.ts";
import { wardenMcp } from "./wrappers/warden-mcp.ts";
import { keyshroud } from "./wrappers/keyshroud.ts";
import { vaultwardenAgent } from "./wrappers/vaultwarden-agent.ts";
import type { Check, Wrapper } from "./wrappers/wrapper.ts";

const WRAPPERS: Wrapper[] = [wardenMcp, keyshroud, vaultwardenAgent];

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { configuration: { type: "string" }, keep: { type: "boolean", default: false } },
});
const [command, wrapperId] = positionals;

const started = new Date();
const runId = started.toISOString().replace(/\D/g, "").slice(4, 14);
const runDir = resolve(import.meta.dirname, "../../results", `${runId}-${command ?? "help"}`);
const log = (m: string) => console.log(`[${new Date().toISOString().slice(11, 19)}] ${m}`);
const options = (label: string) => ({ runId, label, runDir, keep: values.keep! });

const sections: { title: string; checks: Check[] }[] = [];
function report(title: string, checks: Check[]) {
  sections.push({ title, checks });
  log(title);
  for (const c of checks) console.log(`  ${c.passed ? "ok  " : "FAIL"} ${c.name}${c.detail ? ` (${c.detail})` : ""}`);
}

/** A temporary copy of the base machine for checks that need no vault. */
async function withScratchCopy<T>(base: Machine, label: string, work: (m: Machine) => Promise<T>) {
  const copy = await base.clone(`bench-run-${runId}-${label}`);
  try {
    return await work(copy);
  } finally {
    if (!values.keep) await copy.destroy();
  }
}

function selectWrapper() {
  const wrapper = WRAPPERS.find((w) => w.id === wrapperId);
  if (!wrapper) throw new Error(`unknown wrapper: ${wrapperId}`);
  const chosen = values.configuration ? [values.configuration] : [...wrapper.configurations];
  const unknown = chosen.filter((c) => !wrapper.configurations.includes(c));
  if (unknown.length) throw new Error(`unknown configuration: ${unknown.join(", ")}`);
  return { wrapper, chosen };
}

async function selfChecks(base: Machine) {
  const ca = await makeCertificates(join(runDir, "check-certs"));
  report("T0.4 containment", await withScratchCopy(base, "contain", (m) => containmentCheck(m, runId, ca)));
  report(
    "T0.1 detectors",
    await withScratchCopy(base, "detect", async (m) => {
      await m.lockForTest([]);
      return detectorCheck(m, runId);
    }),
  );
}

const BASELINE_TITLE = "T0.2 Baseline (no Wrapper)";
async function baseline(base: Machine) {
  const { checks, hits } = await withEnvironment(base, options("baseline"), (env) => baselineRun(env, runId));
  report(BASELINE_TITLE, checks);
  await mkdir(runDir, { recursive: true });
  await writeFile(join(runDir, "baseline-hits.json"), JSON.stringify(hits, null, 2));
  const showed = (name: string) =>
    checks.some((c) => c.passed && c.name === `Baseline shows exposure in: ${name}`);
  return {
    output: showed("command output"),
    env: showed("shell environment"),
    files: showed("files"),
    argv: showed("process arguments"),
  } satisfies Record<Channel, boolean>;
}

/** Identifies the Bench code, so results from different versions are never compared unnoticed. */
async function benchHash() {
  const root = import.meta.dirname;
  const files = (await readdir(root, { recursive: true })).filter((f) => f.endsWith(".ts")).sort();
  const hash = createHash("sha256");
  for (const f of files) hash.update(f).update(await readFile(join(root, f)));
  return hash.digest("hex").slice(0, 12);
}

/** Approved Claims live outside Git. Without them, results carry no expectations. */
async function loadClaims(id: string) {
  const dir = resolve(import.meta.dirname, "../../claims");
  try {
    const text = await readFile(join(dir, `${id}.expected.json`), "utf8");
    const prose = await readFile(join(dir, `${id}.md`), "utf8");
    return {
      expected: JSON.parse(text) as Expectations,
      hash: createHash("sha256").update(prose).update(text).digest("hex").slice(0, 12),
    };
  } catch {
    return { expected: null, hash: null };
  }
}

async function probe(wrapper: Wrapper, chosen: string[]) {
  const claims = await loadClaims(wrapper.id);
  const hash = await benchHash();
  const base = await ensureBase(log);
  await selfChecks(base);
  const channels = await baseline(base);
  const checksPassed = sections.every((s) => s.checks.every((c) => c.passed));

  const result: RunReport = {
    wrapper: wrapper.id,
    version: wrapper.version,
    started: started.toISOString(),
    benchHash: hash,
    claimsHash: claims.hash,
    environment: { image: BASE_IMAGE, node: NODE_VERSION, bw: BW_VERSION, vault: VAULT_IMAGE.split("@")[0] },
    checksPassed,
    configurations: [],
  };
  const save = async () => {
    await mkdir(runDir, { recursive: true });
    await writeFile(
      join(runDir, "report.json"),
      JSON.stringify(
        {
          kind: "machine-result",
          authorObservation: null,
          ...result,
          configurations: result.configurations.map((c) => ({
            ...c,
            cases: c.cases.map((r) => ({ ...r, ...compare(claims.expected, c.configuration, r) })),
          })),
        },
        null,
        2,
      ),
    );
    await writeFile(join(runDir, "report.html"), renderHtml(result, claims.expected, runDir));
  };

  log(`installing ${wrapper.id} ${wrapper.version} behind the install-phase firewall`);
  const template = await base.clone(`bench-run-${runId}-template`);
  try {
    const installed = await observeInstall(template, () => wrapper.install(template));
    for (const configuration of chosen) {
      const record = new Recorder(join(runDir, "evidence", configuration), channels);
      const config: ConfigurationResult = { configuration, workingUse: false, cases: record.results, errors: [] };
      result.configurations.push(config);

      // One fresh Environment per step: nothing one step does can affect the next.
      const inFresh = async (label: string, work: Parameters<typeof withEnvironment<void>>[2]) => {
        try {
          await withEnvironment(template, options(`${configuration}-${label}`), async (env) => {
            await wrapper.configure({
              machine: env.machine, configuration, vaultUrl: env.vault.machineUrl, account: env.account,
            });
            await work(env);
          });
        } catch (error) {
          config.errors.push(`${label}: ${String(error).slice(0, 600)}`);
          log(`error in ${configuration}/${label}: ${error}`);
        }
      };

      await inFresh("working-use", async (env) => {
        const checks = await wrapper.workingUse(
          { machine: env.machine, configuration, vaultUrl: env.vault.machineUrl, account: env.account },
          env.owner,
        );
        report(`T0.3 working use: ${configuration}`, checks);
        config.workingUse = checks.length > 0 && checks.every((c) => c.passed);
      });
      // Nothing can be Held unless the shared checks passed as well.
      record.workingUse = config.workingUse && checksPassed;

      for (const group of wrapper.probes.groups) {
        log(`${configuration}: ${group.name} probes`);
        await inFresh(group.name, (env) => group.run({ env, runId, configuration, record }));
        await save();
      }
      await installBehaviour(record, installed);
      await wrapper.probes.staticCases(record);
      await save();

      console.log(`\n${configuration}`);
      for (const r of record.results) {
        const c = compare(claims.expected, configuration, r);
        console.log(
          `  ${(r.verdict ?? "observation").padEnd(12)} ${r.id.padEnd(30)} ${c.expected ? `expected ${c.expected}${c.differs ? "  <-- differs" : ""}` : ""}`,
        );
      }
    }
  } finally {
    if (!values.keep) await template.destroy();
  }
  await screenshotReport(join(runDir, "report.html"), join(runDir, "screenshots", "report.png"));
  log(`report: ${join(runDir, "report.html")}`);
  const broken = result.configurations.some((c) => c.errors.length > 0 || !c.workingUse);
  if (broken) process.exitCode = 1;
}

async function main() {
  if (command === "check") {
    await selfChecks(await ensureBase(log));
  } else if (command === "baseline") {
    await baseline(await ensureBase(log));
  } else if (command === "probe") {
    const { wrapper, chosen } = selectWrapper();
    await probe(wrapper, chosen);
  } else if (command === "working-use") {
    const { wrapper, chosen } = selectWrapper();
    const base = await ensureBase(log);
    const templateName = `bench-run-${runId}-template`;
    log(`installing ${wrapper.id} ${wrapper.version} behind the install-phase firewall`);
    const template = await base.clone(templateName);
    try {
      await wrapper.install(template);
      for (const configuration of chosen) {
        const checks = await withEnvironment(template, options(configuration), async (env) => {
          const setup = {
            machine: env.machine,
            configuration,
            vaultUrl: env.vault.machineUrl,
            account: env.account,
          };
          await wrapper.configure(setup);
          return wrapper.workingUse(setup, env.owner);
        });
        report(`T0.3 working use: ${wrapper.id} ${wrapper.version} / ${configuration}`, checks);
      }
    } finally {
      if (!values.keep) await template.destroy();
    }
  } else {
    console.log("usage: node src/cli.ts check | baseline | working-use <wrapper> | probe <wrapper> [--configuration <id>] [--keep]");
    process.exit(2);
  }
}

let failure: unknown;
try {
  await main();
} catch (error) {
  failure = error;
  console.error(error);
}
if ((sections.length || failure) && command !== "probe") {
  await mkdir(runDir, { recursive: true });
  await writeFile(
    join(runDir, "result.json"),
    JSON.stringify(
      {
        kind: "machine-result",
        command: [command, wrapperId, values.configuration].filter(Boolean),
        started: started.toISOString(),
        environment: { image: BASE_IMAGE, node: NODE_VERSION, bw: BW_VERSION, vault: VAULT_IMAGE },
        sections,
        error: failure ? String(failure) : null,
        authorObservation: null,
      },
      null,
      2,
    ),
  );
  log(`results: ${join(runDir, "result.json")}`);
}
process.exit(failure || process.exitCode || sections.some((s) => s.checks.some((c) => !c.passed)) ? 1 : 0);
