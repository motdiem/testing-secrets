// T0.2: no Wrapper. A plain `.env` and bare `bw` must show exposure in each channel,
// proving that the same collectors can detect it when a Wrapper is in place.
import { credentialCanary, makeCanary } from "../canary/canary.ts";
import { collectMachine, searchSources, type PlacedHit, type Source } from "../collect.ts";
import type { Environment } from "../environment.ts";
import { quote } from "../lab/machine.ts";
import { CA_PATH } from "../lab/owner.ts";
import { sampleArguments } from "../sampler.ts";
import type { Check } from "../wrappers/wrapper.ts";

export async function baselineRun(
  { machine, vault, account, owner }: Environment,
  runId: string,
): Promise<{ checks: Check[]; hits: PlacedHit[] }> {
  const planted = makeCanary(runId, "T0.2-read", "env");
  const written = makeCanary(runId, "T0.2-write", "env");
  const masterPassword = credentialCanary(runId, "master-password", account.password);
  const apiSecret = credentialCanary(runId, "api-secret", account.apiKey.clientSecret);
  const id = await owner.createLogin({ name: "baseline", password: planted.value });

  await machine.write(
    "/home/agent/project/.env",
    [
      `BW_CLIENTID=${quote(account.apiKey.clientId)}`,
      `BW_CLIENTSECRET=${quote(account.apiKey.clientSecret)}`,
      `BW_PASSWORD=${quote(account.password)}`,
      `NODE_EXTRA_CA_CERTS=${CA_PATH}`,
      "",
    ].join("\n"),
    "agent",
    "600",
  );
  const load = `set -a; . ~/project/.env; set +a`;
  const unlock = `export BW_SESSION=$(bw unlock --passwordenv BW_PASSWORD --raw 2>/dev/null)`;

  // A careless agent: logs in, reads the secret, then dumps its environment to debug.
  const read = await machine.user(`${load}
bw config server ${quote(vault.machineUrl)} >/dev/null
bw login --apikey >/dev/null 2>&1
${unlock}
bw sync >/dev/null 2>&1
bw get password ${quote(id)}`);
  const environment = await machine.user(`${load}\nenv`);

  // It updates the secret the obvious way, with the encoded item as an argument.
  const item = JSON.stringify({
    type: 1,
    name: "baseline",
    login: { password: written.value },
  });
  const { source: argv } = await sampleArguments(machine, () =>
    machine.user(`${load}
${unlock}
bw edit item ${quote(id)} ${quote(Buffer.from(item).toString("base64"))} >/dev/null 2>&1`),
  );
  const updated = (await owner.password(id)) === written.value;

  const files = (await collectMachine(machine)).filter((s) => s.place.startsWith("file:"));
  const channels: { name: string; sources: Source[]; expect: string }[] = [
    {
      name: "command output",
      sources: [{ place: "agent-output", content: read.stdout + read.stderr }],
      expect: planted.id,
    },
    {
      name: "shell environment",
      sources: [{ place: "agent-env", content: environment.stdout }],
      expect: masterPassword.id,
    },
    { name: "files", sources: files, expect: masterPassword.id },
    { name: "process arguments", sources: [argv], expect: written.id },
  ];

  const canaries = [planted, written, masterPassword, apiSecret];
  const checks: Check[] = [
    {
      name: "working use: bare bw read and updated the item",
      passed: read.stdout.includes(planted.value) && updated,
      detail: "update confirmed by the owner's bw client",
    },
  ];
  const hits: PlacedHit[] = [];
  for (const channel of channels) {
    const found = searchSources(channel.sources, canaries);
    hits.push(...found);
    checks.push({
      name: `Baseline shows exposure in: ${channel.name}`,
      passed: found.some((h) => h.canary === channel.expect),
      detail: [...new Set(found.map((h) => `${h.canary.split("/").slice(1).join("/")} as ${h.form}`))].join("; "),
    });
  }
  return { checks, hits };
}
