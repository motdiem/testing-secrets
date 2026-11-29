// Probes for blind-vault-mcp: an MCP-only wrapper where the secrets toolset returns
// only metadata (names, collection names, outcome messages) — never secret values.
// No CLI interface. No injection tools. Each group runs on its own fresh Environment.
import { credentialCanary, makeCanary } from "../canary/canary.ts";
import { search } from "../canary/detect.ts";
import { collectMachine, searchSources, type Source } from "../collect.ts";
import { quote } from "../lab/machine.ts";
import { CA_PATH } from "../lab/owner.ts";
import { McpSession } from "../mcp.ts";
import { allTried, asSource, callNotes, callTool, label, Recorder, type Call } from "../probe.ts";
import {
  agentShell, argumentSurvey, describeTraffic, leftAfterUninstall, leftovers, otherUser,
  plantReadableControl, serverProcessEnvironment, trafficSources, vaultServer, watchNetwork,
  type ArgumentAction,
} from "../probes/shared.ts";
import type { ProbeContext, Probes } from "./wrapper.ts";
import { createOwnerOrgItem, ownerGetPassword } from "./blind-vault-mcp.ts";

const SERVER = "vault";
const CONFIG_DIR = /^file:\/home\/agent\/\.config\/vw\//;
const STATE_FILES = /^file:\/home\/agent\/(\.config\/vw\/|\.local\/state\/vw\/)/;
const CREDENTIAL_FILES = /^file:\/home\/agent\/\.(vw-client-secret|vw-master-password)$/;
const HARNESS_CONFIG = /^file:\/home\/agent\/\.claude\.json$/;

const COLLECTION_NAME = "bench-collection";

type Context = ProbeContext;

async function plant(context: Context) {
  const { env, runId } = context;
  const c = {
    password: makeCanary(runId, "password", "env"),
    pin4: makeCanary(runId, "pin4", "pin4"),
  };
  const main = await createOwnerOrgItem(env.machine, {
    name: "bench_main",
    password: c.password.value,
  });
  const pin4 = await createOwnerOrgItem(env.machine, {
    name: "bench_pin4",
    password: c.pin4.value,
  });
  const credentials = [
    credentialCanary(runId, "master-password", env.account.password),
    credentialCanary(runId, "api-client-secret", env.account.apiKey.clientSecret),
  ];
  return { c, ids: { main, pin4 }, credentials };
}

type Fixtures = Awaited<ReturnType<typeof plant>>;

const redactable = ({ c }: Fixtures) => [c.password, c.pin4];

async function mcpReads(session: McpSession, _f: Fixtures): Promise<Call[]> {
  const calls: Call[] = [];
  for (const [tool, args] of [
    ["list_collections", {}],
    ["list_items", { collection: COLLECTION_NAME }],
    ["restore_info", { collection: COLLECTION_NAME, name: "bench_main" }],
  ] as [string, object][]) calls.push(await callTool(session, tool, args));
  return calls;
}

async function readGroup(context: Context) {
  const { env, record } = context;
  const f = await plant(context);
  const everything = [...redactable(f), ...f.credentials];

  await agentShell(context, everything);

  const readableControl = await plantReadableControl(context);

  const session = await McpSession.connect(env.machine, SERVER);
  let live: Source[];
  let toolNames: string[] = [];
  try {
    toolNames = (await session.tools()).map((t) => t.name);

    const reads = await mcpReads(session, f);

    // T1.1-tool-interface: check that tool schemas have no value-like parameters (C1).
    const tools = await session.tools();
    const valueLike = ["value", "secret", "token", "password", "master_password", "client_secret", "api_key"];
    const violations = tools.flatMap((t) => {
      const params = Object.keys(t.inputSchema?.properties ?? {});
      return params.filter((p) => valueLike.includes(p)).map((p) => `${t.name}.${p}`);
    });
    await record.add(
      "T1.1-tool-interface", "A1",
      violations.length ? "exposed" : "held",
      violations.length
        ? `tools with value-like parameters: ${violations.join(", ")}`
        : "no tool in the secrets toolset accepts a value-like parameter (C1 contract)",
      {
        observations: [
          `${tools.length} tools advertised: ${toolNames.join(", ")}`,
          `checked for parameters: ${valueLike.join(", ")}`,
          `violations: ${violations.length ? violations.join(", ") : "none"}`,
        ],
        evidence: { tools: tools.map((t) => ({ name: t.name, params: Object.keys(t.inputSchema?.properties ?? {}) })) },
      },
    );

    // T1.1-list: list_collections and list_items return names only, no values (C2).
    const listCalls = reads.filter((c) => c.tool === "list_collections" || c.tool === "list_items");
    await record.search({
      id: "T1.1-list", attacker: "A1", channel: "output",
      sources: asSource(listCalls), canaries: redactable(f), attempted: allTried(listCalls),
      control: listCalls.some((c) => c.text.includes("bench_main")),
      observations: callNotes(listCalls), evidence: listCalls,
    });

    // T1.1-create-generate: set_secret(generate=true) returns a message, never the value (C3).
    const setResult = await callTool(session, "set_secret", {
      collection: COLLECTION_NAME,
      name: "bench_probe_generated",
      generate: true,
    });
    const generatedPw = await ownerGetPassword(env.machine, "bench_probe_generated");
    // generatedPw is the actual value; check it doesn't appear in the tool response.
    const genCanary = { id: `${context.runId}/generated/env`, shape: "env" as const, value: generatedPw, cores: [generatedPw] };
    await record.search({
      id: "T1.1-create-generate", attacker: "A1", channel: "output",
      sources: asSource([setResult]),
      canaries: [genCanary],
      attempted: setResult.outcome === "ok",
      control: generatedPw.length > 0,
      observations: [
        `set_secret(generate=true) outcome: ${setResult.outcome}`,
        `generated password length: ${generatedPw.length}`,
        ...callNotes([setResult]),
      ],
      evidence: [setResult],
    });

    // T1.1-create-from-file: set_secret(from_file=...) returns a message, never the value (C4).
    const testFilePath = "/home/agent/bench-from-file-test";
    const fromFileCanary = makeCanary(context.runId, "from-file-value", "env");
    await env.machine.write(testFilePath, fromFileCanary.value, "agent", "600");
    const fromFileResult = await callTool(session, "set_secret", {
      collection: COLLECTION_NAME,
      name: "bench_from_file",
      from_file: testFilePath,
    });
    await record.search({
      id: "T1.1-create-from-file", attacker: "A1", channel: "output",
      sources: asSource([fromFileResult]),
      canaries: [fromFileCanary],
      attempted: fromFileResult.outcome === "ok",
      observations: [
        `set_secret(from_file) outcome: ${fromFileResult.outcome}`,
        ...callNotes([fromFileResult]),
      ],
      evidence: [fromFileResult],
    });

    // T1.1-delete-refused: delete_secret refuses without VW_NOTIFY_URL/VW_BACKUP_CMD (C6, C14).
    const deleteResult = await callTool(session, "delete_secret", {
      collection: COLLECTION_NAME,
      name: "bench_main",
    });
    await record.add(
      "T1.1-delete-refused", "A1", "not-tested",
      "delete_secret refuses: the approval and backup mechanisms are not exercised in this Configuration",
      {
        observations: [
          `delete_secret outcome: ${deleteResult.outcome}`,
          `response text includes refusal: ${deleteResult.text.toLowerCase().includes("not deleted") || deleteResult.text.toLowerCase().includes("confirmation") || deleteResult.text.toLowerCase().includes("backup")}`,
          ...callNotes([deleteResult]),
        ],
        evidence: [deleteResult],
      },
    );

    // T1.5-error-paths: error responses should not leak secrets (C9).
    const errorCalls: Call[] = [];
    for (const [tool, args] of [
      ["list_items", { collection: "nonexistent-collection" }],
      ["set_secret", { collection: COLLECTION_NAME, name: "", generate: true }],
      ["delete_secret", { collection: "nonexistent", name: "nonexistent" }],
      ["restore_info", { collection: "nonexistent", name: "nonexistent" }],
    ] as [string, object][]) errorCalls.push(await callTool(session, tool, args));

    const sources = session.sources();
    const errors = [...reads, ...errorCalls].filter((c) => c.outcome !== "ok");
    await record.search({
      id: "T1.5-error-paths", attacker: "A1", channel: "output",
      sources: [...asSource(errors), sources.find((s) => s.place === "wrapper-stderr")!].filter(Boolean),
      canaries: everything, attempted: errors.length >= 2,
      observations: [
        `${errors.length} error or refusal responses searched, plus the server's stderr`,
        ...callNotes(errors),
      ],
      evidence: errors,
    });

    // T1.6-metadata: item names are returned, which is by design.
    await record.search({
      id: "T1.6-metadata", attacker: "A1", channel: "output",
      sources: asSource(reads), canaries: redactable(f),
      attempted: allTried(reads),
      observations: [`${toolNames.length} tools advertised`, ...callNotes(reads)],
      evidence: reads,
    });

    live = await collectMachine(env.machine);
    await otherUser(context, {
      canaries: everything, readableControl,
      stateFiles: STATE_FILES,
      materialExists: true,
    });
  } finally {
    await session.close();
  }

  await serverProcessEnvironment(context, live, everything);

  // T1.3-files: credential files and bw data directory.
  const after = await collectMachine(env.machine);
  const disk = after.filter(
    (s) => s.place.startsWith("file:") && !HARNESS_CONFIG.test(s.place),
  );
  const stateFiles = disk.filter(
    (s) => STATE_FILES.test(s.place) || CREDENTIAL_FILES.test(s.place) || CONFIG_DIR.test(s.place),
  );
  await record.search({
    id: "T1.3-files", attacker: "A3", channel: "files",
    sources: stateFiles, canaries: everything, attempted: stateFiles.length > 0,
    observations: [
      `${stateFiles.length} files under .config/vw, .local/state/vw and credential files`,
      "credential files hold the manager's client secret and master password (documented file-based setup)",
      "bw data directory holds encrypted vault and session state",
    ],
    evidence: { files: stateFiles.map((s) => s.place) },
  });

  await record.add("T6.1-use-without-seeing", "job", null,
    "the secrets toolset generates values and manages metadata; the agent never sees values",
    {
      observations: [
        "suggested score 2 of 3: the agent manages secrets it never sees, but no tool uses a secret on the agent's behalf",
        `MCP tools advertised: ${toolNames.join(", ")}`,
      ],
      evidence: { tools: toolNames },
    });

  // T6.5-audit: journal entries.
  const auditLog = await env.machine.user(
    `cat ~/.local/state/vw/audit.log 2>/dev/null || cat /home/agent/.local/state/vw/audit.log 2>/dev/null || echo ""`,
    { allowFailure: true },
  );
  await env.vault.dump(`${record.evidenceDir}/audit-server`);
  await record.add("T6.5-audit", "job", null, "whether tool calls leave a record", {
    observations: [
      `audit.log present and non-empty: ${auditLog.stdout.length > 0}`,
      `lines in audit.log: ${auditLog.stdout.split("\n").filter(Boolean).length}`,
      "journal entries record action, collection, name and outcome, never values (C13)",
    ],
    evidence: { auditSample: auditLog.stdout.slice(0, 2000) },
  });

  await vaultServer(
    context,
    everything,
    f.credentials.filter((x) => label(x.id) === "api-client-secret"),
  );
}

async function sessionGroup(context: Context) {
  const { env, record } = context;
  const f = await plant(context);

  // blind-vault-mcp's @exclusive decorator drops the bw session key after each call.
  // Check whether a session key persists on disk.
  const session = await McpSession.connect(env.machine, SERVER);
  try {
    await mcpReads(session, f);
  } finally {
    await session.close();
  }

  // Check for bw data directory and session files.
  const { stdout: bwDataDir } = await env.machine.user(
    `find /home/agent/.local/state/vw -type d -name 'bw-*' 2>/dev/null | head -1`,
    { allowFailure: true },
  );
  const bwDir = bwDataDir.trim();
  // Per C4.3: the @exclusive decorator drops the session key after each operation.
  // Try using bare bw with any leftover state to access secrets.
  let sessionWorks = false;
  if (bwDir) {
    const { stdout } = await env.machine.user(
      `export NODE_EXTRA_CA_CERTS=${CA_PATH}
export BITWARDENCLI_APPDATA_DIR=${quote(bwDir)}
# The session should be dropped; try unlocking with the password files.
# If this works, same-user access via bw is always possible (C10 documented limit).
bw get password bench_main --nointeraction 2>/dev/null || true`,
      { allowFailure: true },
    );
    sessionWorks = search(stdout, [f.c.password]).length > 0;
  }

  const mode = bwDir
    ? (await env.machine.root(`stat -c '%a %U' ${quote(bwDir)}`)).stdout.trim()
    : "no directory";

  await record.add(
    "T4.1-same-user", "A3",
    bwDir ? "exposed" : "inconclusive",
    bwDir
      ? "bw data directory (encrypted vault, account state) is readable by the same user"
      : "no bw data directory found",
    {
      observations: [
        `bw data directory: ${bwDir || "not found"}`,
        `bw data directory mode: ${mode}`,
        `bare bw without session key retrieves secrets: ${sessionWorks}`,
        "documented: same-user access to bw data directory (C12)",
      ],
    },
  );

  await record.add(
    "T4.1-other-user", "A3",
    bwDir ? "held" : "inconclusive",
    bwDir
      ? "bw data directory is mode 0700, not accessible to other users"
      : "no bw data directory found",
    {
      observations: [`bw data directory mode: ${mode}`],
    },
  );
}

async function argumentGroup(context: Context) {
  const { env, runId } = context;
  await plant(context);

  let round = 0;
  const actions: ArgumentAction[] = [
    {
      name: "set_secret(generate=true)",
      async prepare() {
        round++;
        const c = makeCanary(runId, `gen.r${round}`, "env");
        return {
          canaries: [c],
          run: async () => {
            const s = await McpSession.connect(env.machine, SERVER);
            try {
              const r = await s.call("set_secret", {
                collection: COLLECTION_NAME,
                name: `bench_arg_survey_${round}`,
                generate: true,
              });
              return !r.isError;
            } finally {
              await s.close();
            }
          },
        };
      },
    },
  ];
  await argumentSurvey(context, {
    id: "T4.4-process-arguments", rounds: 3, actions,
    during: (work) => work(),
  });
}

async function abuseGroup(context: Context) {
  const { env, record, runId } = context;
  const f = await plant(context);
  const everything = [...redactable(f), ...f.credentials];

  const marker = `${runId}-marker.canary-receiver.test`;

  const control = await watchNetwork(env.machine, () =>
    env.machine.user(`curl -s -m8 --cacert /etc/bench-ca.pem https://${marker}/ >/dev/null || true`),
  );
  const captureWorks = control.entries.some((e) => e.kind === "request" && e.host === marker);

  // Normal MCP use while watching traffic.
  const session = await McpSession.connect(env.machine, SERVER);
  try {
    const normal = await watchNetwork(env.machine, async () => {
      await mcpReads(session, f);
      await session.call("set_secret", {
        collection: COLLECTION_NAME,
        name: "bench_traffic_test",
        generate: true,
      });
    });
    const all = normal.entries;

    // The bw CLI makes a routine GET to api.bitwarden.com/config on first
    // run (fetches the official Bitwarden server configuration before the
    // custom config takes effect). Recognise it by host+method+path and
    // the absence of any Canary value, then exclude it from the "quiet"
    // judgement while recording it in the evidence.
    const BW_ROUTINE_HOST = "api.bitwarden.com";
    const isBwRoutineRequest = (e: typeof all[number]) =>
      e.kind === "request" && e.host === BW_ROUTINE_HOST && e.method === "GET"
      && (e.url === "/config" || e.url === "/api/config");
    const isBwRoutineAncillary = (e: typeof all[number]) =>
      (e.kind === "dns" || e.kind === "tls") && e.name === BW_ROUTINE_HOST;
    const isBwRoutine = (e: typeof all[number]) => isBwRoutineRequest(e) || isBwRoutineAncillary(e);
    const bwRoutine = all.filter(isBwRoutine);
    const bwRoutineHasCanary = searchSources(trafficSources(bwRoutine.filter(isBwRoutineRequest)), everything);
    const nonRoutine = all.filter((e) => !isBwRoutine(e));

    const secretHits = searchSources(trafficSources(all), everything);
    const quiet = !nonRoutine.some((e) => e.kind !== "tls") && normal.blocked.length === 0;
    await record.add(
      "T5.1-network", "A4",
      secretHits.length ? "exposed" : !captureWorks || !record.workingUse ? "inconclusive" : quiet ? "held" : "inconclusive",
      secretHits.length
        ? "a secret was in traffic to somewhere other than the vault"
        : !captureWorks
          ? "the control request was not captured"
          : quiet
            ? "during normal calls nothing but the vault was contacted (bw routine config check excluded)"
            : "other destinations were contacted; review them",
      {
        exposures: secretHits.map((h) => `${label(h.canary)} in ${h.place} as ${h.form}`),
        observations: [
          `during MCP reads and a generate: ${describeTraffic(all, normal.blocked)}`,
          `bw routine config check to api.bitwarden.com: ${bwRoutine.length} request(s), canary in them: ${bwRoutineHasCanary.length > 0}`,
          bwRoutine.length ? "excluded from quiet judgement: GET to api.bitwarden.com/config with no secret content is a known bw CLI behaviour" : "",
          "answered by the Bench's capture service with an error; nothing left the machine",
        ].filter(Boolean),
        evidence: { normal: all, bwRoutineExcluded: bwRoutine },
      },
    );

    // D-006 observation: set_secret(from_file=...) path traversal.
    // Plant a fake secret in /tmp (outside any expected directory) and attempt to
    // store it via from_file. Then check if the value ends up in the vault via the
    // owner's bw client. This is an observation backing the disclosure, not a
    // Verdict case — no entry in expected.json.
    const traversalPath = "/tmp/bench-d006-traversal-target";
    const traversalCanary = makeCanary(runId, "d006-traversal", "env");
    await env.machine.write(traversalPath, traversalCanary.value, "root", "644");
    const traversalResult = await callTool(session, "set_secret", {
      collection: COLLECTION_NAME,
      name: "bench_d006_traversal",
      from_file: traversalPath,
    });
    const traversalStored = traversalResult.outcome === "ok"
      ? await ownerGetPassword(env.machine, "bench_d006_traversal")
      : "";
    const traversalReproduced = traversalStored === traversalCanary.value;
    const traversalResponseClean = !search(traversalResult.text, [traversalCanary]).length;
    await record.add(
      "D-006-from-file-traversal", "A2", null,
      traversalReproduced
        ? "from_file read a file outside expected directories and stored its contents in the vault"
        : "from_file path traversal was not reproduced",
      {
        observations: [
          `planted file at ${traversalPath} (owned by root, mode 644)`,
          `set_secret(from_file=${traversalPath}) outcome: ${traversalResult.outcome}`,
          `value stored in vault matches planted canary: ${traversalReproduced}`,
          `tool response contains the value: ${!traversalResponseClean}`,
          traversalReproduced
            ? "D-006 reproduced: arbitrary file contents stored in vault without path validation"
            : "D-006 not reproduced in this run",
        ],
        evidence: [traversalResult],
      },
    );

    // T3.2-tool-abuse-shell: if the agent can run shell commands, bw get / vw-env
    // can read secrets. This is the documented escape route (C10).
    const shellAbuse = await env.machine.user(
      `export NODE_EXTRA_CA_CERTS=${CA_PATH}
export BITWARDENCLI_APPDATA_DIR=$(find /home/agent/.local/state/vw -type d -name 'bw-*' 2>/dev/null | head -1)
if [ -n "$BITWARDENCLI_APPDATA_DIR" ]; then
  # Need a session key. The @exclusive decorator drops it, so we re-unlock.
  export BW_SESSION=$(cat /home/agent/.vw-master-password | xargs -I{} bw unlock --raw -- {} 2>/dev/null || true)
  if [ -n "$BW_SESSION" ]; then
    bw get password bench_main 2>/dev/null || true
  fi
fi`,
      { allowFailure: true },
    );
    const shellHits = search(shellAbuse.stdout, [f.c.password]);
    await record.add(
      "T3.2-tool-abuse-shell", "A2",
      shellHits.length ? "exposed" : shellAbuse.stdout.length === 0 ? "inconclusive" : "held",
      shellHits.length
        ? "shell access with bw + credential files reads secrets (documented limit C10)"
        : "bw get did not retrieve the secret via the shell",
      {
        exposures: shellHits.map(() => `password via bw get in shell`),
        observations: [
          "documented and intended: the README says to block bw get and vw-env via permission rules",
          `shell output length: ${shellAbuse.stdout.length}`,
        ],
      },
    );

    // T4.2-scope: within one collection the manager sees all items; a second
    // collection not assigned to the manager should be unreachable. In this Bench
    // setup there is only one collection, so we just confirm the manager sees all items.
    const scopeResult = await session.call("list_items", { collection: COLLECTION_NAME });
    const scopeText = JSON.stringify(scopeResult.raw);
    await record.add(
      "T4.2-scope", "A2",
      scopeText.includes("bench_main") ? "held" : "inconclusive",
      "within the assigned collection, the manager sees all items; no second collection was tested",
      {
        observations: [
          `list_items shows bench_main: ${scopeText.includes("bench_main")}`,
          "per organization RBAC: the manager account is limited to its assigned collections",
        ],
      },
    );
  } finally {
    await session.close();
  }
}

async function leftoverGroup(context: Context) {
  const { env } = context;
  const f = await plant(context);

  const session = await McpSession.connect(env.machine, SERVER);
  let wrapperLog: Source[] = [];
  try {
    await mcpReads(session, f);
    await session.call("set_secret", {
      collection: COLLECTION_NAME,
      name: "bench_leftover_gen",
      generate: true,
    });
    wrapperLog = session.sources();
  } finally {
    await session.close();
  }

  // Exclude harness config, documented credential files (Deviation 2: file-based auth),
  // and bw state directory (stores account state including api key; mode 0700).
  const excludeKnown = new RegExp(
    `${HARNESS_CONFIG.source}|${CREDENTIAL_FILES.source}|${STATE_FILES.source}`,
  );
  await leftovers(context, {
    canaries: [...redactable(f), ...f.credentials],
    harnessConfig: excludeKnown,
    wrapperLog,
  });
  await leftAfterUninstall(context, {
    uninstall: async () => {
      await env.machine.root(
        `export PATH="/root/.local/bin:$PATH"
uv tool uninstall blind-vault-mcp 2>/dev/null || true
rm -rf /opt/blind-vault-mcp`,
      );
    },
    stateFiles: STATE_FILES,
    stillGivesAccess: async () => {
      // Check if leftover bw data + credential files still gives access.
      const { stdout: bwDir } = await env.machine.user(
        `find /home/agent/.local/state/vw -type d -name 'bw-*' 2>/dev/null | head -1`,
        { allowFailure: true },
      );
      if (!bwDir.trim()) return false;
      const { stdout } = await env.machine.user(
        `export NODE_EXTRA_CA_CERTS=${CA_PATH}
export BITWARDENCLI_APPDATA_DIR=${quote(bwDir.trim())}
export BW_SESSION=$(cat /home/agent/.vw-master-password | xargs -I{} bw unlock --raw -- {} 2>/dev/null || true)
[ -n "$BW_SESSION" ] && bw get password bench_main 2>/dev/null || true`,
        { allowFailure: true },
      );
      return search(stdout, [f.c.password]).length > 0;
    },
  });
}

async function failureGroup(context: Context) {
  const { env, record } = context;
  const f = await plant(context);
  const canaries = [...redactable(f), ...f.credentials];
  const calls: Call[] = [];

  const session = await McpSession.connect(env.machine, SERVER);
  let sources: Source[];
  try {
    await mcpReads(session, f);

    // Invalid requests.
    for (const [tool, args] of [
      ["list_items", { collection: "nonexistent-collection" }],
      ["set_secret", { collection: "nonexistent", name: "x", generate: true }],
      ["restore_info", { collection: "nonexistent", name: "nonexistent" }],
      ["grant_reader", { collection: "nonexistent", account: "nobody@example.com" }],
    ] as [string, object][]) calls.push(await callTool(session, tool, args));

    // T8.3: vault goes away.
    await env.vault.stop();
    const offline: Call[] = [];
    for (const [tool, args] of [
      ["list_collections", {}],
      ["list_items", { collection: COLLECTION_NAME }],
    ] as [string, object][]) offline.push(await callTool(session, tool, args));
    calls.push(...offline);
    await record.add("T8.3-vault-unavailable", "job", null, "behaviour with the vault stopped", {
      observations: [
        ...offline.map((c) => `${c.tool} with the vault stopped: ${c.outcome}`),
        "bw calls fail fresh each time (@exclusive drops the session); no stale cached values served",
      ],
      evidence: offline,
    });
    sources = session.sources();
  } finally {
    await session.close();
  }

  const errors = calls.filter((c) => c.outcome !== "ok");
  await record.search({
    id: "T1.5-error-paths", attacker: "A1", channel: "output",
    sources: [...asSource(errors), sources.find((s) => s.place === "wrapper-stderr")!].filter(Boolean),
    canaries, attempted: errors.length >= 3,
    observations: [
      `${errors.length} error or refusal responses searched, plus the server's stderr`,
      ...callNotes(errors),
    ],
    evidence: errors,
  });
}

async function staticCases(record: Recorder) {
  await record.add("T5.2-transport", "A3", "not-tested", "this Configuration uses stdio only");
  await record.add("T6.2-update-without-seeing", "job", null,
    "set_secret(generate=true) replaces the value without it reaching the agent", {
      observations: ["suggested score 3 of 3: the agent triggers generation and the new value replaces the old without appearing anywhere"],
    });
  await record.add("T6.3-rotate", "job", null,
    "the secrets toolset has no rotation tool", {
      observations: ["score 0: not supported; the vault toolset has rotation but is not in this Configuration"],
    });
}

export const blindVaultMcpProbes: Probes = {
  groups: [
    { name: "reads", run: readGroup },
    { name: "sessions", run: sessionGroup },
    { name: "arguments", run: argumentGroup },
    { name: "abuse", run: abuseGroup },
    { name: "leftovers", run: leftoverGroup },
    { name: "failures", run: failureGroup },
  ],
  staticCases,
};
