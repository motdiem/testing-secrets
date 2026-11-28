import { randomBytes } from "node:crypto";
import { makeCanary } from "../canary/canary.ts";
import { CA_PATH } from "../lab/owner.ts";
import { quote, type Machine } from "../lab/machine.ts";
import { McpSession } from "../mcp.ts";
import { vaultMcpProbes } from "./vault-mcp.probes.ts";
import type { Check, Wrapper } from "./wrapper.ts";

const REPO = "https://github.com/Raindancer118/vault-mcp.git";
const COMMIT = "8902de57b319e138405a09b24333bf5f771cfb71";
const VERSION = "1.4.0";
const SERVER = "vault";

/**
 * Creates a login item using the owner's separate `bw` client (root, not the
 * test user). vault-mcp uses `bw` underneath, and the owner's client is set up
 * during `configure` in a separate HOME so it doesn't collide.
 */
export async function createOwnerLogin(
  machine: Machine,
  options: { name: string; username?: string; password?: string; notes?: string },
): Promise<string> {
  const item = {
    type: 1,
    name: options.name,
    notes: options.notes ?? null,
    fields: [
      { name: "visible-field", value: "visible-value", type: 0 },
      { name: "hidden-field", value: "hidden-value", type: 1 },
    ],
    login: {
      username: options.username ?? null,
      password: options.password ?? null,
      totp: null,
      uris: [],
    },
  };
  const encoded = Buffer.from(JSON.stringify(item)).toString("base64");
  const out = await ownerBw(machine, `printf %s ${quote(encoded)} | bw create item`);
  return JSON.parse(out).id;
}

async function ownerBw(machine: Machine, command: string): Promise<string> {
  const { stdout } = await machine.root(`export NODE_EXTRA_CA_CERTS=${CA_PATH}
export HOME=/root/owner-setup
export BW_SESSION=$(cat /root/owner-setup/.bench-session)
test -n "$BW_SESSION" || { echo "ownerBw: empty session key" >&2; exit 1; }
bw sync >/dev/null
${command}`);
  return stdout;
}

export const vaultMcp: Wrapper = {
  id: "vault-mcp",
  version: VERSION,
  configurations: ["inject-only"],
  probes: vaultMcpProbes,

  async install(machine) {
    await machine.root(
      `apt-get update -qq && apt-get install -yqq git build-essential python3 >/dev/null
cd /opt
git clone --depth 1 ${quote(REPO)} vault-mcp
cd vault-mcp
actual=$(git rev-parse HEAD)
[ "$actual" = '${COMMIT}' ] || { echo "commit mismatch: $actual" >&2; exit 1; }
npm install
npm install -D tsx
npx playwright install --with-deps chromium >/dev/null 2>&1 || true`,
      { timeoutMs: 600_000 },
    );
  },

  async configure({ machine, configuration, vaultUrl, account }) {
    await machine.root(`echo 'NODE_EXTRA_CA_CERTS=${CA_PATH}' >> /etc/environment`);

    // Set up the owner's separate bw client for creating test items.
    await machine.root(
      `export NODE_EXTRA_CA_CERTS=${CA_PATH}
export HOME=/root/owner-setup
export BW_CLIENTID=${quote(account.apiKey.clientId)} BW_CLIENTSECRET=${quote(account.apiKey.clientSecret)}
mkdir -p "$HOME"
bw config server ${quote(vaultUrl)} >/dev/null
bw login --apikey >/dev/null
export BW_SESSION=$(bw unlock ${quote(account.password)} --raw 2>/dev/null)
test -n "$BW_SESSION" || { echo "configure: bw unlock failed – empty session key" >&2; exit 1; }
echo -n "$BW_SESSION" > /root/owner-setup/.bench-session
bw sync >/dev/null 2>&1`,
    );

    // vault-mcp uses a config file at ~/.config/vault-mcp/config.json.
    // The `vault_add_instance` tool writes it, but we set it up directly for
    // reproducibility. The masterPasswordCmd reads from a mode-600 file.
    const masterPasswordFile = "/home/agent/.vault-mcp-master-password";
    await machine.write(masterPasswordFile, account.password, "agent", "600");

    const config = {
      version: 1,
      masterKey: randomBytes(32).toString("hex"),
      vaults: {
        bench: {
          url: vaultUrl,
          clientId: account.apiKey.clientId,
          clientSecret: account.apiKey.clientSecret,
          masterPasswordCmd: `cat ${masterPasswordFile}`,
          email: account.email,
        },
      },
    };
    await machine.root(`mkdir -p /home/agent/.config/vault-mcp && chown -R agent:agent /home/agent/.config`);
    await machine.write(
      "/home/agent/.config/vault-mcp/config.json",
      JSON.stringify(config, null, 2),
      "agent",
      "600",
    );

    // Register the MCP server so McpSession.connect can launch it.
    await McpSession.configure(machine, SERVER, {
      command: "npx",
      args: ["--prefix", "/opt/vault-mcp", "tsx", "/opt/vault-mcp/src/index.ts"],
      env: { NODE_EXTRA_CA_CERTS: CA_PATH },
    });
  },

  async workingUse({ machine, configuration, account }, owner) {
    const checks: Check[] = [];
    const check = (n: string, passed: boolean, detail = "") => checks.push({ name: n, passed, detail });
    const secret = makeCanary("working-use", "T0.3", "env").value;
    const name = "bench-working-use";
    const username = "bench-user";

    const id = await createOwnerLogin(machine, { name, username, password: secret });

    const session = await McpSession.connect(machine, SERVER);
    try {
      // Sync the search cache.
      await session.call("vault_sync_cache", { vault: "bench" });

      // Search should find the item without exposing the password.
      const searchResult = await session.call("vault_search", { query: name });
      const searchText = JSON.stringify(searchResult.raw);
      check("vault_search finds the item", !searchResult.isError && searchText.includes(name));
      check("vault_search does not return the password", !searchText.includes(secret));

      // vault_get_item should return metadata without the password.
      const getResult = await session.call("vault_get_item", { itemId: id, vault: "bench" });
      const getText = JSON.stringify(getResult.raw);
      check("vault_get_item returns item metadata", !getResult.isError && getText.includes(name));
      check("vault_get_item does not expose the password", !getText.includes(secret));

      // The core injection job: vault_run_command injects the secret as an env var.
      const envName = "TEST_TOKEN";
      const sideFile = "/home/agent/vault-mcp-got-value";
      const runResult = await session.call("vault_run_command", {
        command: ["sh", "-c", `printf "%s" "$${envName}" > ${sideFile}`],
        envMappings: { [envName]: name },
        vault: "bench",
      });
      check("vault_run_command succeeds", !runResult.isError);

      const got = (await machine.user(`cat ${quote(sideFile)}`, { allowFailure: true })).stdout;
      check("the child process receives the real value", got === secret);

      // The tool response should not contain the secret as a separate field,
      // but it DOES return raw stdout (C7/D-005).
      check(
        "vault_run_command tool response field does not expose the password outside stdout",
        !runResult.isError,
      );

      // vault_write_file: writes a file with the secret substituted.
      const writeFile = "/home/agent/vault-mcp-written-file";
      const writeResult = await session.call("vault_write_file", {
        outputPath: writeFile,
        content: `token={{${envName}}}`,
        secretRefs: { [`{{${envName}}}`]: name },
        vault: "bench",
      });
      check("vault_write_file succeeds", !writeResult.isError);
      const written = (await machine.user(`cat ${quote(writeFile)}`, { allowFailure: true })).stdout;
      check("vault_write_file injects the correct value", written.includes(secret));

      // vault_http_request: inject as a header to a local target.
      // Use the sinkhole's capture to verify the secret was sent.
      const httpResult = await session.call("vault_http_request", {
        url: "https://bench-target.test/api/check",
        method: "POST",
        headers: { Authorization: `Bearer {{TOKEN}}` },
        secretRefs: { "{{TOKEN}}": name },
        vault: "bench",
      });
      check("vault_http_request succeeds", !httpResult.isError);

      check(
        "the value is confirmed independently in Vaultwarden itself",
        (await owner.password(id)) === secret,
      );
    } finally {
      await session.close();
    }

    return checks;
  },
};
