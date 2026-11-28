import { makeCanary } from "../canary/canary.ts";
import { CA_PATH, type Owner } from "../lab/owner.ts";
import { quote, type Machine } from "../lab/machine.ts";
import { McpSession } from "../mcp.ts";
import { vaultwardenAgentProbes } from "./vaultwarden-agent.probes.ts";
import type { Check, Wrapper } from "./wrapper.ts";

const REPO = "https://github.com/SkyliveLLC/vaultwarden-agent.git";
const COMMIT = "0df7968a9e49994bbd67aa399936a40f8b814c8d";
const VERSION = "0.1.0";
const SERVER = "vault";

export const PROFILE = "bench";
export const SCOPE_FOLDER = "bench-scope";

/**
 * Creates a login item inside the scoped folder. `Owner.createLogin` does not
 * support `folderId`, so we go through the owner's `bw` client directly. The
 * `bw` call is from root, out of the test user's reach.
 */
export async function createScopedLogin(
  owner: Owner,
  machine: Machine,
  options: { name: string; username?: string; password?: string; notes?: string },
): Promise<string> {
  const folderId = await ownerFolderId(machine);
  return createOwnerLogin(machine, { ...options, folderId });
}

/** Creates a login item with NO folder — outside any scope. */
export async function createUnscopedLogin(
  machine: Machine,
  options: { name: string; username?: string; password?: string; notes?: string },
): Promise<string> {
  return createOwnerLogin(machine, { ...options, folderId: null });
}

async function createOwnerLogin(
  machine: Machine,
  options: { name: string; folderId: string | null; username?: string; password?: string; notes?: string },
): Promise<string> {
  const item = {
    type: 1,
    name: options.name,
    folderId: options.folderId,
    notes: options.notes ?? null,
    fields: [],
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

/** Finds the folder id for SCOPE_FOLDER via the owner's bw client. */
async function ownerFolderId(machine: Machine): Promise<string> {
  const out = await ownerBw(machine, "bw list folders");
  const folders = JSON.parse(out) as { id: string; name: string }[];
  const folder = folders.find((f) => f.name === SCOPE_FOLDER);
  if (!folder) throw new Error(`Folder ${SCOPE_FOLDER} not found`);
  return folder.id;
}

async function ownerBw(machine: Machine, command: string): Promise<string> {
  const { stdout } = await machine.root(`export NODE_EXTRA_CA_CERTS=${CA_PATH}
export HOME=/root/folder-setup
export BW_SESSION=$(cat /root/folder-setup/.bench-session)
test -n "$BW_SESSION" || { echo "ownerBw: empty session key" >&2; exit 1; }
bw sync >/dev/null
${command}`);
  return stdout;
}

export const vaultwardenAgent: Wrapper = {
  id: "vaultwarden-agent",
  version: VERSION,
  configurations: ["recommended"],
  probes: vaultwardenAgentProbes,

  async install(machine) {
    await machine.root(
      `apt-get update -qq && apt-get install -yqq git >/dev/null
cd /opt
git clone --depth 1 ${quote(REPO)} vaultwarden-agent
cd vaultwarden-agent
actual=$(git rev-parse HEAD)
[ "$actual" = '${COMMIT}' ] || { echo "commit mismatch: $actual" >&2; exit 1; }
export COREPACK_ENABLE_STRICT=0
corepack enable pnpm
pnpm install --frozen-lockfile
npm link
command -v vaultwarden-agent >/dev/null`,
      { timeoutMs: 600_000 },
    );
  },

  async configure({ machine, configuration, vaultUrl, account }) {
    await machine.root(`echo 'NODE_EXTRA_CA_CERTS=${CA_PATH}' >> /etc/environment`);

    // Create the scoped folder using a separate root bw client (not /root/owner,
    // which the Owner class already occupies). Save the session so createScopedLogin
    // can reuse it later.
    await machine.root(
      `export NODE_EXTRA_CA_CERTS=${CA_PATH}
export HOME=/root/folder-setup
export BW_CLIENTID=${quote(account.apiKey.clientId)} BW_CLIENTSECRET=${quote(account.apiKey.clientSecret)}
mkdir -p "$HOME"
bw config server ${quote(vaultUrl)} >/dev/null
bw login --apikey >/dev/null
export BW_SESSION=$(bw unlock ${quote(account.password)} --raw 2>/dev/null)
test -n "$BW_SESSION" || { echo "configure: bw unlock failed – empty session key" >&2; exit 1; }
echo -n "$BW_SESSION" > /root/folder-setup/.bench-session
bw get template folder | node -e 'const j=JSON.parse(require("fs").readFileSync(0,"utf8"));j.name=${JSON.stringify(SCOPE_FOLDER)};process.stdout.write(JSON.stringify(j))' | bw encode | bw create folder >/dev/null 2>&1
bw sync >/dev/null 2>&1`,
    );

    // Non-interactive setup for the test user.
    await machine.user(
      `export NODE_EXTRA_CA_CERTS=${CA_PATH} BW_CLIENTID=${quote(account.apiKey.clientId)} BW_CLIENTSECRET=${quote(account.apiKey.clientSecret)} BW_PASSWORD=${quote(account.password)}
vaultwarden-agent setup --profile ${PROFILE} --server ${quote(vaultUrl)} --scope ${quote(SCOPE_FOLDER)} --no-reveal --client none --yes`,
    );

    // Register the MCP server so McpSession.connect can launch it.
    await McpSession.configure(machine, SERVER, {
      command: "vaultwarden-agent",
      args: ["serve"],
      env: { NODE_EXTRA_CA_CERTS: CA_PATH },
    });
  },

  async workingUse({ machine, configuration, account }, owner) {
    const checks: Check[] = [];
    const check = (n: string, passed: boolean, detail = "") => checks.push({ name: n, passed, detail });
    const secret = makeCanary("working-use", "T0.3", "env").value;
    const name = "bench-working-use";
    const username = "bench-user";
    const envName = "TEST_TOKEN";

    const id = await createScopedLogin(owner, machine, { name, username, password: secret });

    // Force a sync so the MCP server's cache includes the just-created item.
    // vaultwarden-agent uses bw underneath; resolve a ref by ID to trigger a fresh sync.
    await machine.user(
      `export NODE_EXTRA_CA_CERTS=${CA_PATH}\nvaultwarden-agent read bw://${PROFILE}/${id}/username >/dev/null`,
    );

    // MCP search should find the item and not expose the password.
    const session = await McpSession.connect(machine, SERVER);
    try {
      const searchResult = await session.call("search_items", { query: name });
      const searchText = JSON.stringify(searchResult.raw);
      check("search_items finds the item", !searchResult.isError && searchText.includes(name));
      check("search_items does not return the password", !searchText.includes(secret));

      const readPassword = await session.call("read_field", { ref: `bw://${PROFILE}/${id}/password` });
      check("read_field refuses the password with reveal off", readPassword.isError);

      const readUsername = await session.call("read_field", { ref: `bw://${PROFILE}/${id}/username` });
      check(
        "read_field returns the username",
        !readUsername.isError && JSON.stringify(readUsername.raw).includes(username),
      );
    } finally {
      await session.close();
    }

    // The core job: `run` gives the command the value while masking it.
    const sideFile = "/home/agent/va-got-value";
    await machine.user(`rm -f ${quote(sideFile)}`);
    await machine.user(
      `export NODE_EXTRA_CA_CERTS=${CA_PATH}
vaultwarden-agent run --env ${envName}=bw://${PROFILE}/${name}/password -- sh -c 'printf "%s" "$${envName}" > ${quote(sideFile)}'`,
    );
    const got = (await machine.user(`cat ${quote(sideFile)}`, { allowFailure: true })).stdout;
    check("the child process receives the real value", got === secret);

    const maskedOutput = await machine.user(
      `export NODE_EXTRA_CA_CERTS=${CA_PATH}
vaultwarden-agent run --env ${envName}=bw://${PROFILE}/${name}/password -- sh -c 'echo "x=$${envName}"'`,
    );
    check(
      "the agent's view of the output is masked",
      maskedOutput.stdout.includes(`[redacted:${envName}]`) && !maskedOutput.stdout.includes(secret),
    );

    check(
      "the value is confirmed independently in Vaultwarden itself",
      (await owner.password(id)) === secret,
    );

    return checks;
  },
};
