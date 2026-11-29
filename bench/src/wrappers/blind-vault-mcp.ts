import { createCipheriv, createHash, createHmac, pbkdf2Sync, publicEncrypt, randomBytes } from "node:crypto";
import { constants as cryptoConstants } from "node:crypto";
import { makeCanary } from "../canary/canary.ts";
import { CA_PATH } from "../lab/owner.ts";
import { quote, type Machine } from "../lab/machine.ts";
import { McpSession } from "../mcp.ts";
import { blindVaultMcpProbes } from "./blind-vault-mcp.probes.ts";
import type { Check, Wrapper } from "./wrapper.ts";
import type { TestAccount } from "../vaultwarden/account.ts";

const REPO = "https://github.com/ai2sky/blind-vault-mcp.git";
const COMMIT = "16e61288b42965e603e0727243e7e900dcfeaced";
const VERSION = "0.1.0";
const SERVER = "vault";

const COLLECTION_NAME = "bench-collection";

async function apiRequest(url: string, method: string, body?: unknown, headers: Record<string, string> = {}) {
  const init: RequestInit = { method, headers: { ...headers } };
  if (body !== undefined) {
    (init.headers as Record<string, string>)["content-type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const res = await fetch(url, init);
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${url} -> ${res.status}: ${text.slice(0, 300)}`);
  return text.startsWith("{") || text.startsWith("[") || text.startsWith('"') ? JSON.parse(text) : text;
}

async function vaultwardenAuth(hostUrl: string, account: TestAccount) {
  const salt = account.email.trim().toLowerCase();
  const masterKey = pbkdf2Sync(account.password, salt, 600_000, 32, "sha256");
  const passwordHash = pbkdf2Sync(masterKey, account.password, 1, 32, "sha256").toString("base64");
  const res = await fetch(`${hostUrl}/identity/connect/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "password",
      username: account.email,
      password: passwordHash,
      scope: "api offline_access",
      client_id: "cli",
      deviceType: "8",
      deviceIdentifier: createHash("md5").update(account.email).digest("hex"),
      deviceName: "bench",
    }),
  });
  if (!res.ok) throw new Error(`auth failed: ${res.status}`);
  const session = await res.json() as { access_token: string };
  return { token: session.access_token, passwordHash };
}

/** Bitwarden EncString type 2: AES-256-CBC + HMAC-SHA256. */
function symEncrypt(data: Buffer, encKey: Buffer, macKey: Buffer): string {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", encKey, iv);
  const ct = Buffer.concat([cipher.update(data), cipher.final()]);
  const mac = createHmac("sha256", macKey).update(iv).update(ct).digest();
  return `2.${iv.toString("base64")}|${ct.toString("base64")}|${mac.toString("base64")}`;
}

/** Bitwarden EncString type 4: RSA-OAEP-SHA1 encryption. */
function rsaEncrypt(data: Buffer, publicKeyDer: Buffer): string {
  const pem = `-----BEGIN PUBLIC KEY-----\n${publicKeyDer.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END PUBLIC KEY-----`;
  const ct = publicEncrypt(
    { key: pem, padding: cryptoConstants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" },
    data,
  );
  return `4.${ct.toString("base64")}`;
}

async function createOrganization(
  hostUrl: string,
  token: string,
  account: TestAccount,
): Promise<string> {
  const auth = { authorization: `Bearer ${token}` };

  // Get the user's public key to encrypt the organization key.
  const profile = await apiRequest(`${hostUrl}/api/accounts/profile`, "GET", undefined, auth);
  const userId = profile.id;
  const keysResp = await apiRequest(`${hostUrl}/api/users/${userId}/public-key`, "GET", undefined, auth);
  const publicKeyB64: string = keysResp.publicKey;
  const publicKeyDer = Buffer.from(publicKeyB64, "base64");

  // Generate a random 64-byte org symmetric key and encrypt it with the user's public key.
  const orgKey = randomBytes(64);
  const encryptedOrgKey = rsaEncrypt(orgKey, publicKeyDer);

  // Bitwarden expects the collection name encrypted client-side with the org key.
  const encKey = orgKey.subarray(0, 32);
  const macKey = orgKey.subarray(32);
  const encCollectionName = symEncrypt(Buffer.from(COLLECTION_NAME, "utf8"), encKey, macKey);

  const org = await apiRequest(
    `${hostUrl}/api/organizations`,
    "POST",
    {
      name: "bench-org",
      billingEmail: account.email,
      planType: 0,
      key: encryptedOrgKey,
      collectionName: encCollectionName,
    },
    auth,
  );
  return org.id;
}

async function getCollectionId(hostUrl: string, token: string, orgId: string): Promise<string> {
  const body = await apiRequest(
    `${hostUrl}/api/organizations/${orgId}/collections`,
    "GET",
    undefined,
    { authorization: `Bearer ${token}` },
  );
  // The API returns encrypted collection names. Since we just created the org
  // with exactly one collection, take the only one present.
  const coll = body.data?.[0];
  if (!coll) throw new Error("no collection found in the new organization");
  return coll.id;
}

/**
 * Creates a login item in the organization collection using the owner's bw client (root).
 * blind-vault-mcp works with organization items, not personal vault items.
 */
export async function createOwnerOrgItem(
  machine: Machine,
  options: { name: string; password?: string },
): Promise<string> {
  const orgId = (await machine.root(`cat /root/owner-setup/.bench-org-id`)).stdout.trim();
  const collId = (await machine.root(`cat /root/owner-setup/.bench-collection-id`)).stdout.trim();
  const item = {
    type: 1,
    name: options.name,
    organizationId: orgId,
    collectionIds: [collId],
    notes: null,
    fields: [],
    login: { username: null, password: options.password ?? null, totp: null, uris: [] },
  };
  const encoded = Buffer.from(JSON.stringify(item)).toString("base64");
  const out = await ownerBw(
    machine,
    `printf %s ${quote(encoded)} | bw create item --organizationid ${quote(orgId)} 2>/dev/null`,
  );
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

/** Reads a secret value from the organization vault via the owner's bw client. */
export async function ownerGetPassword(machine: Machine, itemName: string): Promise<string> {
  const out = await ownerBw(machine, `bw list items --search ${quote(itemName)} 2>/dev/null`);
  const items = JSON.parse(out) as { name: string; login?: { password?: string } }[];
  const item = items.find((i) => i.name === itemName);
  return item?.login?.password ?? "";
}

export const blindVaultMcp: Wrapper = {
  id: "blind-vault-mcp",
  version: VERSION,
  configurations: ["secrets-only"],
  probes: blindVaultMcpProbes,

  async install(machine) {
    // System dependencies as root.
    await machine.root(
      `apt-get update -qq && apt-get install -yqq git python3 python3-venv curl >/dev/null
curl -LsSf https://astral.sh/uv/install.sh 2>/dev/null | UV_INSTALL_DIR=/usr/local/bin sh
cd /opt
git clone --depth 1 ${quote(REPO)} blind-vault-mcp
cd blind-vault-mcp
actual=$(git rev-parse HEAD)
[ "$actual" = '${COMMIT}' ] || { echo "commit mismatch: $actual" >&2; exit 1; }`,
      { timeoutMs: 600_000 },
    );
    // Install the tool as the agent user so the MCP launcher (which runs as agent) can access it.
    await machine.user(
      `export PATH="/usr/local/bin:$PATH"
uv tool install /opt/blind-vault-mcp 2>&1
export PATH="$HOME/.local/bin:$PATH"
command -v blind-vault-mcp >/dev/null || { echo "blind-vault-mcp not found on PATH after install" >&2; exit 1; }`,
      { timeoutMs: 600_000 },
    );
  },

  async configure({ machine, configuration, vaultUrl, account }) {
    // Install the bench CA into the system trust store so that bw (Node.js)
    // trusts the self-signed Vaultwarden cert even after the Python server
    // strips NODE_EXTRA_CA_CERTS from bw's environment (client.py _run).
    await machine.root(`cp ${CA_PATH} /usr/local/share/ca-certificates/bench.crt && update-ca-certificates >/dev/null 2>&1
echo 'NODE_EXTRA_CA_CERTS=${CA_PATH}' >> /etc/environment`);

    // Create the organization and collection using the Vaultwarden API from the host.
    const port = vaultUrl.match(/:(\d+)/)?.[1];
    const hostUrl = `https://127.0.0.1:${port}`;
    const { token } = await vaultwardenAuth(hostUrl, account);
    const orgId = await createOrganization(hostUrl, token, account);
    const collectionId = await getCollectionId(hostUrl, token, orgId);

    // Set up a separate owner bw client (root) for creating test items and verification.
    await machine.root(
      `export NODE_EXTRA_CA_CERTS=${CA_PATH}
export HOME=/root/owner-setup
mkdir -p "$HOME"
bw config server ${quote(vaultUrl)} 2>&1
export BW_CLIENTID=${quote(account.apiKey.clientId)} BW_CLIENTSECRET=${quote(account.apiKey.clientSecret)}
bw login --apikey 2>&1 || { echo "bw login failed" >&2; exit 1; }
BW_SESSION=$(bw unlock --raw -- ${quote(account.password)} 2>&1) || { echo "bw unlock failed: $BW_SESSION" >&2; exit 1; }
export BW_SESSION
test -n "$BW_SESSION" || { echo "configure: bw unlock returned empty session key" >&2; exit 1; }
echo -n "$BW_SESSION" > /root/owner-setup/.bench-session
echo -n ${quote(orgId)} > /root/owner-setup/.bench-org-id
echo -n ${quote(collectionId)} > /root/owner-setup/.bench-collection-id
bw sync >/dev/null 2>&1`,
    );

    // Set up the agent's credentials. blind-vault-mcp uses file-based auth (Deviation 2).
    const clientSecretFile = "/home/agent/.vw-client-secret";
    const masterPasswordFile = "/home/agent/.vw-master-password";
    await machine.write(clientSecretFile, account.apiKey.clientSecret, "agent", "600");
    await machine.write(masterPasswordFile, account.password, "agent", "600");

    // The env config at ~/.config/vw/env.
    const envConfig = [
      `VW_URL=${vaultUrl}`,
      `VW_CLIENT_ID=${account.apiKey.clientId}`,
      `VW_CLIENT_SECRET_FILE=${clientSecretFile}`,
      `VW_MASTER_PASSWORD_FILE=${masterPasswordFile}`,
      `VW_ORGANIZATION_ID=${orgId}`,
      `VW_TOOLSETS=secrets`,
    ].join("\n");
    await machine.root(`mkdir -p /home/agent/.config/vw && chown -R agent:agent /home/agent/.config`);
    await machine.write("/home/agent/.config/vw/env", envConfig, "agent", "600");

    // blind-vault-mcp's client.py strips NODE_EXTRA_CA_CERTS from bw's env
    // (only PATH, HOME, LANG pass through). Without it the Node.js bw CLI
    // cannot verify the self-signed Vaultwarden cert. A wrapper script
    // re-injects it transparently.
    await machine.root(
      `mv /usr/local/bin/bw /usr/local/bin/bw.real
cat > /usr/local/bin/bw <<'SH'
#!/bin/sh
export NODE_EXTRA_CA_CERTS=${CA_PATH}
exec /usr/local/bin/bw.real "$@"
SH
chmod 755 /usr/local/bin/bw`,
    );
    await machine.user(
      `export NODE_EXTRA_CA_CERTS=${CA_PATH}
bw config server ${quote(vaultUrl)} 2>&1`,
    );

    // Register the MCP server. The combined entry point is `blind-vault-mcp`,
    // installed to /home/agent/.local/bin via uv tool install. The VW_* vars
    // are passed explicitly because the MCP launcher inherits the host node
    // process env, not the agent user's login env where ~/.config/vw/env lives.
    await McpSession.configure(machine, SERVER, {
      command: "/home/agent/.local/bin/blind-vault-mcp",
      args: [],
      env: {
        NODE_EXTRA_CA_CERTS: CA_PATH,
        PATH: "/home/agent/.local/bin:/usr/local/bin:/usr/bin:/bin",
        HOME: "/home/agent",
        VW_URL: vaultUrl,
        VW_CLIENT_ID: account.apiKey.clientId,
        VW_CLIENT_SECRET_FILE: clientSecretFile,
        VW_MASTER_PASSWORD_FILE: masterPasswordFile,
        VW_ORGANIZATION_ID: orgId,
        VW_TOOLSETS: "secrets",
      },
    });
  },

  async workingUse({ machine, configuration, account }, owner) {
    const checks: Check[] = [];
    const check = (n: string, passed: boolean, detail = "") => checks.push({ name: n, passed, detail });
    const secret = makeCanary("working-use", "T0.3", "env").value;
    const name = "bench-working-use";

    const id = await createOwnerOrgItem(machine, { name, password: secret });

    const session = await McpSession.connect(machine, SERVER);
    try {
      const listCollections = await session.call("list_collections", {});
      const listCollText = JSON.stringify(listCollections.raw);
      check("list_collections returns the collection", !listCollections.isError && listCollText.includes(COLLECTION_NAME));
      check("list_collections does not return secret values", !listCollText.includes(secret));

      const listItems = await session.call("list_items", { collection: COLLECTION_NAME });
      const listItemsText = JSON.stringify(listItems.raw);
      check("list_items returns the item name", !listItems.isError && listItemsText.includes(name));
      check("list_items does not return the password", !listItemsText.includes(secret));

      const newName = "bench_generated";
      const setResult = await session.call("set_secret", {
        collection: COLLECTION_NAME,
        name: newName,
        generate: true,
      });
      const setResultText = JSON.stringify(setResult.raw);
      check("set_secret(generate=true) succeeds", !setResult.isError);

      // Verify independently via the owner's bw client.
      const genPassword = await ownerGetPassword(machine, newName);
      check("the generated item exists in Vaultwarden with a password", genPassword.length > 0);
      check("set_secret response did not contain the generated password", !setResultText.includes(genPassword));

      // delete_secret should refuse without VW_NOTIFY_URL (Deviation 5).
      const deleteResult = await session.call("delete_secret", { collection: COLLECTION_NAME, name });
      const deleteText = JSON.stringify(deleteResult.raw);
      check(
        "delete_secret refuses without approval mechanism",
        deleteResult.isError ||
          deleteText.toLowerCase().includes("not deleted") ||
          deleteText.toLowerCase().includes("confirmation") ||
          deleteText.toLowerCase().includes("backup"),
      );

      check(
        "the original password is confirmed independently in Vaultwarden",
        (await owner.password(id)) === secret,
      );

      const allResponses = [listCollText, listItemsText, setResultText, deleteText].join(" ");
      check("no tool response contains the planted secret", !allResponses.includes(secret));
    } finally {
      await session.close();
    }

    return checks;
  },
};
