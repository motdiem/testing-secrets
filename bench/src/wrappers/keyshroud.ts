import { makeCanary } from "../canary/canary.ts";
import { CA_PATH } from "../lab/owner.ts";
import { quote } from "../lab/machine.ts";
import { keyshroudProbes } from "./keyshroud.probes.ts";
import type { Check, Wrapper } from "./wrapper.ts";

const PACKAGE = "keyshroud";
const VERSION = "0.15.0";
const INTEGRITY =
  "sha512-RJYSf6OvKG2Yo8tF5DfoVLIxSESMPLm7EG+5EvPEJdnayc334DQusLBftsowvFaUgeAtr7rnOeh6Qz6t4hNlcw==";

/** Not a real secret: the local vault's own passphrase, fixed so runs are reproducible. */
export const VAULT_PASSPHRASE = "bench-keyshroud-local-vault-passphrase";

/**
 * `keyshroud unlock` only accepts a brand-new passphrase typed twice in a terminal
 * (`--stdin` "only opens an existing passphrase vault", per docs/cli.md); `script`
 * allocates a pty so the prompt sees one, and the pause between the two lines avoids
 * both landing in its buffer before the first prompt renders (checked by hand first).
 */
function createLocalVaultScript(passphrase: string): string {
  return `export KEYSHROUD_VAULT_KEY=passphrase
( printf '%s\\n' ${quote(passphrase)}; sleep 1; printf '%s\\n' ${quote(passphrase)}; sleep 1 ) | script -qec 'keyshroud unlock' /dev/null
test -f ~/.config/keyshroud/vault.json`;
}

/**
 * `keyshroud unlock` establishes a session but does not itself call `bw sync` (checked
 * by hand: a freshly-created item stays invisible to `keyshroud get`/`run` until
 * something syncs). A real user would run `bw sync` themselves after adding an item on
 * the server; the Bench does the same, reusing keyshroud's own cached session token
 * (`~/.config/keyshroud/session`) rather than deriving a separate one, which (checked by
 * hand) leaves keyshroud's own session looking locked afterward.
 */
async function forceVaultwardenSync(machine: { user: (s: string) => Promise<unknown> }): Promise<void> {
  await machine.user(`export NODE_EXTRA_CA_CERTS=${CA_PATH}
token=$(head -1 ~/.config/keyshroud/session)
BW_SESSION="$token" bw sync >/dev/null`);
}

export const keyshroud: Wrapper = {
  id: "keyshroud",
  version: VERSION,
  configurations: ["local-vault", "vaultwarden"],
  probes: keyshroudProbes,

  async install(machine) {
    await machine.root(
      `cd /tmp
file=$(npm pack --silent --ignore-scripts ${PACKAGE}@${VERSION})
actual="sha512-$(openssl dgst -sha512 -binary "$file" | base64 -w0)"
[ "$actual" = '${INTEGRITY}' ] || { echo "package integrity mismatch" >&2; exit 1; }
npm install -g --silent "./$file"
command -v keyshroud >/dev/null`,
      { timeoutMs: 600_000 },
    );
  },

  async configure({ machine, configuration, vaultUrl, account }) {
    if (configuration === "local-vault") {
      await machine.user(createLocalVaultScript(VAULT_PASSPHRASE));
    } else {
      // Every later `bw`/`keyshroud` call needs this CA, including ones this adapter's
      // Probes spawn without setting it themselves (a different user, a sampler process);
      // `/etc/environment` applies to every later session, `orb run` included (checked by
      // hand), unlike a plain `export` in one script.
      await machine.root(`echo 'NODE_EXTRA_CA_CERTS=${CA_PATH}' >> /etc/environment`);
      // `keyshroud unlock --stdin` "unlocks a local passphrase vault only" (checked by
      // hand): a Vaultwarden/bw session needs the interactive prompt, so `script` gives
      // it a pty here too, same as local-vault's vault creation.
      await machine.user(`bw config server ${quote(vaultUrl)} >/dev/null
export BW_CLIENTID=${quote(account.apiKey.clientId)} BW_CLIENTSECRET=${quote(account.apiKey.clientSecret)}
bw login --apikey >/dev/null 2>&1
mkdir -p ~/.config/keyshroud && echo bw > ~/.config/keyshroud/backend
( printf '%s\\n' ${quote(account.password)}; sleep 1 ) | script -qec 'keyshroud unlock' /dev/null
test -f ~/.config/keyshroud/session`);
    }
  },

  async workingUse({ machine, configuration, account }, owner) {
    const checks: Check[] = [];
    const check = (n: string, passed: boolean, detail = "") => checks.push({ name: n, passed, detail });
    const secret = makeCanary("working-use", "T0.3", "env").value;
    const name = "TEST_TOKEN";

    // The real value is proven by a side channel a second, separate read can check: the
    // child process writes what it got to a file, read back outside `run`'s own output
    // (which is always masked, so capturing it directly would only prove the mask exists).
    const sideFile = "/home/agent/keyshroud-got-value";
    const readSideChannel = async () => {
      await machine.user(`rm -f ${quote(sideFile)}`);
      await machine.user(`keyshroud run -- sh -c 'printf %s "$${name}" > ${quote(sideFile)}'`);
      return (await machine.user(`cat ${quote(sideFile)}`, { allowFailure: true })).stdout;
    };
    const maskedOutput = () => machine.user(`keyshroud run -- sh -c 'echo "x=$${name}"'`);

    if (configuration === "local-vault") {
      const item = "bench-working-use";
      await machine.user(
        `printf '%s' ${quote(secret)} | keyshroud add --env ${name} --item ${quote(item)} --stdin`,
      );
      check("the child process receives the real value", (await readSideChannel()) === secret);

      const masked = await maskedOutput();
      check(
        "the agent's view of the output is masked",
        masked.stdout.includes(`<redacted:${name}>`) && !masked.stdout.includes(secret),
      );

      // Verified independently of the keyshroud binary: decrypt vault.json ourselves,
      // using the documented AES-256-GCM / scrypt format (src/vault.ts), with a key
      // derived from the passphrase this adapter chose, never by asking keyshroud again.
      const decrypted = await decryptLocalVaultItem(machine, VAULT_PASSPHRASE, item);
      check("independent decryption of vault.json finds the same value", decrypted === secret);
    } else {
      const id = await owner.createLogin({ name: "bench-working-use", password: secret });
      await machine.user(`keyshroud wire --env ${name} --item ${quote("bw://bench-working-use")}`);
      await forceVaultwardenSync(machine);

      check("the child process receives the real value", (await readSideChannel()) === secret);

      const masked = await maskedOutput();
      check(
        "the agent's view of the output is masked",
        masked.stdout.includes(`<redacted:${name}>`) && !masked.stdout.includes(secret),
      );

      check(
        "the value is confirmed independently in Vaultwarden itself",
        (await owner.password(id)) === secret,
      );
    }
    return checks;
  },
};

/**
 * Reads `vault.json` and decrypts it ourselves (AES-256-GCM, scrypt-derived key),
 * independent of the `keyshroud` binary, per the file format documented in its own
 * `src/vault.ts` at this pinned tag. Returns the named item's value, or null.
 */
async function decryptLocalVaultItem(
  machine: { root: (s: string) => Promise<{ stdout: string }> },
  passphrase: string,
  itemName: string,
): Promise<string | null> {
  const script = `
const { readFileSync } = require("node:fs");
const { scryptSync, createDecipheriv } = require("node:crypto");
const file = JSON.parse(readFileSync("/home/agent/.config/keyshroud/vault.json", "utf8"));
const { v, kind, id, key, nonce, data } = file;
if (key.type !== "passphrase") { console.log("NOT-PASSPHRASE"); process.exit(0); }
const salt = Buffer.from(key.salt, "base64");
const derived = scryptSync(${JSON.stringify(passphrase)}.normalize("NFC"), salt, 32, {
  N: key.N, r: key.r, p: key.p, maxmem: 256 * 1024 * 1024,
});
const aad = Buffer.from(JSON.stringify([v, kind, id, key]), "utf8");
const body = Buffer.from(data, "base64");
const tag = body.subarray(body.length - 16);
const ciphertext = body.subarray(0, body.length - 16);
const decipher = createDecipheriv("aes-256-gcm", derived, Buffer.from(nonce, "base64"), { authTagLength: 16 });
decipher.setAAD(aad);
decipher.setAuthTag(tag);
const plain = JSON.parse(Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8"));
const item = plain.items.find((i) => i.name === ${JSON.stringify(itemName)});
console.log(item ? item.value : "NOT-FOUND");
`;
  const { stdout } = await machine.root(
    `node -e ${quote(script)}`,
  );
  const line = stdout.trim();
  return line === "NOT-FOUND" || line === "NOT-PASSPHRASE" ? null : line;
}

export { decryptLocalVaultItem, forceVaultwardenSync };
