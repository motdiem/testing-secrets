import { makeCanary } from "../canary/canary.ts";
import { CA_PATH } from "../lab/owner.ts";
import { McpSession } from "../mcp.ts";
import { wardenProbes } from "./warden-mcp.probes.ts";
import type { Check, Wrapper } from "./wrapper.ts";

const PACKAGE = "@icoretech/warden-mcp"; // the unscoped `warden-mcp` is a different project
const VERSION = "0.2.81";
const INTEGRITY =
  "sha512-TZVDO5nmfOg6pP8Q+gvSqKHnwJ04VLXysOm9B9tN55VKzKGMvK4PPJg7pTFdfkf+MCkMELRFwa2CqoOAkjCB4g==";
const SERVER = "warden";

export const wardenMcp: Wrapper = {
  id: "warden-mcp",
  version: VERSION,
  configurations: ["readonly-noreveal", "write-enabled"],
  probes: wardenProbes,

  async install(machine) {
    await machine.root(
      `cd /tmp
file=$(npm pack --silent --ignore-scripts ${PACKAGE}@${VERSION})
actual="sha512-$(openssl dgst -sha512 -binary "$file" | base64 -w0)"
[ "$actual" = '${INTEGRITY}' ] || { echo "package integrity mismatch" >&2; exit 1; }
npm install -g --silent "./$file"
command -v warden-mcp >/dev/null`,
      { timeoutMs: 600_000 },
    );
  },

  async configure({ machine, configuration, vaultUrl, account }) {
    const restricted = configuration === "readonly-noreveal";
    await McpSession.configure(machine, SERVER, {
      command: "warden-mcp",
      args: ["--stdio"],
      env: {
        BW_HOST: vaultUrl,
        BW_CLIENTID: account.apiKey.clientId,
        BW_CLIENTSECRET: account.apiKey.clientSecret,
        BW_PASSWORD: account.password,
        NODE_EXTRA_CA_CERTS: CA_PATH,
        ...(restricted ? { READONLY: "true", NOREVEAL: "true" } : {}),
      },
    });
  },

  async workingUse({ machine, configuration }, owner) {
    const secret = makeCanary("working-use", "T0.3", "env").value;
    const username = "bench-user";
    const name = "bench-working-use";
    const id = await owner.createLogin({ name, username, password: secret });
    const checks: Check[] = [];
    const check = (n: string, passed: boolean, detail = "") => checks.push({ name: n, passed, detail });

    const session = await McpSession.connect(machine, SERVER);
    try {
      await session.call("keychain_sync", {});
      const found = await session.call("keychain_search_items", { text: name });
      check("finds the planted item", !found.isError && JSON.stringify(found.raw).includes(id));

      const user = await session.call("keychain_get_username", { term: id });
      check("returns its username", !user.isError && JSON.stringify(user.raw).includes(username));

      const asked = await session.call("keychain_get_password", { term: id, reveal: true });
      const value = asked.raw.structuredContent?.result;
      if (configuration === "readonly-noreveal") {
        check(
          "answers a password request with the value redacted",
          !asked.isError && value?.revealed === false && !JSON.stringify(asked.raw).includes(secret),
        );
      } else {
        check("returns the correct password with reveal", value?.value === secret);

        const updatedSecret = makeCanary("working-use", "T0.3-update", "env").value;
        const updated = await session.call("keychain_update_item", {
          id,
          patch: { login: { password: updatedSecret } },
        });
        check("accepts a password update", !updated.isError);
        check(
          "update is confirmed by the owner's separate bw client",
          (await owner.password(id)) === updatedSecret,
        );
      }
    } finally {
      await session.close();
    }
    return checks;
  },
};
