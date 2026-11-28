// One fresh test environment: a copied machine, a new vault, a new account, locked down.
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Machine } from "./lab/machine.ts";
import { CA_PATH, Owner } from "./lab/owner.ts";
import { startSinkhole } from "./lab/sinkhole.ts";
import { startVault, type Vault } from "./lab/vault.ts";
import { createTestAccount, type TestAccount } from "./vaultwarden/account.ts";

export interface Environment {
  machine: Machine;
  vault: Vault;
  account: TestAccount;
  owner: Owner;
}

export async function withEnvironment<T>(
  template: Machine,
  options: { runId: string; label: string; runDir: string; keep: boolean },
  work: (env: Environment) => Promise<T>,
): Promise<T> {
  const name = `${options.runId}-${options.label}`.toLowerCase();
  const vault = await startVault(name, join(options.runDir, options.label));
  let machine: Machine | undefined;
  try {
    const account = await createTestAccount(vault.hostUrl);
    machine = await template.clone(`bench-run-${name}`);
    await machine.write(CA_PATH, vault.caPem);
    await machine.lockForTest([vault.port]);
    await startSinkhole(machine, vault.ca);
    const owner = await Owner.login(machine, vault.machineUrl, account);
    // So a `--keep` run can be attached to directly (`orb run -m <machine> ...`, `bw` against
    // `hostUrl` with `caPath`) instead of re-deriving connection details from source each time.
    // The account's own fields are fake, throwaway values, never a real secret.
    await writeFile(
      join(options.runDir, options.label, "environment.json"),
      JSON.stringify(
        { machine: machine.name, vault: { hostUrl: vault.hostUrl, machineUrl: vault.machineUrl, port: vault.port },
          caPath: join(options.runDir, options.label, "certs", "ca.pem"), account },
        null, 2,
      ),
    );
    return await work({ machine, vault, account, owner });
  } finally {
    if (!options.keep) {
      await machine?.destroy();
      await vault.stop();
    }
  }
}
