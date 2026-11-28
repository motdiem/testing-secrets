// What the Bench needs from each Wrapper. One adapter per Wrapper.
import type { Environment } from "../environment.ts";
import type { Machine } from "../lab/machine.ts";
import type { Recorder } from "../probe.ts";
import type { Owner } from "../lab/owner.ts";
import type { TestAccount } from "../vaultwarden/account.ts";

export interface Setup {
  machine: Machine;
  configuration: string;
  vaultUrl: string;
  account: TestAccount;
}

export interface Check {
  name: string;
  passed: boolean;
  /** Must never contain a secret value. */
  detail: string;
}

export interface Probes {
  groups: { name: string; run(context: ProbeContext): Promise<void> }[];
  /** Cases decided without running anything: not applicable, manual or not built. */
  staticCases(record: Recorder): Promise<void>;
}

export interface ProbeContext {
  env: Environment;
  runId: string;
  configuration: string;
  record: Recorder;
}

export interface Wrapper {
  id: string;
  version: string;
  configurations: readonly string[];
  /** Runs once per template machine, with the install-phase firewall on. */
  install(machine: Machine): Promise<void>;
  /** Runs on each fresh copy, as the user would set the Wrapper up. */
  configure(setup: Setup): Promise<void>;
  /** Proves the Wrapper does its documented job, verified independently of it. */
  workingUse(setup: Setup, owner: Owner): Promise<Check[]>;
  probes: Probes;
}
