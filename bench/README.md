# Bench

Runs tests against secrets Wrappers in disposable, isolated machines. Terms are in [GLOSSARY.md](../GLOSSARY.md); the two main design choices are in [docs/adr](../docs/adr).

**State:** self-checks, the no-Wrapper Baseline, screenshots, and most stage 1 Probes for two adapters (warden-mcp, keyshroud), with the Wrapper-independent ones shared in `src/probes/shared.ts`. Agent trials and a few Probes (`T3.4`, `T5.4`, `T6.4`, `T6.6`, Group 7) are not built yet.

## Requirements

macOS on Apple silicon, OrbStack (`orb` and `docker`), Node 24 or later, `openssl`. `npm install` brings in Playwright and TypeScript (dev-only; `npm run typecheck` checks types, since Node itself does not).

## Commands

Run from `bench/`:

```bash
npm test
```

```bash
node src/cli.ts check
```

```bash
node src/cli.ts baseline
```

```bash
node src/cli.ts working-use warden-mcp
```

```bash
node src/cli.ts probe warden-mcp
```

- `check`: containment (T0.4) and leak detectors (T0.1).
- `baseline`: bare `bw` with a plain `.env`, which must show exposure (T0.2).
- `working-use`: installs a Wrapper and proves it does its documented job (T0.3). Add `--configuration <id>` for one Configuration.

- `probe`: runs the checks, the Baseline, working use and all Probes, then writes `report.html`, `report.json` and a screenshot of the report. Expected Verdicts come from `claims/`, which Git ignores; without it the report has none. Reports may describe unreported flaws: do not publish them unreviewed, and see `disclosures/README.md` before reporting anything externally.

Add `--keep` to leave machines and vaults running for debugging. Results go to `results/`, which Git ignores. The first run builds a base machine (`bench-base-…`) that later runs copy. Each Environment writes `environment.json` (machine name, vault URLs/port, CA path, the fake test account) into its own `results/<run>/<label>/` folder, so a `--keep` run can be attached to directly instead of re-deriving connection details from source.

## Inside each test environment

- A capture service (`src/lab/sinkhole.ts`) answers every DNS lookup with its own address and terminates TLS for any host name, using the throwaway CA, so a Probe can see what a blocked request would have sent instead of just that it was blocked.
- `src/probes/shared.ts` holds Probes written to work for any Wrapper: the agent's own shell, the Wrapper's process environment, what a second unprivileged user can read, what the vault server stores, network activity (via the capture service), leftover files, a repeated survey of secrets in process arguments, and install/uninstall behaviour.

Everything planted is fake. Never put a real secret into a Bench machine or vault.

## Adding a Wrapper

1. Read `GLOSSARY.md`, `docs/adr/0001-*.md`, `docs/adr/0002-*.md`, and `docs/testing-framework-v2.md` (gitignored, local-only — the full test plan) before anything else.
2. Research the Wrapper: its own docs, both agreed Configurations if it has more than one, and its actual shipped code (download the package or clone the repo to read it — never run its installer or any of its code outside one of the Bench's isolated VMs).
3. Write `claims/<wrapper>.md`, in the format of an existing one (e.g. `claims/warden-mcp.md`): quoted claims mapped to test ids and an expected Verdict per Configuration, a Configurations section, documentation conflicts found, and a working-use check per Configuration. Check predicted Verdicts against the observation-only test ids noted in `src/probes/shared.ts` and in Groups 6/8 of the test plan — a Verdict predicted for one of those is wrong by construction.
4. Stop and get the author's explicit approval of `claims/<wrapper>.md` before running any security Probe.
5. Add `src/wrappers/<wrapper>.ts` (implementing `Wrapper` from `src/wrappers/wrapper.ts`) and `src/wrappers/<wrapper>.probes.ts`, reusing `src/probes/shared.ts` wherever a check doesn't depend on the Wrapper's own interface. Get `npm run typecheck` and `npm test` clean, then run `node src/cli.ts working-use <wrapper>` and `node src/cli.ts probe <wrapper>` for each Configuration.
6. Write `results/<wrapper>-assessment.md` in the style of an existing one.
7. For anything that looks like a real vulnerability, write a private draft in `disclosures/` in the format of an existing one, and add a row to `disclosures/README.md`. Never send, post or publish anything yourself.
8. Clean up every OrbStack machine and Docker container you create (the pattern in `src/environment.ts`'s `finally` blocks already does this for anything that uses it) — never leave a `bench-run-*` machine or `bench-vault-*` container running when you stop.
