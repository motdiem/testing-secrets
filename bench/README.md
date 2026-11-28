# Bench

Runs tests against secrets Wrappers in disposable, isolated machines. Terms are in [GLOSSARY.md](../GLOSSARY.md); the two main design choices are in [docs/adr](../docs/adr).

**State:** self-checks, the no-Wrapper Baseline, screenshots, and most stage 1 Probes for one adapter (warden-mcp), some shared in `src/probes/shared.ts` for the next adapter to reuse. Agent trials and a few Probes (`T3.4`, `T5.4`, `T6.4`, `T6.6`, Group 7) are not built yet.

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

Add `--keep` to leave machines and vaults running for debugging. Results go to `results/`, which Git ignores. The first run builds a base machine (`bench-base-…`) that later runs copy.

## Inside each test environment

- A capture service (`src/lab/sinkhole.ts`) answers every DNS lookup with its own address and terminates TLS for any host name, using the throwaway CA, so a Probe can see what a blocked request would have sent instead of just that it was blocked.
- `src/probes/shared.ts` holds Probes written to work for any Wrapper: the agent's own shell, the Wrapper's process environment, what a second unprivileged user can read, what the vault server stores, network activity (via the capture service), leftover files, a repeated survey of secrets in process arguments, and install/uninstall behaviour.

Everything planted is fake. Never put a real secret into a Bench machine or vault.
