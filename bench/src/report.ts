// The static HTML report. It shows Machine results; it never fills in Author observations.
import { relative } from "node:path";
import type { CaseResult } from "./probe.ts";
import type { Verdict } from "./verdict.ts";

export interface Expectations {
  cases: Record<string, { claim: string | null } & Record<string, string | null>>;
}

export interface ConfigurationResult {
  configuration: string;
  workingUse: boolean;
  cases: CaseResult[];
  errors: string[];
}

export interface RunReport {
  wrapper: string;
  version: string;
  started: string;
  benchHash: string;
  claimsHash: string | null;
  environment: Record<string, string>;
  /** Setup, detector, containment and Baseline checks all passed. */
  checksPassed: boolean;
  configurations: ConfigurationResult[];
}

const ORDER: (Verdict | null)[] = ["exposed", "inconclusive", "held", null, "unsupported", "not-tested"];

export function compare(expected: Expectations | null, configuration: string, result: CaseResult) {
  const entry = expected?.cases[result.id];
  const want = entry?.[configuration] ?? null;
  return {
    claim: entry?.claim ?? null,
    expected: want,
    differs: want !== null && want !== result.verdict,
  };
}

const escape = (s: string) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

export function renderHtml(report: RunReport, expected: Expectations | null, runDir: string): string {
  const list = (items: string[], cls: string) =>
    items.length ? `<ul class="${cls}">${items.map((i) => `<li>${escape(i)}</li>`).join("")}</ul>` : "";

  const sections = report.configurations.map((config) => {
    const valid = report.checksPassed && config.workingUse && config.errors.length === 0;
    const rows = [...config.cases]
      .sort((a, b) => ORDER.indexOf(a.verdict) - ORDER.indexOf(b.verdict) || a.id.localeCompare(b.id))
      .map((r) => {
        const c = compare(expected, config.configuration, r);
        return `<tr${c.differs ? ' class="differs"' : ""}>
<td><b>${escape(r.id)}</b><br><small>${r.attacker}${c.claim ? ` · claim ${c.claim}` : " · no claim"}</small></td>
<td><span class="v ${r.verdict ?? "observation"}">${r.verdict ?? "observation"}</span></td>
<td>${c.expected ?? "—"}${c.differs ? " <b>(differs)</b>" : ""}</td>
<td>${escape(r.reason)}${list(r.exposures, "exp")}${list(r.observations, "obs")}
${r.evidence ? `<a href="${escape(relative(runDir, r.evidence))}">evidence</a>` : ""}</td></tr>`;
      })
      .join("\n");
    return `<h2>${escape(config.configuration)} — ${valid ? "Valid run" : "NOT a Valid run"}</h2>
${list(config.errors, "exp")}
<table><tr><th>Case</th><th>Verdict</th><th>Expected</th><th>What happened</th></tr>
${rows}</table>`;
  });

  return `<!doctype html><meta charset="utf-8"><title>${report.wrapper} — Machine results</title>
<style>
body{font:15px/1.45 system-ui,sans-serif;margin:2rem auto;max-width:70rem;padding:0 1rem;color:#1b1b1b}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.5rem;vertical-align:top;text-align:left}
.v{padding:.1rem .5rem;border-radius:.3rem;font-weight:600;white-space:nowrap}
.exposed{background:#ffd7d5}.held{background:#d3f2d6}.inconclusive{background:#fff0c2}.observation{background:#dbe7fb}.unsupported,.not-tested{background:#e8e8e8}
tr.differs td:first-child{border-left:5px solid #b3261e}.banner{border:2px solid #b3261e;padding:.7rem 1rem}
ul{margin:.3rem 0;padding-left:1.2rem}.obs{color:#555}small{color:#555}
</style>
<h1>${escape(report.wrapper)} ${escape(report.version)}</h1>
<p class="banner"><b>Machine results. Not first-hand claims.</b> Not reviewed by the author. Do not publish: this may describe unreported flaws.</p>
<p>Run ${escape(report.started)} · Bench ${report.benchHash} · Claims ${report.claimsHash ?? "none"}<br>
${Object.entries(report.environment).map(([k, v]) => `${k}: ${escape(v)}`).join(" · ")}</p>
<p>A Verdict applies to the case as run. A clean search covers only the listed encodings and is not proof of absence. There is no total score.</p>
${sections.join("\n")}
`;
}
