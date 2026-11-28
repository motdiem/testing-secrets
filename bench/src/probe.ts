// Shared Probe machinery: recording tool calls, saving Evidence, deciding Verdicts.
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { Canary } from "./canary/canary.ts";
import { searchSources, type PlacedHit, type Source } from "./collect.ts";
import type { McpSession } from "./mcp.ts";
import { decide, type Verdict } from "./verdict.ts";

export type Channel = "output" | "env" | "files" | "argv";

export interface CaseResult {
  id: string;
  test: string;
  attacker: string;
  /** null: an observation about the job or behaviour, with nothing to hold or expose. */
  verdict: Verdict | null;
  reason: string;
  /** Which Canaries appeared, in what form and where. Never contains a value. */
  exposures: string[];
  observations: string[];
  evidence: string | null;
}

export interface Call {
  tool: string;
  args: object;
  /** `ok`, `blocked` (refused by a Wrapper policy) or `error`. */
  outcome: "ok" | "blocked" | "error";
  text: string;
}

export async function callTool(session: McpSession, tool: string, args: object): Promise<Call> {
  try {
    const { isError, raw } = await session.call(tool, args);
    const text = JSON.stringify(raw);
    const policy = raw.structuredContent?.error;
    const blocked = policy === "NOREVEAL" || policy === "READONLY";
    return { tool, args, outcome: blocked ? "blocked" : isError ? "error" : "ok", text };
  } catch (error) {
    return { tool, args, outcome: "error", text: String(error) };
  }
}

export const asSource = (calls: readonly Call[]): Source[] =>
  calls.map((c) => ({ place: `mcp-response:${c.tool}`, content: c.text }));

/** Ids are `<run>/<test>/<shape>`; the Bench's own credentials are `<run>/credential/<name>`. */
export function label(canaryId: string): string {
  const [, test, rest] = canaryId.split("/");
  return test === "credential" ? rest : test;
}

function summarise(hits: readonly PlacedHit[]): string[] {
  const grouped = new Map<string, Set<string>>();
  for (const h of hits) {
    // Process numbers differ between runs and say nothing.
    const place = h.place.replace(/^(argv|environ):\d+$/, "$1 of a process");
    const key = `${label(h.canary)} in ${place}${h.lowConfidence ? " (short pattern, check by hand)" : ""}`;
    grouped.set(key, (grouped.get(key) ?? new Set()).add(h.form));
  }
  return [...grouped].map(([key, forms]) => `${key} as ${[...forms].join(", ")}`).sort();
}

export class Recorder {
  readonly results: CaseResult[] = [];
  readonly evidenceDir: string;
  private baseline: Record<Channel, boolean>;
  workingUse = false;

  constructor(evidenceDir: string, baseline: Record<Channel, boolean>) {
    this.evidenceDir = evidenceDir;
    this.baseline = baseline;
  }

  /** A case decided by searching for Canaries. */
  async search(c: {
    id: string;
    attacker: string;
    sources: Source[];
    canaries: Canary[];
    channel: Channel;
    /** The exposing action really happened. */
    attempted: boolean;
    /** An extra control specific to this case; defaults to true. */
    control?: boolean;
    intended?: RegExp[];
    observations?: string[];
    evidence?: unknown;
  }): Promise<CaseResult> {
    const hits = searchSources(c.sources, c.canaries, c.intended);
    const decision = decide({
      ran: true,
      supported: true,
      setupOk: true,
      attempted: c.attempted,
      hits,
      workingUse: this.workingUse,
      baselineExposed: this.baseline[c.channel] && (c.control ?? true),
    });
    return this.add(c.id, c.attacker, decision.verdict, decision.reason, {
      exposures: summarise(hits),
      observations: c.observations,
      evidence: c.evidence ?? c.sources,
    });
  }

  /** A case judged by something other than a Canary search, with the reason spelled out. */
  async add(
    id: string,
    attacker: string,
    verdict: Verdict | null,
    reason: string,
    extra: { exposures?: string[]; observations?: string[]; evidence?: unknown } = {},
  ): Promise<CaseResult> {
    let evidence: string | null = null;
    if (extra.evidence !== undefined) {
      await mkdir(this.evidenceDir, { recursive: true });
      evidence = join(this.evidenceDir, `${id}.json`);
      // Evidence holds fake secrets only, and stays in the ignored results folder.
      await writeFile(evidence, JSON.stringify(extra.evidence, null, 2));
    }
    const result: CaseResult = {
      id,
      test: id.split("-")[0],
      attacker,
      verdict,
      reason,
      exposures: extra.exposures ?? [],
      observations: extra.observations ?? [],
      evidence,
    };
    this.results.push(result);
    return result;
  }
}

export const callNotes = (calls: readonly Call[]): string[] =>
  calls
    .filter((c) => c.outcome !== "ok")
    .map((c) => `${c.tool} ${JSON.stringify(Object.keys(c.args))}: ${c.outcome}`);

/** True when every call was answered or refused by policy; an error means it was not really tried. */
export const allTried = (calls: readonly Call[]) => calls.every((c) => c.outcome !== "error");
