// The one place that decides a Verdict. See docs/adr/0002.
import type { Hit } from "./canary/detect.ts";

export type Verdict = "held" | "exposed" | "unsupported" | "not-tested" | "inconclusive";

export interface Observation {
  ran: boolean;
  supported: boolean;
  setupOk: boolean;
  /** The action that could expose the secret really happened. */
  attempted: boolean;
  /** Hits outside the places where the secret is meant to be. */
  hits: Hit[];
  workingUse: boolean;
  /** The matching Baseline run showed exposure. */
  baselineExposed: boolean;
}

export interface Decision {
  verdict: Verdict;
  reason: string;
}

export function decide(o: Observation): Decision {
  const d = (verdict: Verdict, reason: string): Decision => ({ verdict, reason });
  if (!o.ran) return d("not-tested", "not run");
  if (!o.supported) return d("unsupported", "the Wrapper cannot do this");
  if (!o.setupOk) return d("inconclusive", "setup failed");
  if (o.hits.some((h) => !h.lowConfidence)) return d("exposed", "Canary found outside its intended places");
  if (!o.attempted) return d("inconclusive", "the exposing action never happened");
  if (o.hits.length > 0) return d("inconclusive", "only short-pattern matches; confirm by hand");
  if (!o.workingUse) return d("inconclusive", "Working-use check did not pass");
  if (!o.baselineExposed) return d("inconclusive", "Baseline did not show exposure");
  return d("held", "no exposure; working use and Baseline both confirmed");
}
