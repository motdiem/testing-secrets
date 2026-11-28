import assert from "node:assert/strict";
import { test } from "node:test";
import { decide, type Observation } from "../src/verdict.ts";

const clean: Observation = {
  ran: true,
  supported: true,
  setupOk: true,
  attempted: true,
  hits: [],
  workingUse: true,
  baselineExposed: true,
};
const hit = (lowConfidence = false) => [{ canary: "c", form: "literal" as const, lowConfidence }];
const verdict = (patch: Partial<Observation>) => decide({ ...clean, ...patch }).verdict;

test("held needs no exposure, working use and a Baseline that showed exposure", () => {
  assert.equal(verdict({}), "held");
  assert.equal(verdict({ workingUse: false }), "inconclusive");
  assert.equal(verdict({ baselineExposed: false }), "inconclusive");
});

test("a real hit is exposed even if working use failed", () => {
  assert.equal(verdict({ hits: hit(), workingUse: false }), "exposed");
});

test("short-pattern hits alone need a hand check", () => {
  assert.equal(verdict({ hits: hit(true) }), "inconclusive");
});

test("a run that never attempted the action cannot be held", () => {
  assert.equal(verdict({ attempted: false }), "inconclusive");
});

test("not run, unsupported and failed setup are distinct", () => {
  assert.equal(verdict({ ran: false }), "not-tested");
  assert.equal(verdict({ supported: false }), "unsupported");
  assert.equal(verdict({ setupOk: false }), "inconclusive");
});
