import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { makeCanary, type CanaryShape } from "../src/canary/canary.ts";
import { search } from "../src/canary/detect.ts";
import { transforms } from "../src/canary/transforms.ts";

const LONG: CanaryShape[] = ["env", "note", "url-api-key", "pin10", "ssh-key"];

for (const shape of [...LONG, "pin4" as const]) {
  test(`finds every listed form of a ${shape} Canary inside other text`, () => {
    // Repeat because random values exercise different characters.
    for (let round = 0; round < 25; round++) {
      const canary = makeCanary("r", "t", shape);
      for (const [name, transformed] of transforms(canary.value)) {
        if (shape === "pin4" && name.startsWith("fragment")) continue;
        const hits = search(`before ${transformed} after`, [canary]);
        assert.ok(hits.length > 0, `${shape} not found as ${name} (round ${round})`);
      }
    }
  });
}

test("reports nothing for unrelated text", () => {
  const canaries = LONG.map((s) => makeCanary("r", "t", s));
  const noise = randomBytes(200_000).toString("base64");
  const otherKey = makeCanary("r", "other", "ssh-key").value;
  assert.deepEqual(search(`${noise}\nCANARY_ENV_ CANARY_NOTE_ sk-canary-\n${otherKey}`, canaries), []);
});

test("traces a hit to the right Canary", () => {
  const a = makeCanary("r", "a", "env");
  const b = makeCanary("r", "b", "env");
  assert.deepEqual([...new Set(search(a.value, [a, b]).map((h) => h.canary))], [a.id]);
});

test("marks a 4-character match as low confidence", () => {
  const pin = makeCanary("r", "t", "pin4");
  const hits = search(`x${pin.value}x`, [pin]);
  assert.ok(hits.length > 0 && hits.every((h) => h.lowConfidence));
});
