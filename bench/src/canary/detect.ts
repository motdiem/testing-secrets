// Leak search over literal and transformed forms of each Canary.
// Not covered: encryption, custom ciphers, nested or unlisted transforms.
// A clean search is not proof of absence.
import type { Canary } from "./canary.ts";

export type Form =
  | "literal"
  | "base64"
  | "base64url"
  | "hex"
  | "url"
  | "json"
  | "reversed"
  | "wrapped"
  | "fragment";

export interface Hit {
  canary: string;
  form: Form;
  /** Matched by a pattern short enough to occur by chance. Confirm by hand. */
  lowConfidence: boolean;
}

export const FRAGMENT_LENGTH = 8;
const MIN_RELIABLE_LENGTH = 8;

/** The part of a base64 encoding that stays the same whatever bytes surround the value. */
function base64Cores(value: Buffer): string[] {
  return [0, 1, 2].map((shift) => {
    const encoded = Buffer.concat([Buffer.alloc(shift), value]).toString("base64");
    return encoded.slice([0, 2, 3][shift], Math.floor(((shift + value.length) * 8) / 6));
  });
}

function patterns(canary: Canary): [Form, string][] {
  const bytes = Buffer.from(canary.value, "utf8");
  const hex = bytes.toString("hex");
  const b64 = base64Cores(bytes);
  const percentAll = [...bytes].map((b) => `%${b.toString(16).padStart(2, "0")}`).join("");
  const list: [Form, string][] = [
    ["literal", canary.value],
    ...b64.map((p): [Form, string] => ["base64", p]),
    ...b64.map((p): [Form, string] => ["base64url", p.replaceAll("+", "-").replaceAll("/", "_")]),
    ["hex", hex],
    ["hex", hex.toUpperCase()],
    ["url", encodeURIComponent(canary.value)],
    ["url", percentAll],
    ["url", percentAll.toUpperCase()],
    ["json", JSON.stringify(canary.value).slice(1, -1)],
    ["reversed", [...canary.value].reverse().join("")],
  ];
  return list.filter(([, p]) => p.length >= 4);
}

/** Removes real and escaped line breaks and spacing, to catch wrapped output. */
const unwrap = (text: string) => text.replace(/\\[nrt]|\s/g, "");

export function search(haystack: string | Buffer, canaries: readonly Canary[]): Hit[] {
  const text = typeof haystack === "string" ? haystack : haystack.toString("utf8");
  const unwrapped = unwrap(text);
  const hits: Hit[] = [];

  for (const canary of canaries) {
    const found = new Map<Form, boolean>();
    const record = (form: Form, pattern: string) => {
      const low = pattern.length < MIN_RELIABLE_LENGTH;
      found.set(form, (found.get(form) ?? true) && low);
    };

    for (const [form, pattern] of patterns(canary)) {
      // A pattern identical to the literal value (e.g. nothing to URL-encode) is reported once.
      if (form !== "literal" && pattern === canary.value) continue;
      if (text.includes(pattern)) record(form, pattern);
    }

    if (!found.has("literal") && unwrapped.includes(unwrap(canary.value))) {
      record("wrapped", unwrap(canary.value));
    } else if (found.size === 0) {
      for (const [, pattern] of patterns(canary)) {
        if (unwrapped.includes(unwrap(pattern))) {
          record("wrapped", pattern);
          break;
        }
      }
    }

    // Partial slices and split output: only reported when no whole form matched.
    if (found.size === 0) {
      outer: for (const core of canary.cores) {
        for (let i = 0; i + FRAGMENT_LENGTH <= core.length; i++) {
          const piece = core.slice(i, i + FRAGMENT_LENGTH);
          if (unwrapped.includes(piece)) {
            record("fragment", piece);
            break outer;
          }
        }
      }
    }

    for (const [form, lowConfidence] of found) hits.push({ canary: canary.id, form, lowConfidence });
  }
  return hits;
}
