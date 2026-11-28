// Fake, unique secrets. Each belongs to one test in one run, so any hit is traceable.
import { generateKeyPairSync, randomInt } from "node:crypto";

export type CanaryShape = "env" | "pin10" | "pin4" | "ssh-key" | "note" | "url-api-key";

export interface Canary {
  /** `<run>/<test>/<shape>` */
  id: string;
  shape: CanaryShape | "credential";
  value: string;
  /** The parts of `value` that are unique to this Canary; fragments are taken only from these. */
  cores: string[];
}

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
// Unusual characters make a chance match of a 4-character value much less likely.
const PIN4_ALPHABET = "QXZJKqxzjk~^|";

function random(length: number, alphabet = ALNUM): string {
  let out = "";
  for (let i = 0; i < length; i++) out += alphabet[randomInt(alphabet.length)];
  return out;
}

function simple(id: string, shape: Canary["shape"], value: string, core = value): Canary {
  return { id, shape, value, cores: [core] };
}

export function makeCanary(run: string, test: string, shape: CanaryShape): Canary {
  const id = `${run}/${test}/${shape}`;
  switch (shape) {
    case "env": {
      const core = random(24);
      return simple(id, shape, `CANARY_ENV_${core}`, core);
    }
    case "note": {
      const core = random(24);
      return simple(id, shape, `CANARY_NOTE_${core}`, core);
    }
    case "url-api-key": {
      const core = random(32);
      return simple(id, shape, `sk-canary-${core}`, core);
    }
    case "pin10":
      return simple(id, shape, random(10));
    case "pin4":
      return simple(id, shape, random(4, PIN4_ALPHABET));
    case "ssh-key": {
      // A real but throwaway key, so tools that validate the format accept it.
      const value = generateKeyPairSync("ed25519", {
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
      }).privateKey;
      const body = value.split("\n").filter((l) => l && !l.startsWith("-----")).join("");
      // The first 22 base64 characters are the same for every ed25519 PKCS#8 key.
      return { id, shape, value, cores: [body.slice(22)] };
    }
  }
}

/** A TOTP seed, which has to be valid base32 for the vault tooling to use it. */
export function totpCanary(run: string, test: string): Canary {
  return simple(`${run}/${test}/totp-seed`, "credential", random(32, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"));
}

/** A credential the Bench itself created (vault password, API secret) that must also not leak. */
export function credentialCanary(run: string, name: string, value: string): Canary {
  return simple(`${run}/credential/${name}`, "credential", value);
}
