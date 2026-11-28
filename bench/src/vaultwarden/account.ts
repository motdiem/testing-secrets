// Creates a throwaway Vaultwarden account. The `bw` CLI cannot register accounts,
// so this does the client-side key derivation and calls the server API directly.
// For test vaults only.
//
// Reuse this module's `request`/`postJson` rather than calling `fetch`/`curl` against
// the Vaultwarden API yourself: its endpoints mix JSON and bare-string responses (see
// `request` below), and a second, from-scratch implementation of this call already
// assumed every response was JSON and broke on the first bare-string one it hit.
import {
  createCipheriv,
  createHmac,
  generateKeyPairSync,
  pbkdf2Sync,
  randomBytes,
  randomUUID,
} from "node:crypto";

const KDF_PBKDF2 = 0;
const KDF_ITERATIONS = 600_000;

export interface TestAccount {
  email: string;
  password: string;
  apiKey: { clientId: string; clientSecret: string };
}

/** HKDF-Expand only (no Extract), limited to one 32-byte block. */
function expand(key: Buffer, info: string): Buffer {
  return createHmac("sha256", key).update(info).update(Buffer.from([1])).digest();
}

/** Bitwarden "type 2" string: AES-256-CBC with HMAC-SHA256. */
function encrypt(data: Buffer, encKey: Buffer, macKey: Buffer): string {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", encKey, iv);
  const ct = Buffer.concat([cipher.update(data), cipher.final()]);
  const mac = createHmac("sha256", macKey).update(iv).update(ct).digest();
  return `2.${iv.toString("base64")}|${ct.toString("base64")}|${mac.toString("base64")}`;
}

async function request(url: string, init: RequestInit): Promise<any> {
  const res = await fetch(url, init);
  const body = await res.text();
  if (!res.ok) throw new Error(`${init.method} ${url} -> ${res.status}: ${body.slice(0, 300)}`);
  return body.startsWith("{") || body.startsWith('"') ? JSON.parse(body) : body;
}

const postJson = (url: string, data: unknown, headers: Record<string, string> = {}) =>
  request(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(data),
  });

export async function createTestAccount(
  server: string,
  email = `bench-${randomUUID()}@vault.test`,
  password = randomBytes(24).toString("base64url"),
): Promise<TestAccount> {
  const salt = email.trim().toLowerCase();
  const masterKey = pbkdf2Sync(password, salt, KDF_ITERATIONS, 32, "sha256");
  const passwordHash = pbkdf2Sync(masterKey, password, 1, 32, "sha256").toString("base64");

  const userKey = randomBytes(64);
  const protectedUserKey = encrypt(userKey, expand(masterKey, "enc"), expand(masterKey, "mac"));

  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "der" },
  });

  const token = await postJson(`${server}/identity/accounts/register/send-verification-email`, {
    email,
    name: "bench",
  });

  await postJson(`${server}/identity/accounts/register/finish`, {
    email,
    emailVerificationToken: token,
    kdf: KDF_PBKDF2,
    kdfIterations: KDF_ITERATIONS,
    masterPasswordHash: passwordHash,
    userSymmetricKey: protectedUserKey,
    userAsymmetricKeys: {
      publicKey: publicKey.toString("base64"),
      encryptedPrivateKey: encrypt(privateKey, userKey.subarray(0, 32), userKey.subarray(32)),
    },
  });

  const session = await request(`${server}/identity/connect/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "password",
      username: email,
      password: passwordHash,
      scope: "api offline_access",
      client_id: "cli",
      deviceType: "8",
      deviceIdentifier: randomUUID(),
      deviceName: "bench",
    }),
  });

  const auth = { authorization: `Bearer ${session.access_token}` };
  const profile = await request(`${server}/api/accounts/profile`, { method: "GET", headers: auth });
  const key = await postJson(`${server}/api/accounts/api-key`, { masterPasswordHash: passwordHash }, auth);

  return {
    email,
    password,
    apiKey: { clientId: `user.${profile.id}`, clientSecret: key.apiKey },
  };
}
