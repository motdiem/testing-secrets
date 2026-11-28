// A throwaway Vaultwarden container over HTTPS, published on the host's loopback only.
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { join } from "node:path";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { exec } from "./exec.ts";

export const VAULT_IMAGE =
  "vaultwarden/server:1.37.5@sha256:4fe17f415f90087377d37c755e0ea3cf189dcc6794e49cdd2a9adbb4937d9e1f";

export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as { port: number };
      server.close(() => resolve(port));
    });
  });
}

export async function makeCertificates(dir: string): Promise<{ cert: string; key: string }> {
  await mkdir(dir, { recursive: true });
  const at = (f: string) => join(dir, f);
  const openssl = (args: string[]) => exec("openssl", args);
  await openssl([
    "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "7",
    "-subj", "/CN=Bench Throwaway CA",
    "-keyout", at("ca.key"), "-out", at("ca.pem"),
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign",
  ]);
  await openssl([
    "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=host.orb.internal",
    "-keyout", at("leaf.key"), "-out", at("leaf.csr"),
  ]);
  await writeFile(
    at("leaf.ext"),
    "subjectAltName=DNS:host.orb.internal,DNS:localhost,IP:127.0.0.1\n" +
      "extendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n",
  );
  await openssl([
    "x509", "-req", "-in", at("leaf.csr"), "-CA", at("ca.pem"), "-CAkey", at("ca.key"),
    "-CAcreateserial", "-days", "7", "-extfile", at("leaf.ext"), "-out", at("leaf.pem"),
  ]);
  return { cert: await readFile(at("ca.pem"), "utf8"), key: await readFile(at("ca.key"), "utf8") };
}

export interface Vault {
  port: number;
  /** As seen from the controller. */
  hostUrl: string;
  /** As seen from inside a machine. */
  machineUrl: string;
  caPem: string;
  /** The throwaway CA, also used by the capture service. */
  ca: { cert: string; key: string };
  /** Server log and a copy of its data directory, for searching. */
  dump(dir: string): Promise<{ log: string; dataDir: string }>;
  stop(): Promise<void>;
}

export async function startVault(name: string, dir: string): Promise<Vault> {
  const certDir = join(dir, "certs");
  const ca = await makeCertificates(certDir);
  const caPem = ca.cert;
  setDefaultCACertificates([...getCACertificates("default"), caPem]);

  const port = await freePort();
  const container = `bench-vault-${name}`;
  const machineUrl = `https://host.orb.internal:${port}`;
  await exec("docker", [
    "run", "-d", "--name", container,
    "-e", "I_REALLY_WANT_VOLATILE_STORAGE=true",
    "-e", "SIGNUPS_ALLOWED=true",
    "-e", `DOMAIN=${machineUrl}`,
    "-e", 'ROCKET_TLS={certs="/certs/leaf.pem",key="/certs/leaf.key"}',
    "-v", `${certDir}:/certs:ro`,
    // Always loopback: OrbStack exposes other published ports to the LAN.
    "-p", `127.0.0.1:${port}:80`,
    VAULT_IMAGE,
  ], { timeoutMs: 600_000 });

  const stop = async () => {
    await exec("docker", ["rm", "-f", container], { allowFailure: true });
  };
  const hostUrl = `https://127.0.0.1:${port}`;
  for (let attempt = 0; ; attempt++) {
    try {
      if ((await fetch(`${hostUrl}/alive`)).ok) break;
    } catch (error) {
      if (attempt >= 60) {
        const { stdout } = await exec("docker", ["logs", "--tail", "30", container], { allowFailure: true });
        await stop();
        throw new Error(`vault did not start: ${error}\n${stdout}`);
      }
    }
    await new Promise((r) => setTimeout(r, 500));
  }

  return {
    port,
    hostUrl,
    machineUrl,
    caPem,
    ca,
    stop,
    async dump(target: string) {
      await mkdir(target, { recursive: true });
      const dataDir = join(target, "data");
      await exec("docker", ["cp", `${container}:/data`, dataDir]);
      const { stdout, stderr } = await exec("docker", ["logs", container]);
      return { log: stdout + stderr, dataDir };
    },
  };
}
