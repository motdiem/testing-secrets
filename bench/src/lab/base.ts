// The base machine every Configuration is copied from: OS packages, Node and `bw`.
import { AGENT, Machine } from "./machine.ts";

export const BASE_IMAGE = "debian:trixie";
export const NODE_VERSION = "22.23.5";
export const BW_VERSION = "2026.11.1";
export const BASE_NAME = `bench-base-node${NODE_VERSION}-bw${BW_VERSION}`.replaceAll(".", "-");

export async function ensureBase(log: (m: string) => void): Promise<Machine> {
  if ((await Machine.list()).includes(BASE_NAME)) {
    const existing = Machine.attach(BASE_NAME);
    const ready = await existing.root("test -f /etc/bench-ready", { allowFailure: true });
    if (ready.code === 0) return existing;
    log("base machine is incomplete; rebuilding it");
    await existing.destroy();
  }

  log(`building base machine ${BASE_NAME}`);
  const m = await Machine.create(BASE_NAME, BASE_IMAGE);
  // The only unfirewalled step: signed Debian packages, needed to set up the firewall itself.
  await m.root(
    `export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq nftables tcpdump curl ca-certificates xz-utils procps >/dev/null`,
    { timeoutMs: 600_000 },
  );
  await m.lockForInstall();
  await m.root(
    `cd /tmp
url=https://nodejs.org/dist/v${NODE_VERSION}
file=node-v${NODE_VERSION}-linux-arm64.tar.xz
curl -sfLO "$url/SHASUMS256.txt"
curl -sfLO "$url/$file"
grep " $file$" SHASUMS256.txt | sha256sum -c - >/dev/null
tar -C /usr/local --strip-components=1 -xJf "$file"
npm install -g --silent @bitwarden/cli@${BW_VERSION}
useradd --create-home --shell /bin/bash ${AGENT}
useradd --create-home --shell /bin/bash other
chmod 755 /home/${AGENT}
touch /etc/bench-ready`,
    { timeoutMs: 600_000 },
  );
  return m;
}
