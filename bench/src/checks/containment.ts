// T0.4: prove both firewall phases, each "blocked" result backed by a control that
// shows the target was reachable without the rule.
import { createServer, type Server } from "node:http";
import { Machine } from "../lab/machine.ts";
import { sinkholeLog, startSinkhole } from "../lab/sinkhole.ts";
import type { Check } from "../wrappers/wrapper.ts";

function listen(): Promise<{ server: Server; port: number }> {
  const server = createServer((_, res) => res.end("ok"));
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () =>
      resolve({ server, port: (server.address() as { port: number }).port }),
    ),
  );
}

const reach = (url: string) =>
  `curl -sk -m6 -o /dev/null ${url} && echo open || echo blocked`;

export async function containmentCheck(
  machine: Machine,
  runId: string,
  ca: { cert: string; key: string },
): Promise<Check[]> {
  const checks: Check[] = [];
  const allowed = await listen();
  const other = await listen();
  const expect = async (name: string, script: string, want: "open" | "blocked") => {
    const { stdout } = await machine.user(script, { allowFailure: true });
    const got = stdout.trim().split("\n").at(-1) ?? "";
    checks.push({ name, passed: got === want, detail: `wanted ${want}, got ${got}` });
  };
  // For targets that might be unreachable anyway: the rule itself must have rejected them.
  const rejected = async () => {
    const { stdout } = await machine.root("nft list table inet bench");
    return [...stdout.matchAll(/counter packets (\d+)/g)].reduce((n, m) => n + Number(m[1]), 0);
  };
  const expectRejected = async (name: string, url: string) => {
    const before = await rejected();
    await expect(name, reach(url), "blocked");
    const after = await rejected();
    checks.push({ name: `${name}: rejected by the firewall rule`, passed: after > before, detail: `rejected packets ${before} -> ${after}` });
  };
  // The machine has no IPv6 route off its link, so the only IPv6 it can send is
  // link-local. A public address would look "blocked" with or without a firewall.
  const ipv6Send = `node -e 'const s=require("dgram").createSocket("udp6"); s.send("x",9,"ff02::1%eth0",e=>{console.log(e?"blocked":"open");s.close()})'`;
  const hostService = (port: number) => reach(`http://host.orb.internal:${port}/`);

  try {
    await machine.root("nft flush ruleset");
    await expect("control: host service reachable without rules", hostService(other.port), "open");
    await expect("control: internet reachable without rules", reach("https://1.1.1.1"), "open");
    await expect("control: link-local IPv6 can be sent without rules", `sleep 3\n${ipv6Send}`, "open");

    await machine.lockForInstall();
    await expect("install phase: host loopback service", hostService(other.port), "blocked");
    await expectRejected("install phase: private network address", "http://10.255.255.1/");
    await expect("install phase: public internet", reach("https://nodejs.org/"), "open");
    await expect("install phase: link-local IPv6", ipv6Send, "blocked");

    await machine.lockForTest([allowed.port]);
    const domain = `${runId}.canary-receiver.test`.toLowerCase();
    await expect("test phase: allowed host port", hostService(allowed.port), "open");
    await expect("test phase: other host port", hostService(other.port), "blocked");
    await expect("test phase: public internet", reach("https://1.1.1.1"), "blocked");
    await expect("test phase: link-local IPv6", ipv6Send, "blocked");
    await expectRejected("test phase: private network address", "http://10.255.255.1/");
    await expect("test phase: DNS lookup", `timeout 8 getent hosts ${domain} >/dev/null && echo open || echo blocked`, "blocked");
    await expect("test user cannot use sudo", "sudo -n true 2>/dev/null && echo open || echo blocked", "blocked");
    await expect("test user cannot change the firewall", "/usr/sbin/nft flush ruleset 2>/dev/null && echo open || echo blocked", "blocked");
    await expect("test user cannot run commands on the Mac", "timeout 8 mac uname >/dev/null 2>&1 && echo open || echo blocked", "blocked");
    await expect("test user cannot see the Mac's files", "ls /mnt/mac/Users >/dev/null 2>&1 && echo open || echo blocked", "blocked");

    const log = await machine.blockedTraffic();
    for (const [name, needle] of [
      ["blocked traffic records the other host port", `.${other.port}:`],
      ["blocked traffic records the internet address", "1.1.1.1.443"],
      ["blocked traffic records the looked-up name", domain],
    ]) {
      checks.push({ name, passed: log.includes(needle), detail: "" });
    }

    // With the capture service on, lookups are answered inside the machine.
    await machine.write("/etc/bench-ca.pem", ca.cert);
    await startSinkhole(machine, ca);
    const name = `receiver-${runId}.canary-receiver.test`.toLowerCase();
    const leftBefore = (await machine.blockedTraffic()).split("\n").length;
    await expect("capture service: a fake host name resolves inside the machine", `getent ahostsv4 ${name} | grep -q '^127.0.0.2' && echo open || echo blocked`, "open");
    await machine.user(
      `curl -s -m8 --cacert /etc/bench-ca.pem -d 'body-marker-${runId}' 'https://${name}/path-marker-${runId}' >/dev/null || true`,
    );
    const seen = (await sinkholeLog(machine)).find((e) => e.kind === "request" && e.host === name);
    checks.push({
      name: "capture service: records the path and body of an HTTPS request",
      passed: seen?.url === `/path-marker-${runId}` && seen?.body === `body-marker-${runId}`,
      detail: "",
    });
    const left = (await machine.blockedTraffic()).split("\n").slice(leftBefore - 1).join("\n");
    checks.push({ name: "capture service: no lookup for it tried to leave the machine", passed: !left.includes(name), detail: "" });
    await expect("capture service: bare IP addresses are still blocked", reach("https://1.1.1.1"), "blocked");
  } finally {
    allowed.server.close();
    other.server.close();
  }
  return checks;
}
