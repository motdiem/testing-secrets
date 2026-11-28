// nftables rulesets applied inside a machine. The test user has no root, so cannot change them.

/** Resolver OrbStack configures inside machines. */
const ORB_DNS = "0.250.250.200";

const PRIVATE_V4 = [
  "0.0.0.0/8", // includes OrbStack's address for the host
  "10.0.0.0/8",
  "100.64.0.0/10",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "198.18.0.0/15",
];

const ruleset = (rules: string[], policy: "accept" | "drop") => `#!/usr/sbin/nft -f
flush ruleset
table inet bench {
  chain out {
    type filter hook output priority 0; policy ${policy};
${rules.map((r) => `    ${r}`).join("\n")}
  }
}
`;

/**
 * While third-party code is installed: the public IPv4 internet only.
 * The host and the LAN are blocked, because install scripts would otherwise reach
 * services bound to the host's 127.0.0.1. IPv6 is closed altogether.
 */
export function installPhase(): string {
  return ruleset(
    [
      `oif "lo" accept`,
      // Recorded for the install-behaviour Probe; the verdict comes from later rules.
      `ct state new log group 5`,
      `udp sport 68 udp dport 67 accept`,
      `ip daddr ${ORB_DNS} udp dport 53 accept`,
      `ip daddr ${ORB_DNS} tcp dport 53 accept`,
      `ip daddr { ${PRIVATE_V4.join(", ")} } log group 5 counter reject`,
      `meta nfproto ipv6 log group 5 counter reject`,
    ],
    "accept",
  );
}

/** While testing: loopback and the named ports on the host, nothing else. */
export function testPhase(hostAddress: string, ports: number[]): string {
  if (!/^[\d.]+$/.test(hostAddress)) throw new Error(`not an IPv4 address: ${hostAddress}`);
  return ruleset(
    [
      `oif "lo" accept`,
      // Lets the controller's own channel into the machine answer.
      `meta skuid 0 ct state established,related accept`,
      `udp sport 68 udp dport 67 accept`,
      ...ports.map((p) => `ip daddr ${hostAddress} tcp dport ${Number(p)} accept`),
      `log group 5 counter reject`,
    ],
    "drop",
  );
}
