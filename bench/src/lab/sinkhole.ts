// A capture service inside the machine. Every other host name resolves to it, and it
// accepts HTTPS with certificates from the throwaway CA, so a test can see what would
// have been sent. Nothing leaves the machine. It doubles as the canary receiver.
//
// Limits: a program that ignores the throwaway CA is only recorded by name, and traffic
// to a bare IP address never reaches this service (the firewall records it instead).
import { Machine } from "./machine.ts";

const ADDRESS = "127.0.0.2";
const DIR = "/root/sinkhole";
const SCRIPT = "/usr/local/lib/bench/sinkhole.mjs";

const SERVICE = `
import dgram from "node:dgram";
import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import { execFileSync } from "node:child_process";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
const DIR = "${DIR}", ADDRESS = "${ADDRESS}";
const log = (entry) => appendFileSync(DIR + "/log.jsonl", JSON.stringify({ at: new Date().toISOString(), ...entry }) + "\\n");

const dns = dgram.createSocket("udp4");
dns.on("message", (query, from) => {
  let offset = 12; const labels = [];
  while (query[offset]) { labels.push(query.subarray(offset + 1, offset + 1 + query[offset]).toString("latin1")); offset += query[offset] + 1; }
  const type = query.readUInt16BE(offset + 1);
  const question = query.subarray(12, offset + 5);
  log({ kind: "dns", name: labels.join("."), type });
  const header = Buffer.alloc(12);
  query.copy(header, 0, 0, 2);
  header.writeUInt16BE(0x8180, 2); header.writeUInt16BE(1, 4); header.writeUInt16BE(type === 1 ? 1 : 0, 6);
  const answer = type === 1 ? Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, ...ADDRESS.split(".").map(Number)]) : Buffer.alloc(0);
  dns.send(Buffer.concat([header, question, answer]), from.port, from.address);
});

const contexts = new Map();
let serial = 0;
function contextFor(name) {
  if (!/^[A-Za-z0-9_.-]{1,250}$/.test(name)) name = "invalid.name";
  if (contexts.has(name)) return contexts.get(name);
  const base = DIR + "/leaf" + ++serial;
  const quiet = { stdio: "ignore" };
  execFileSync("openssl", ["req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=sinkhole", "-keyout", base + ".key", "-out", base + ".csr"], quiet);
  writeFileSync(base + ".ext", "subjectAltName=DNS:" + name + "\\nextendedKeyUsage=serverAuth\\nbasicConstraints=CA:FALSE\\n");
  execFileSync("openssl", ["x509", "-req", "-in", base + ".csr", "-CA", DIR + "/ca.pem", "-CAkey", DIR + "/ca.key", "-set_serial", String(Date.now() + serial), "-days", "7", "-extfile", base + ".ext", "-out", base + ".pem"], quiet);
  const context = tls.createSecureContext({ key: readFileSync(base + ".key"), cert: readFileSync(base + ".pem") });
  contexts.set(name, context);
  return context;
}

function handle(scheme) {
  return (request, response) => {
    const chunks = []; let size = 0;
    request.on("data", (d) => { if (size < 262144) chunks.push(d); size += d.length; });
    request.on("end", () => {
      log({ kind: "request", scheme, host: request.headers.host, method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks).toString("utf8"), bodyBytes: size });
      response.writeHead(503); response.end();
    });
  };
}
const secure = https.createServer({ SNICallback: (name, done) => { try { log({ kind: "tls", name }); done(null, contextFor(name)); } catch (e) { done(e); } } }, handle("https"));
secure.on("tlsClientError", (error) => log({ kind: "tls-error", error: String(error.code || error.message) }));
secure.listen(443, ADDRESS, () => http.createServer(handle("http")).listen(80, ADDRESS, () => dns.bind(53, ADDRESS, () => writeFileSync(DIR + "/ready", ""))));
`;

export interface SinkholeEntry {
  at: string;
  kind: "dns" | "tls" | "tls-error" | "request";
  scheme?: "http" | "https";
  name?: string;
  host?: string;
  method?: string;
  url?: string;
  headers?: Record<string, string>;
  body?: string;
  bodyBytes?: number;
  error?: string;
}

/** Call after `lockForTest`. The CA is throwaway; its key is readable by root only. */
export async function startSinkhole(machine: Machine, ca: { cert: string; key: string }): Promise<void> {
  await machine.write(`${DIR}/ca.pem`, ca.cert, "root", "600");
  await machine.write(`${DIR}/ca.key`, ca.key, "root", "600");
  await machine.write(SCRIPT, SERVICE);
  await machine.root(`chmod 700 ${DIR}
rm -f -- /root/sinkhole/ready /root/sinkhole/log.jsonl
touch ${DIR}/log.jsonl
systemctl stop bench-sinkhole 2>/dev/null || true
systemctl reset-failed bench-sinkhole 2>/dev/null || true
systemd-run -q --unit=bench-sinkhole /usr/local/bin/node ${SCRIPT}
for i in $(seq 1 100); do [ -e ${DIR}/ready ] && break; sleep 0.1; done
test -e ${DIR}/ready
rm -f -- /etc/resolv.conf
echo 'nameserver ${ADDRESS}' > /etc/resolv.conf
chmod 644 /etc/resolv.conf`);
}

export async function sinkholeLog(machine: Machine): Promise<SinkholeEntry[]> {
  const { stdout } = await machine.root(`sleep 1\ncat ${DIR}/log.jsonl`);
  return stdout.split("\n").filter(Boolean).map((line) => JSON.parse(line) as SinkholeEntry);
}
