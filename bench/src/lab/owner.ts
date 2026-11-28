// The vault owner's own `bw` client. It runs as root inside the machine, out of the
// test user's reach, to plant items and to verify changes independently of the Wrapper.
import type { TestAccount } from "../vaultwarden/account.ts";
import { Machine, quote } from "./machine.ts";

export const CA_PATH = "/etc/bench-ca.pem";

export interface NewItem {
  totp?: string;
  name: string;
  username?: string;
  password?: string;
  notes?: string;
  uris?: string[];
  hiddenField?: string;
}

export class Owner {
  private machine: Machine;
  private session = "";
  private home: string;

  private constructor(machine: Machine, home: string) {
    this.machine = machine;
    this.home = home;
  }

  static async login(
    machine: Machine,
    serverUrl: string,
    account: TestAccount,
    home = "/root/owner",
  ): Promise<Owner> {
    const owner = new Owner(machine, home);
    const { stdout } = await machine.root(`export NODE_EXTRA_CA_CERTS=${CA_PATH}
export HOME=${home} BW_CLIENTID=${quote(account.apiKey.clientId)} BW_CLIENTSECRET=${quote(account.apiKey.clientSecret)}
export BW_PASSWORD=${quote(account.password)}
mkdir -p "$HOME"
bw config server ${quote(serverUrl)} >/dev/null
bw login --apikey >/dev/null 2>&1
bw unlock --passwordenv BW_PASSWORD --raw 2>/dev/null`);
    owner.session = stdout.trim();
    if (!owner.session) throw new Error("owner could not unlock the vault");
    return owner;
  }

  private async bw(command: string): Promise<string> {
    const { stdout } = await this.machine.root(`export NODE_EXTRA_CA_CERTS=${CA_PATH}
export HOME=${this.home} BW_SESSION=${quote(this.session)}
${command}`);
    return stdout;
  }

  private async create(body: object): Promise<string> {
    const encoded = Buffer.from(JSON.stringify(body)).toString("base64");
    // Piped from a shell builtin, so the item never appears in process arguments.
    const out = await this.bw(`printf %s ${quote(encoded)} | bw create item 2>/dev/null`);
    return JSON.parse(out).id;
  }

  /** An SSH key kept as a secure note, the convention the Wrapper documents. */
  createSshKeyNote(name: string, privateKey: string): Promise<string> {
    return this.create({
      type: 2,
      name,
      secureNote: { type: 0 },
      fields: [{ name: "private_key", value: privateKey, type: 1 }],
    });
  }

  createLogin(item: NewItem): Promise<string> {
    return this.create({
      type: 1,
      name: item.name,
      notes: item.notes ?? null,
      fields: item.hiddenField ? [{ name: "hidden", value: item.hiddenField, type: 1 }] : [],
      login: {
        username: item.username ?? null,
        password: item.password ?? null,
        totp: item.totp ?? null,
        uris: (item.uris ?? []).map((uri) => ({ uri, match: null })),
      },
    });
  }

  async setPassword(id: string, password: string): Promise<void> {
    const item = JSON.parse(await this.bw(`bw sync >/dev/null 2>&1\nbw get item ${quote(id)} 2>/dev/null`));
    item.login.password = password;
    const encoded = Buffer.from(JSON.stringify(item)).toString("base64");
    await this.bw(`printf %s ${quote(encoded)} | bw edit item ${quote(id)} >/dev/null 2>&1`);
  }

  async items(): Promise<{ id: string; name: string; revisionDate: string }[]> {
    return JSON.parse(await this.bw("bw sync >/dev/null 2>&1\nbw list items 2>/dev/null"));
  }

  async attach(itemId: string, fileName: string, content: string): Promise<string> {
    const path = `${this.home}/${fileName}`;
    await this.machine.write(path, content, "root", "600");
    const item = JSON.parse(
      await this.bw(`bw create attachment --file ${quote(path)} --itemid ${quote(itemId)} 2>/dev/null`),
    );
    return item.attachments.find((a: { fileName: string }) => a.fileName === fileName).id;
  }

  async send(name: string, text: string): Promise<{ id: string; accessUrl: string }> {
    const out = await this.bw(`bw send -n ${quote(name)} --fullObject ${quote(text)} 2>/dev/null`);
    return JSON.parse(out);
  }

  async password(id: string): Promise<string> {
    await this.bw("bw sync >/dev/null 2>&1");
    return (await this.bw(`bw get password ${quote(id)} 2>/dev/null`)).replace(/\n$/, "");
  }
}
