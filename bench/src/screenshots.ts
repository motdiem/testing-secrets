// Scripted screenshots of what a person would see. They illustrate Evidence and never
// decide a Verdict. They show fake secrets, and are not part of any leak search.
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { chromium, type Browser, type Page } from "playwright";
import type { Vault } from "./lab/vault.ts";
import type { TestAccount } from "./vaultwarden/account.ts";

async function withPage<T>(args: string[], work: (page: Page) => Promise<T>): Promise<T> {
  const browser: Browser = await chromium.launch({ args });
  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true, // the vault's certificate comes from the Bench's throwaway CA
      viewport: { width: 1280, height: 900 },
    });
    return await work(await context.newPage());
  } finally {
    await browser.close();
  }
}

/** Logs into the web vault as the owner and shows one item with its password visible. */
export async function screenshotVaultItem(
  vault: Vault,
  account: TestAccount,
  itemName: string,
  path: string,
): Promise<void> {
  await mkdir(join(path, ".."), { recursive: true });
  // The vault believes it lives at host.orb.internal; point that name at loopback.
  await withPage(["--host-resolver-rules=MAP host.orb.internal 127.0.0.1"], async (page) => {
    page.setDefaultTimeout(30_000);
    try {
      await page.goto(`${vault.machineUrl}/#/login`);
      await page.getByLabel(/email address/i).fill(account.email);
      await page.getByRole("button", { name: /^continue$/i }).click();
      await page.getByLabel(/^master password/i).first().fill(account.password);
      await page.getByRole("button", { name: /^log in( with master password)?$/i }).click();
      // First-visit screens (extension prompt, welcome tour) may or may not appear.
      for (const prompt of [
        page.getByRole("button", { name: /^(add it later|skip to web app|skip)$/i }),
        page.getByRole("link", { name: /^(add it later|skip to web app)$/i }),
      ]) {
        await page.addLocatorHandler(prompt.first(), (found) => found.click());
      }
      await page.getByText(itemName, { exact: true }).first().click();
      await page.getByRole("button", { name: /toggle visibility/i }).first().click();
      await page.waitForTimeout(500);
      await page.screenshot({ path });
    } catch (error) {
      await page.screenshot({ path: path.replace(/\.png$/, "-failed.png") });
      throw error;
    }
  });
}

export async function screenshotReport(htmlPath: string, path: string): Promise<void> {
  await withPage([], async (page) => {
    await page.goto(pathToFileURL(htmlPath).href);
    await page.screenshot({ path, fullPage: true });
  });
}
