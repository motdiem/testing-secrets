import { spawn } from "node:child_process";

export interface Result {
  code: number;
  stdout: string;
  stderr: string;
}

export interface ExecOptions {
  input?: string;
  timeoutMs?: number;
  /** Return a non-zero exit instead of throwing. */
  allowFailure?: boolean;
}

export function exec(command: string, args: string[], options: ExecOptions = {}): Promise<Result> {
  const { input, timeoutMs = 120_000, allowFailure = false } = options;
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ["pipe", "pipe", "pipe"] });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.stdout.on("data", (d) => out.push(d));
    child.stderr.on("data", (d) => err.push(d));
    child.on("error", reject);
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      const result = {
        code: code ?? 1,
        stdout: Buffer.concat(out).toString("utf8"),
        stderr: Buffer.concat(err).toString("utf8"),
      };
      if (result.code === 0 || allowFailure) return resolve(result);
      // Input is never included: it can carry credentials.
      reject(
        new Error(
          `${command} ${args.join(" ")} ${signal ? `killed (${signal})` : `exit ${result.code}`}\n` +
            `${result.stderr.slice(-2000)}${result.stdout.slice(-1000)}`,
        ),
      );
    });
    child.stdin.on("error", () => {});
    child.stdin.end(input ?? "");
  });
}
