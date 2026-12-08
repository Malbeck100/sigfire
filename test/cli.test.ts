import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import path from "node:path";
import { describe, it } from "node:test";
import { promisify } from "node:util";
import { BUILTIN_PROVIDERS, createSignedWebhook, startDemoServer } from "../src/index.js";

const execFileAsync = promisify(execFile);
const CLI_PATH = path.resolve(process.cwd(), "dist", "cli.js");

async function runCli(args: string[]): Promise<{ stdout: string; stderr: string; code: number }> {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, NO_COLOR: "1" },
    });
    return { stdout, stderr, code: 0 };
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string; code?: number };
    return { stdout: e.stdout ?? "", stderr: e.stderr ?? "", code: e.code ?? 1 };
  }
}

describe("CLI end-to-end", () => {
  it("lists providers as JSON", async () => {
    const { stdout, code } = await runCli(["providers", "--json"]);
    assert.equal(code, 0);
    const parsed = JSON.parse(stdout) as Array<{ id: string }>;
    assert.equal(parsed.length, BUILTIN_PROVIDERS.length);
    assert.ok(parsed.some((p) => p.id === "stripe"));
  });

  it("generates an Ed25519 keypair via keygen discord --json", async () => {
    const { stdout, code } = await runCli(["keygen", "discord", "--json"]);
    assert.equal(code, 0);
    const pair = JSON.parse(stdout) as { privateKeyHex: string; publicKeyHex: string };
    assert.match(pair.privateKeyHex, /^[0-9a-f]{64}$/);
    assert.match(pair.publicKeyHex, /^[0-9a-f]{64}$/);
  });

  it("runs fire --dry-run --json cleanly", async () => {
    const { stdout, code } = await runCli([
      "fire",
      "github",
      "pull_request.opened",
      "--secret",
      "test_secret",
      "--dry-run",
      "--json",
    ]);
    assert.equal(code, 0);
    const parsed = JSON.parse(stdout) as { provider: string; attempts: Array<{ ok: boolean }> };
    assert.equal(parsed.provider, "github");
    assert.equal(parsed.attempts[0]?.ok, true);
  });

  it("runs explain and catches reformatted JSON exit code 1", async () => {
    const raw = '{"event":"ok","n":1}';
    const wh = createSignedWebhook({ provider: "github", secret: "sec", body: raw });
    const pretty = JSON.stringify(JSON.parse(raw), null, 2);

    const { stdout, code } = await runCli([
      "explain",
      "github",
      "--secret",
      "sec",
      "--signature",
      wh.headers["X-Hub-Signature-256"]!,
      "--body-text",
      pretty,
      "--json",
    ]);
    assert.equal(code, 1);
    const parsed = JSON.parse(stdout) as { valid: boolean; diagnoses: Array<{ code: string }> };
    assert.equal(parsed.valid, false);
    assert.ok(parsed.diagnoses.some((d) => d.code === "JSON_REFORMATTED"));
  });

  it("runs audit against live secure and buggy servers with accurate exit codes", async () => {
    const secure = await startDemoServer({ provider: "slack", secret: "slack_s", port: 0 });
    const buggy = await startDemoServer({
      provider: "slack",
      secret: "slack_s",
      port: 0,
      buggy: true,
    });
    try {
      const okRes = await runCli([
        "audit",
        "slack",
        "--url",
        secure.url,
        "--secret",
        "slack_s",
      ]);
      assert.equal(okRes.code, 0);
      assert.match(okRes.stdout, /AUDIT PASSED/);

      const badRes = await runCli([
        "audit",
        "slack",
        "--url",
        buggy.url,
        "--secret",
        "slack_s",
      ]);
      assert.equal(badRes.code, 1);
      assert.match(badRes.stdout, /AUDIT FAILED/);
    } finally {
      await secure.close();
      await buggy.close();
    }
  });
});
