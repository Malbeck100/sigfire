#!/usr/bin/env node
import fs from "node:fs";
import { parseArgs } from "node:util";
import { generateEd25519KeyPair } from "./crypto.js";
import { auditEndpoint } from "./engine/audit.js";
import { startDemoServer } from "./engine/demo-server.js";
import { explainSignature } from "./engine/explain.js";
import { fireWebhook } from "./engine/fire.js";
import { getProvider, listProviders } from "./providers/index.js";
import type { HeaderMap } from "./types.js";
import { ansi, padRight } from "./ui.js";

const VERSION = "0.2.0";

function printHelp(): void {
  console.log(`
${ansi.bold(ansi.cyan("sigfire"))} ${ansi.dim(`v${VERSION}`)} — Offline signed webhook simulator, chaos auditor & signature debugger

${ansi.bold("USAGE")}
  sigfire <command> [options]

${ansi.bold("COMMANDS")}
  ${ansi.cyan("fire")} <provider> [event]       Sign and send a webhook to a local or remote URL
  ${ansi.cyan("audit")} <provider> [event]      Run a 6-check live security & resilience audit on an endpoint
  ${ansi.cyan("explain")} <provider>            Verify a signature and diagnose why verification failed
  ${ansi.cyan("providers")}                     List all supported webhook providers & algorithms
  ${ansi.cyan("events")} <provider>             List built-in event fixtures for a provider
  ${ansi.cyan("keygen")} discord                Generate a fresh Ed25519 dev keypair (hex)
  ${ansi.cyan("demo-server")}                   Start a local test receiver (--buggy to test audit failures)

${ansi.bold("EXAMPLES")}
  ${ansi.dim("# Fire a cryptographically signed Stripe webhook locally")}
  sigfire fire stripe checkout.session.completed --url http://localhost:3000/webhook --secret whsec_test

  ${ansi.dim("# Audit your endpoint for tampered bodies, wrong secrets, missing sigs & replay attacks")}
  sigfire audit stripe --url http://localhost:3000/webhook --secret whsec_test

  ${ansi.dim("# Diagnose why signature verification is failing")}
  sigfire explain github --secret my_secret --signature "sha256=..." --body ./payload.json

  ${ansi.dim("# Preview signed headers & body without making any HTTP request")}
  sigfire fire discord interaction.ping --secret my_dev_seed --dry-run

Run ${ansi.bold("sigfire <command> --help")} for command-specific flags.
`);
}

function parseKeyValueHeaders(entries: string[] | undefined): HeaderMap {
  const headers: HeaderMap = {};
  for (const raw of entries ?? []) {
    const idx = raw.indexOf(":");
    if (idx === -1) {
      throw new Error(`Invalid --header "${raw}". Expected "Header-Name: value".`);
    }
    const key = raw.slice(0, idx).trim();
    const val = raw.slice(idx + 1).trim();
    if (!key) {
      throw new Error(`Invalid --header "${raw}". Header name cannot be empty.`);
    }
    headers[key] = val;
  }
  return headers;
}

function loadBodyOption(bodyFile?: string, bodyText?: string): string | undefined {
  if (bodyFile !== undefined && bodyText !== undefined) {
    throw new Error("Specify either --body <file> or --body-text <string>, not both.");
  }
  if (bodyFile !== undefined) {
    return fs.readFileSync(bodyFile, "utf8");
  }
  return bodyText;
}

async function cmdProviders(args: string[]): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    console.log("Usage: sigfire providers [--json]");
    return 0;
  }

  const providers = listProviders();
  if (values.json) {
    console.log(
      JSON.stringify(
        providers.map((p) => ({
          id: p.id,
          name: p.name,
          aliases: p.aliases ?? [],
          signatureHeader: p.signatureHeader,
          supportsTimestamp: p.supportsTimestamp,
          algorithm: p.algorithm,
          defaultEvent: p.defaultEvent,
          events: p.fixtures.map((f) => f.name),
          docsUrl: p.docsUrl,
        })),
        null,
        2,
      ),
    );
    return 0;
  }

  console.log(ansi.bold("\nSupported Webhook Providers\n"));
  for (const p of providers) {
    const aliasText = p.aliases?.length ? ansi.dim(` (aliases: ${p.aliases.join(", ")})`) : "";
    console.log(`  ${ansi.cyan(padRight(p.id, 19))}${ansi.bold(p.name)}${aliasText}`);
    console.log(`  ${" ".repeat(19)}${ansi.dim(p.algorithm)}`);
    console.log(`  ${" ".repeat(19)}${ansi.dim(`Events: ${p.fixtures.map((f) => f.name).join(", ")}`)}`);
    console.log();
  }
  return 0;
}

async function cmdEvents(args: string[]): Promise<number> {
  const { positionals, values } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help || positionals.length === 0) {
    console.log("Usage: sigfire events <provider> [--json]");
    return positionals.length === 0 && !values.help ? 1 : 0;
  }
  const provider = getProvider(positionals[0]!);
  if (values.json) {
    console.log(
      JSON.stringify(
        provider.fixtures.map((f) => ({ name: f.name, description: f.description })),
        null,
        2,
      ),
    );
    return 0;
  }

  console.log(ansi.bold(`\n${provider.name} (${provider.id}) Event Fixtures\n`));
  for (const f of provider.fixtures) {
    const def = f.name === provider.defaultEvent ? ansi.green(" [default]") : "";
    console.log(`  ${ansi.cyan(padRight(f.name, 34))}${f.description}${def}`);
  }
  console.log();
  return 0;
}

async function cmdKeygen(args: string[]): Promise<number> {
  const { positionals, values } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    console.log("Usage: sigfire keygen discord [--json]");
    return 0;
  }
  const target = (positionals[0] ?? "discord").toLowerCase();
  if (target !== "discord" && target !== "ed25519") {
    throw new Error(`Unsupported keygen target "${target}". Supported: discord, ed25519.`);
  }
  const pair = generateEd25519KeyPair();
  if (values.json) {
    console.log(JSON.stringify(pair, null, 2));
    return 0;
  }
  console.log(ansi.bold("\nGenerated Ed25519 Test Keypair (Discord Interactions)\n"));
  console.log(`  ${ansi.cyan("Private key (pass to --secret):")}  ${pair.privateKeyHex}`);
  console.log(`  ${ansi.green("Public key  (DISCORD_PUBLIC_KEY):")} ${pair.publicKeyHex}\n`);
  return 0;
}

async function cmdFire(args: string[]): Promise<number> {
  const { positionals, values } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      url: { type: "string", short: "u" },
      secret: { type: "string", short: "s" },
      body: { type: "string", short: "b" },
      "body-text": { type: "string" },
      header: { type: "string", short: "H", multiple: true },
      timestamp: { type: "string", short: "t" },
      "event-id": { type: "string" },
      duplicate: { type: "string", short: "n" },
      "delay-ms": { type: "string" },
      "out-of-order": { type: "boolean", default: false },
      "dry-run": { type: "boolean", default: false },
      "timeout-ms": { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help || positionals.length === 0) {
    console.log(`
Usage: sigfire fire <provider> [event] --url <url> --secret <secret> [options]

Options:
  -u, --url <url>          Target endpoint URL (optional with --dry-run)
  -s, --secret <secret>    Signing secret (or Ed25519 private key / seed for discord)
  -b, --body <file>        Read custom raw payload from file
      --body-text <str>    Use custom raw payload string
  -H, --header <K:V>       Additional HTTP header (repeatable)
  -t, --timestamp <sec>    Override Unix timestamp in seconds
      --event-id <id>      Override event / delivery ID
  -n, --duplicate <N>      Send the same signed event N times (idempotency test)
      --delay-ms <ms>      Delay between deliveries in milliseconds
      --out-of-order       With -n > 1, send distinct events newest-first
      --dry-run            Print signed headers and body without sending HTTP
      --timeout-ms <ms>    HTTP request timeout (default: 10000)
      --json               Machine-readable JSON output
`);
    return values.help ? 0 : 1;
  }

  const providerId = positionals[0]!;
  const event = positionals[1];
  const secret = values.secret ?? process.env["SIGFIRE_SECRET"];
  if (!secret) {
    throw new Error("Missing --secret <secret> (or set SIGFIRE_SECRET env var).");
  }
  const url = values.url ?? (values["dry-run"] ? "http://localhost:3000/webhook" : undefined);
  if (!url) {
    throw new Error("Missing --url <url> (or pass --dry-run to inspect the signed request).");
  }

  const result = await fireWebhook({
    provider: providerId,
    event,
    url,
    secret,
    body: loadBodyOption(values.body, values["body-text"]),
    headers: parseKeyValueHeaders(values.header),
    timestamp: values.timestamp !== undefined ? Number(values.timestamp) : undefined,
    eventId: values["event-id"],
    duplicate: values.duplicate !== undefined ? Number(values.duplicate) : undefined,
    delayMs: values["delay-ms"] !== undefined ? Number(values["delay-ms"]) : undefined,
    outOfOrder: values["out-of-order"],
    dryRun: values["dry-run"],
    timeoutMs: values["timeout-ms"] !== undefined ? Number(values["timeout-ms"]) : undefined,
  });

  if (values.json) {
    console.log(JSON.stringify(result, null, 2));
    return result.attempts.every((a) => a.ok) ? 0 : 1;
  }

  console.log(
    `\n${ansi.bold("sigfire")} ${ansi.cyan(result.provider)} ${ansi.dim("→")} ${result.event}`,
  );
  if (result.metadata?.["publicKeyHex"]) {
    console.log(`  ${ansi.dim("Ed25519 Public Key:")} ${result.metadata["publicKeyHex"]}`);
  }
  console.log();

  for (const a of result.attempts) {
    if (a.dryRun) {
      console.log(ansi.yellow(`[DRY RUN] Attempt #${a.attempt} (${a.eventId})`));
      console.log(ansi.bold("Headers:"));
      for (const [k, v] of Object.entries(a.requestHeaders)) {
        console.log(`  ${ansi.cyan(k)}: ${v}`);
      }
      console.log(ansi.bold("Body:"));
      console.log(`  ${a.requestBody}\n`);
    } else if (a.error) {
      console.log(
        `  ${ansi.red("✗")} #${a.attempt} ${ansi.red("ERROR")} ${a.error} ${ansi.dim(`(${a.durationMs}ms)`)}`,
      );
    } else {
      const badge = a.ok ? ansi.green(`HTTP ${a.status}`) : ansi.red(`HTTP ${a.status}`);
      const icon = a.ok ? ansi.green("✓") : ansi.red("✗");
      console.log(
        `  ${icon} #${a.attempt} ${badge} ${ansi.dim(`${a.durationMs}ms`)} ${ansi.dim(`id=${a.eventId}`)}`,
      );
      if (a.responseBody) {
        console.log(`    ${ansi.dim(a.responseBody)}`);
      }
    }
  }
  console.log();
  return result.attempts.every((a) => a.ok) ? 0 : 1;
}

async function cmdAudit(args: string[]): Promise<number> {
  const { positionals, values } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      url: { type: "string", short: "u" },
      secret: { type: "string", short: "s" },
      body: { type: "string", short: "b" },
      "body-text": { type: "string" },
      header: { type: "string", short: "H", multiple: true },
      "expired-age": { type: "string" },
      "timeout-ms": { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help || positionals.length === 0) {
    console.log(`
Usage: sigfire audit <provider> [event] --url <url> --secret <secret> [options]

Runs 6 live security & resilience checks against your webhook endpoint:
  1. Valid signed delivery (expects 2xx)
  2. Tampered body after signing (expects 4xx)
  3. Wrong signing secret (expects 4xx)
  4. Missing signature header (expects 4xx)
  5. Expired timestamp replay test (expects 4xx, for timestamped providers)
  6. Duplicate delivery idempotency (expects 2xx)

Options:
  -u, --url <url>            Target webhook endpoint URL
  -s, --secret <secret>      Signing secret (or Ed25519 private key / seed for discord)
  -b, --body <file>          Custom raw payload file
      --body-text <str>      Custom raw payload string
  -H, --header <K:V>         Additional HTTP header (repeatable)
      --expired-age <sec>    Age in seconds for replay check (default: 600)
      --timeout-ms <ms>      Per-request timeout (default: 10000)
      --json                 Machine-readable JSON output
`);
    return values.help ? 0 : 1;
  }

  const providerId = positionals[0]!;
  const event = positionals[1];
  const secret = values.secret ?? process.env["SIGFIRE_SECRET"];
  if (!secret) throw new Error("Missing --secret <secret> (or set SIGFIRE_SECRET).");
  if (!values.url) throw new Error("Missing --url <url>.");

  const report = await auditEndpoint({
    provider: providerId,
    event,
    url: values.url,
    secret,
    body: loadBodyOption(values.body, values["body-text"]),
    headers: parseKeyValueHeaders(values.header),
    expiredAgeSeconds:
      values["expired-age"] !== undefined ? Number(values["expired-age"]) : undefined,
    timeoutMs: values["timeout-ms"] !== undefined ? Number(values["timeout-ms"]) : undefined,
  });

  if (values.json) {
    console.log(JSON.stringify(report, null, 2));
    return report.passed ? 0 : 1;
  }

  console.log(
    `\n${ansi.bold("sigfire audit")} ${ansi.cyan(report.provider)} ${ansi.dim("→")} ${report.url}`,
  );
  if (report.metadata?.["publicKeyHex"]) {
    console.log(`  ${ansi.dim("Ed25519 Public Key:")} ${report.metadata["publicKeyHex"]}`);
  }
  console.log();

  for (const c of report.checks) {
    const badge =
      c.status === "PASS"
        ? ansi.green("PASS")
        : c.status === "FAIL"
          ? ansi.red("FAIL")
          : c.status === "WARN"
            ? ansi.yellow("WARN")
            : ansi.dim("SKIP");
    console.log(
      `  ${badge}  ${padRight(c.name, 42)} ${ansi.dim(`expected ${padRight(c.expected, 4)} got`)} ${c.actual} ${ansi.dim(`(${c.durationMs}ms)`)}`,
    );
    if (c.remediation) {
      console.log(`        ${ansi.yellow("↳")} ${c.remediation}`);
    }
  }

  console.log();
  const verdict = report.passed
    ? ansi.green(ansi.bold("AUDIT PASSED"))
    : ansi.red(ansi.bold("AUDIT FAILED"));
  console.log(
    `  ${verdict}  ${report.summary.pass} passed, ${report.summary.fail} failed, ${report.summary.warn} warnings, ${report.summary.skip} skipped\n`,
  );

  return report.passed ? 0 : 1;
}

async function cmdExplain(args: string[]): Promise<number> {
  const { positionals, values } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      secret: { type: "string", short: "s" },
      signature: { type: "string" },
      timestamp: { type: "string", short: "t" },
      "webhook-id": { type: "string" },
      header: { type: "string", short: "H", multiple: true },
      "headers-file": { type: "string" },
      body: { type: "string", short: "b" },
      "body-text": { type: "string" },
      tolerance: { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help || positionals.length === 0) {
    console.log(`
Usage: sigfire explain <provider> --secret <secret> --body <file> [options]

Verifies a webhook signature and diagnoses common failures (reformatted JSON,
CRLF/LF mismatch, trailing newline, clock skew, whitespace in secret, prefix errors).

Options:
  -s, --secret <secret>      Signing secret (or public key for discord)
      --signature <value>    Shorthand for the provider's primary signature header
  -t, --timestamp <sec>      Shorthand for timestamp header (Slack, Discord, Standard Webhooks)
      --webhook-id <id>      Shorthand for webhook-id header (Standard Webhooks)
  -H, --header <K:V>         Raw request header (repeatable)
      --headers-file <file>  JSON object file of request headers
  -b, --body <file>          Raw request body file
      --body-text <str>      Raw request body string
      --tolerance <sec>      Timestamp tolerance override in seconds
      --json                 Machine-readable JSON output
`);
    return values.help ? 0 : 1;
  }

  const provider = getProvider(positionals[0]!);
  const secret = values.secret ?? process.env["SIGFIRE_SECRET"];
  if (!secret) throw new Error("Missing --secret <secret> (or set SIGFIRE_SECRET).");

  const body = loadBodyOption(values.body, values["body-text"]);
  if (body === undefined) {
    throw new Error("Missing --body <file> or --body-text <string>.");
  }

  const headers: HeaderMap = {};
  if (values["headers-file"]) {
    const parsed = JSON.parse(fs.readFileSync(values["headers-file"], "utf8")) as Record<
      string,
      string
    >;
    Object.assign(headers, parsed);
  }
  Object.assign(headers, parseKeyValueHeaders(values.header));

  if (values.signature) {
    headers[provider.signatureHeader] = values.signature;
  }
  if (values.timestamp) {
    if (provider.id === "slack") headers["X-Slack-Request-Timestamp"] = values.timestamp;
    if (provider.id === "discord") headers["X-Signature-Timestamp"] = values.timestamp;
    if (provider.id === "standard-webhooks") headers["webhook-timestamp"] = values.timestamp;
  }
  if (values["webhook-id"]) {
    headers["webhook-id"] = values["webhook-id"];
  }

  const result = explainSignature({
    provider: provider.id,
    body,
    headers,
    secret,
    toleranceSeconds: values.tolerance !== undefined ? Number(values.tolerance) : undefined,
  });

  if (values.json) {
    console.log(JSON.stringify(result, null, 2));
    return result.valid ? 0 : 1;
  }

  console.log(`\n${ansi.bold("sigfire explain")} ${ansi.cyan(provider.name)}\n`);
  if (result.valid) {
    console.log(`  ${ansi.green("✓ SIGNATURE VALID")}`);
    if (result.verification.ageSeconds !== undefined) {
      console.log(`  ${ansi.dim(`Timestamp age: ${result.verification.ageSeconds}s`)}`);
    }
    console.log();
    return 0;
  }

  console.log(`  ${ansi.red("✗ SIGNATURE INVALID")} ${ansi.dim(`(${result.verification.code})`)}`);
  if (result.verification.expectedSignature) {
    console.log(`  ${ansi.dim("Expected:")} ${result.verification.expectedSignature}`);
  }
  if (result.verification.receivedSignature) {
    console.log(`  ${ansi.dim("Received:")} ${result.verification.receivedSignature}`);
  }

  console.log(ansi.bold("\nDiagnosis:\n"));
  for (const d of result.diagnoses) {
    console.log(`  ${ansi.yellow("•")} ${ansi.bold(d.title)}`);
    console.log(`    ${d.detail}`);
    console.log(`    ${ansi.green("Fix:")} ${d.fix}\n`);
  }
  return 1;
}

async function cmdDemoServer(args: string[]): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      provider: { type: "string", short: "p", default: "stripe" },
      secret: { type: "string", short: "s", default: "whsec_test_secret" },
      port: { type: "string", default: "4040" },
      buggy: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    console.log(`
Usage: sigfire demo-server [--provider stripe] [--secret whsec_test_secret] [--port 4040] [--buggy]

Starts a local HTTP receiver so you can test \`sigfire fire\` and \`sigfire audit\` immediately.
Pass --buggy to intentionally simulate common verification vulnerabilities.
`);
    return 0;
  }

  const running = await startDemoServer({
    provider: values.provider!,
    secret: values.secret!,
    port: Number(values.port),
    buggy: values.buggy,
    onLog: (msg) => console.log(`  ${ansi.dim(new Date().toISOString())} ${msg}`),
  });

  const mode = values.buggy ? ansi.red("BUGGY MODE") : ansi.green("SECURE MODE");
  console.log(`\n${ansi.bold("sigfire demo-server")} (${mode})`);
  console.log(`  Listening: ${ansi.cyan(running.url)}`);
  console.log(`  Provider:  ${values.provider}`);
  console.log(`  Secret:    ${values.secret}`);
  console.log(`\n  Try in another terminal:`);
  console.log(
    `  ${ansi.bold(`sigfire audit ${values.provider} --url ${running.url} --secret ${values.secret}`)}\n`,
  );

  await new Promise<void>((resolve) => {
    process.on("SIGINT", async () => {
      await running.close();
      resolve();
    });
    process.on("SIGTERM", async () => {
      await running.close();
      resolve();
    });
  });
  return 0;
}

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || command === "-h" || command === "--help" || command === "help") {
    printHelp();
    process.exit(0);
  }
  if (command === "-v" || command === "--version") {
    console.log(VERSION);
    process.exit(0);
  }

  let code = 0;
  switch (command) {
    case "providers":
      code = await cmdProviders(rest);
      break;
    case "events":
      code = await cmdEvents(rest);
      break;
    case "keygen":
      code = await cmdKeygen(rest);
      break;
    case "fire":
      code = await cmdFire(rest);
      break;
    case "audit":
      code = await cmdAudit(rest);
      break;
    case "explain":
      code = await cmdExplain(rest);
      break;
    case "demo-server":
      code = await cmdDemoServer(rest);
      break;
    default:
      console.error(ansi.red(`Unknown command "${command}". Run "sigfire --help" for usage.`));
      code = 1;
  }

  process.exit(code);
}

main().catch((err) => {
  console.error(ansi.red(`Error: ${err instanceof Error ? err.message : String(err)}`));
  process.exit(1);
});
