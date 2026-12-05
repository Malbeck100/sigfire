#!/usr/bin/env node
/**
 * Scaffolds a new webhook provider module and its contract test file.
 * Usage: npm run new-provider -- <provider-id>
 * Example: npm run new-provider -- shopify
 */
import fs from "node:fs";
import path from "node:path";

const rawArg = process.argv[2];
if (!rawArg || !/^[a-z0-9][a-z0-9-]*$/.test(rawArg)) {
  console.error("Usage: npm run new-provider -- <lowercase-provider-id>");
  console.error("Example: npm run new-provider -- shopify");
  process.exit(1);
}

const id = rawArg;
const camel = id.replace(/-([a-z0-9])/g, (_, ch) => ch.toUpperCase());
const displayName = id
  .split("-")
  .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
  .join(" ");

const providerPath = path.resolve("src", "providers", `${id}.ts`);
const testDir = path.resolve("test", "providers");
const testPath = path.resolve(testDir, `${id}.test.ts`);

if (fs.existsSync(providerPath)) {
  console.error(`Provider file already exists: ${providerPath}`);
  process.exit(1);
}

const providerTemplate = `import {
  getHeader,
  hmacSha256,
  nowSeconds,
  randomId,
  safeEqualString,
  toBuffer,
} from "../crypto.js";
import type {
  EventFixture,
  SignedWebhook,
  SignInput,
  VerifyInput,
  VerifyResult,
  WebhookProvider,
} from "../types.js";

// TODO: Update with the provider's official signature header name.
const SIGNATURE_HEADER = "X-${displayName.replace(/\s+/g, "-")}-Signature";

const fixtures: readonly EventFixture[] = [
  {
    name: "example.created",
    description: "TODO: Replace with a realistic ${displayName} webhook event",
    buildPayload: ({ eventId, timestamp }) => ({
      id: eventId,
      event: "example.created",
      created_at: new Date(timestamp * 1000).toISOString(),
    }),
  },
];

export const ${camel}Provider: WebhookProvider = {
  id: "${id}",
  name: "${displayName}",
  // TODO: Link to the official ${displayName} webhook signature documentation.
  docsUrl: "https://example.com/docs/webhooks",
  algorithm: "TODO: Describe the exact signing scheme (e.g. HMAC-SHA256 base64 over raw body)",
  signatureHeader: SIGNATURE_HEADER,
  // TODO: Set to true if the signature binds a timestamp header/field.
  supportsTimestamp: false,
  defaultEvent: "example.created",
  fixtures,

  sign(input: SignInput): SignedWebhook {
    const timestamp = input.timestamp ?? nowSeconds();
    const eventId = input.eventId ?? randomId("evt");
    const event = input.event ?? this.defaultEvent;
    const bodyBuf = toBuffer(input.body);
    const bodyStr = bodyBuf.toString("utf8");

    // TODO: Implement the official ${displayName} signing algorithm.
    const signature = hmacSha256(input.secret, bodyBuf, "hex");

    return {
      provider: this.id,
      event,
      body: bodyStr,
      timestamp,
      eventId,
      signatureHeader: this.signatureHeader,
      headers: {
        "Content-Type": "application/json",
        [SIGNATURE_HEADER]: signature,
      },
    };
  },

  verify(input: VerifyInput): VerifyResult {
    const header = getHeader(input.headers, this.signatureHeader);
    if (!header) {
      return {
        valid: false,
        code: "MISSING_SIGNATURE",
        reason: \`Missing \${this.signatureHeader} header.\`,
      };
    }

    const bodyBuf = toBuffer(input.body);
    const expected = hmacSha256(input.secret, bodyBuf, "hex");

    if (!safeEqualString(header, expected)) {
      return {
        valid: false,
        code: "SIGNATURE_MISMATCH",
        reason: "${displayName} signature does not match the raw request body.",
        expectedSignature: expected,
        receivedSignature: header,
      };
    }

    return {
      valid: true,
      code: "OK",
      expectedSignature: expected,
      receivedSignature: header,
    };
  },
};
`;

const testTemplate = `import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ${camel}Provider } from "../../src/providers/${id}.js";

describe("${displayName} webhook provider", () => {
  const secret = "test_${id}_secret";
  const now = 1_750_000_000;

  it("signs and verifies all fixtures round-trip", () => {
    for (const fixture of ${camel}Provider.fixtures) {
      const body = JSON.stringify(fixture.buildPayload({ eventId: "evt_1", timestamp: now }));
      const signed = ${camel}Provider.sign({ body, secret, timestamp: now, event: fixture.name });
      const res = ${camel}Provider.verify({ body: signed.body, headers: signed.headers, secret, now });
      assert.equal(res.valid, true, res.reason);
    }
  });

  it("rejects tampered payloads and wrong secrets", () => {
    const signed = ${camel}Provider.sign({ body: '{"ok":true}', secret, timestamp: now });
    assert.equal(
      ${camel}Provider.verify({ body: '{"ok":false}', headers: signed.headers, secret, now }).valid,
      false,
    );
    assert.equal(
      ${camel}Provider.verify({ body: signed.body, headers: signed.headers, secret: "wrong", now }).valid,
      false,
    );
  });

  // TODO: Add an official test vector from ${displayName}'s webhook documentation!
});
`;

fs.mkdirSync(testDir, { recursive: true });
fs.writeFileSync(providerPath, providerTemplate, "utf8");
fs.writeFileSync(testPath, testTemplate, "utf8");

console.log(`Created ${path.relative(process.cwd(), providerPath)}`);
console.log(`Created ${path.relative(process.cwd(), testPath)}`);
console.log("\nNext steps:");
console.log(`  1. Implement the official ${displayName} signing spec in src/providers/${id}.ts`);
console.log(`  2. Export and register ${camel}Provider in src/providers/index.ts and src/index.ts`);
console.log("  3. Add official spec test vectors in test/providers/" + id + ".test.ts");
console.log("  4. Run: npm run typecheck && npm test");
