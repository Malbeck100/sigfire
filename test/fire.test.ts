import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { fireWebhook, startDemoServer } from "../src/index.js";

describe("fireWebhook delivery engine", () => {
  it("supports dry-run without making network requests", async () => {
    const result = await fireWebhook({
      provider: "stripe",
      event: "payment_intent.succeeded",
      url: "http://127.0.0.1:1/unreachable",
      secret: "whsec_dry",
      dryRun: true,
    });
    assert.equal(result.attempts.length, 1);
    assert.equal(result.attempts[0]?.dryRun, true);
    assert.equal(result.attempts[0]?.ok, true);
    assert.ok(result.attempts[0]?.requestHeaders["Stripe-Signature"]);
  });

  it("delivers duplicate identical signed events when duplicate > 1", async () => {
    const server = await startDemoServer({
      provider: "standard-webhooks",
      secret: "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
      port: 0,
    });
    try {
      const result = await fireWebhook({
        provider: "svix",
        url: server.url,
        secret: "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
        duplicate: 3,
      });
      assert.equal(result.attempts.length, 3);
      assert.ok(result.attempts.every((a) => a.status === 200));
      assert.equal(result.attempts[0]?.eventId, result.attempts[1]?.eventId);
      assert.equal(result.attempts[1]?.eventId, result.attempts[2]?.eventId);
      assert.match(result.attempts[1]?.responseBody ?? "", /"duplicate":true/);
    } finally {
      await server.close();
    }
  });

  it("delivers newest-first timestamps in out-of-order mode", async () => {
    const result = await fireWebhook({
      provider: "stripe",
      url: "http://127.0.0.1:1/unreachable",
      secret: "whsec_ooo",
      duplicate: 3,
      outOfOrder: true,
      dryRun: true,
      timestamp: 1_750_000_100,
    });
    assert.equal(result.attempts.length, 3);
    assert.ok(result.attempts[0]!.timestamp > result.attempts[1]!.timestamp);
    assert.ok(result.attempts[1]!.timestamp > result.attempts[2]!.timestamp);
  });
});
