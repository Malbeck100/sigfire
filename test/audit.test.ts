import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { auditEndpoint, startDemoServer } from "../src/index.js";

describe("auditEndpoint live security suite", () => {
  it("passes all 6 checks against the secure Stripe reference receiver", async () => {
    const server = await startDemoServer({
      provider: "stripe",
      secret: "whsec_secure_test",
      port: 0,
      buggy: false,
    });
    try {
      const report = await auditEndpoint({
        provider: "stripe",
        url: server.url,
        secret: "whsec_secure_test",
      });
      assert.equal(report.passed, true);
      assert.equal(report.summary.pass, 6);
      assert.equal(report.summary.fail, 0);
    } finally {
      await server.close();
    }
  });

  it("catches missing-signature bypass and expired-timestamp replay in buggy mode", async () => {
    const server = await startDemoServer({
      provider: "stripe",
      secret: "whsec_buggy_test",
      port: 0,
      buggy: true,
    });
    try {
      const report = await auditEndpoint({
        provider: "stripe",
        url: server.url,
        secret: "whsec_buggy_test",
      });
      assert.equal(report.passed, false);
      const byId = new Map(report.checks.map((c) => [c.id, c]));
      assert.equal(byId.get("valid-signature")?.status, "PASS");
      assert.equal(byId.get("tampered-body")?.status, "PASS");
      assert.equal(byId.get("missing-signature")?.status, "FAIL");
      assert.equal(byId.get("expired-timestamp")?.status, "FAIL");
    } finally {
      await server.close();
    }
  });

  it("skips expired-timestamp check cleanly for non-timestamped providers (GitHub)", async () => {
    const server = await startDemoServer({
      provider: "github",
      secret: "gh_secure_test",
      port: 0,
      buggy: false,
    });
    try {
      const report = await auditEndpoint({
        provider: "github",
        url: server.url,
        secret: "gh_secure_test",
      });
      assert.equal(report.passed, true);
      assert.equal(report.summary.pass, 5);
      assert.equal(report.summary.skip, 1);
      assert.equal(report.summary.fail, 0);
    } finally {
      await server.close();
    }
  });

  it("works end-to-end with Discord Ed25519 asymmetric verification", async () => {
    const server = await startDemoServer({
      provider: "discord",
      secret: "my_dev_discord_seed",
      port: 0,
      buggy: false,
    });
    try {
      const report = await auditEndpoint({
        provider: "discord",
        url: server.url,
        secret: "my_dev_discord_seed",
      });
      assert.equal(report.passed, true);
      assert.equal(report.summary.pass, 6);
      assert.ok(report.metadata?.["publicKeyHex"]);
    } finally {
      await server.close();
    }
  });
});
