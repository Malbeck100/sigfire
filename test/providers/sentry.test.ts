import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it } from "node:test";
import { sentryProvider } from "../../src/providers/sentry.js";

describe("Sentry webhook provider", () => {
  const secret = "test_sentry_secret";
  const now = 1_750_000_000;

  it("signs and verifies all fixtures round-trip", () => {
    for (const fixture of sentryProvider.fixtures) {
      const body = JSON.stringify(fixture.buildPayload({ eventId: "evt_1", timestamp: now }));
      const signed = sentryProvider.sign({ body, secret, timestamp: now, event: fixture.name });
      const res = sentryProvider.verify({ body: signed.body, headers: signed.headers, secret, now });
      assert.equal(res.valid, true, res.reason);
    }
  });

  it("rejects tampered payloads and wrong secrets", () => {
    const signed = sentryProvider.sign({ body: '{"ok":true}', secret, timestamp: now });
    assert.equal(
      sentryProvider.verify({ body: '{"ok":false}', headers: signed.headers, secret, now }).valid,
      false,
    );
    assert.equal(
      sentryProvider.verify({ body: signed.body, headers: signed.headers, secret: "wrong", now }).valid,
      false,
    );
  });

  it("signs the raw body with HMAC-SHA256 hex, matching node:crypto", () => {
    const body = '{"action":"created","data":{"issue":{"id":"evt_1"}}}';
    const expected = crypto.createHmac("sha256", secret).update(body).digest("hex");
    const signed = sentryProvider.sign({ body, secret, timestamp: now, event: "issue.created" });
    assert.equal(signed.headers["Sentry-Hook-Signature"], expected);
    assert.equal(signed.headers["Sentry-Hook-Resource"], "issue");
    assert.equal(signed.headers["Sentry-Hook-Timestamp"], String(now));
    assert.ok(signed.headers["Request-ID"]);
    const res = sentryProvider.verify({ body, headers: { "Sentry-Hook-Signature": expected }, secret, now });
    assert.equal(res.valid, true);
  });

  it("does not expire old signatures: Sentry has no timestamp replay check", () => {
    const signed = sentryProvider.sign({ body: '{"ok":true}', secret, timestamp: now - 3600 });
    const res = sentryProvider.verify({ body: signed.body, headers: signed.headers, secret, now });
    assert.equal(res.valid, true, res.reason);
  });

  it("rejects a missing signature header", () => {
    const res = sentryProvider.verify({ body: '{"ok":true}', headers: {}, secret, now });
    assert.equal(res.valid, false);
    assert.equal(res.code, "MISSING_SIGNATURE");
  });
});
