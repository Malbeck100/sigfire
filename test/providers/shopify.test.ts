import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it } from "node:test";
import { getProvider, shopifyProvider } from "../../src/index.js";

describe("Shopify webhook provider", () => {
  const secret = "hush";
  const now = 1_750_000_000;

  it("is registered in the provider registry", () => {
    assert.equal(getProvider("shopify"), shopifyProvider);
    assert.equal(getProvider("SHOPIFY").id, "shopify");
    assert.equal(shopifyProvider.signatureHeader, "X-Shopify-Hmac-Sha256");
    assert.equal(shopifyProvider.supportsTimestamp, false);
  });

  it("signs and verifies all fixtures round-trip", () => {
    assert.deepEqual(
      shopifyProvider.fixtures.map((f) => f.name),
      ["orders/create", "orders/paid", "products/update", "app/uninstalled"],
    );
    for (const fixture of shopifyProvider.fixtures) {
      const body = JSON.stringify(fixture.buildPayload({ eventId: "evt_1", timestamp: now }));
      const signed = shopifyProvider.sign({ body, secret, timestamp: now, event: fixture.name });
      assert.equal(signed.headers["X-Shopify-Topic"], fixture.headerEvent);
      const res = shopifyProvider.verify({ body: signed.body, headers: signed.headers, secret, now });
      assert.equal(res.valid, true, res.reason);
      assert.equal(res.code, "OK");
    }
  });

  it("emits the Shopify delivery metadata headers", () => {
    const signed = shopifyProvider.sign({
      body: '{"id":1}',
      secret,
      timestamp: now,
      event: "products/update",
      eventId: "delivery-123",
    });
    assert.equal(signed.headers["Content-Type"], "application/json");
    assert.equal(signed.headers["X-Shopify-Topic"], "products/update");
    assert.equal(signed.headers["X-Shopify-Shop-Domain"], "snowdevil.myshopify.com");
    assert.equal(signed.headers["X-Shopify-Webhook-Id"], "delivery-123");
    assert.match(signed.headers["X-Shopify-Event-Id"] ?? "", /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    assert.equal(signed.headers["X-Shopify-Triggered-At"], new Date(now * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"));
    assert.ok(signed.headers["X-Shopify-API-Version"]);
  });

  it("signs the raw body with HMAC-SHA256 base64, matching node:crypto", () => {
    const body = '{"id":820982911946154508,"email":"jon@example.com","total_price":"409.94"}';
    const expected = crypto.createHmac("sha256", secret).update(body).digest("base64");
    const signed = shopifyProvider.sign({ body, secret, timestamp: now, event: "orders/create" });
    assert.equal(signed.headers["X-Shopify-Hmac-Sha256"], expected);
    assert.match(expected, /^[A-Za-z0-9+/]{43}=$/);
    assert.notEqual(expected, crypto.createHmac("sha256", secret).update(body).digest("hex"));

    const res = shopifyProvider.verify({ body, headers: { "X-Shopify-Hmac-Sha256": expected }, secret, now });
    assert.equal(res.valid, true);
    assert.equal(res.expectedSignature, expected);
  });

  it("signs and verifies Buffer bodies byte-for-byte, including UTF-8", () => {
    const body = Buffer.from('{"title":"Café Münster \\u2603","price":"9.99"}', "utf8");
    const signed = shopifyProvider.sign({ body, secret, timestamp: now });
    assert.equal(signed.headers["X-Shopify-Hmac-Sha256"], crypto.createHmac("sha256", secret).update(body).digest("base64"));
    assert.equal(shopifyProvider.verify({ body, headers: signed.headers, secret, now }).valid, true);
  });

  it("matches Shopify's documented manual verification snippet", () => {
    // Mirrors https://shopify.dev/docs/apps/build/webhooks/verify-deliveries (manual verification):
    // digest = base64(HMAC-SHA256(client secret, raw body)); compare with timingSafeEqual.
    const body = Buffer.from('{"id":9554194432293,"title":"T-Shirt"}', "utf8");
    const signed = shopifyProvider.sign({ body, secret, timestamp: now, event: "products/update" });
    const shopifyHmac = signed.headers["X-Shopify-Hmac-Sha256"]!;
    const digest = crypto.createHmac("sha256", secret).update(body).digest("base64");
    const expected = Buffer.from(digest, "utf8");
    const actual = Buffer.from(shopifyHmac, "utf8");
    assert.equal(expected.length, actual.length);
    assert.equal(crypto.timingSafeEqual(expected, actual), true);
  });

  it("looks up the signature header case-insensitively", () => {
    const body = '{"id":1}';
    const signed = shopifyProvider.sign({ body, secret, timestamp: now });
    const res = shopifyProvider.verify({
      body,
      headers: { "x-shopify-hmac-sha256": signed.headers["X-Shopify-Hmac-Sha256"]! },
      secret,
      now,
    });
    assert.equal(res.valid, true, res.reason);
  });

  it("rejects an invalid signature of the right length", () => {
    const body = '{"id":1}';
    const other = crypto.createHmac("sha256", "another_secret").update(body).digest("base64");
    const res = shopifyProvider.verify({ body, headers: { "X-Shopify-Hmac-Sha256": other }, secret, now });
    assert.equal(res.valid, false);
    assert.equal(res.code, "SIGNATURE_MISMATCH");
  });

  it("rejects a signature that differs only in the last character", () => {
    const body = '{"id":1}';
    const signed = shopifyProvider.sign({ body, secret, timestamp: now });
    const sig = signed.headers["X-Shopify-Hmac-Sha256"]!;
    const flipped = sig.slice(0, 42) + (sig[42] === "A" ? "B" : "A") + "=";
    assert.notEqual(flipped, sig);
    const res = shopifyProvider.verify({ body, headers: { "X-Shopify-Hmac-Sha256": flipped }, secret, now });
    assert.equal(res.valid, false);
    assert.equal(res.code, "SIGNATURE_MISMATCH");
  });

  it("rejects a tampered body", () => {
    const signed = shopifyProvider.sign({ body: '{"id":1,"total_price":"10.00"}', secret, timestamp: now });
    const res = shopifyProvider.verify({
      body: '{"id":1,"total_price":"0.00"}',
      headers: signed.headers,
      secret,
      now,
    });
    assert.equal(res.valid, false);
    assert.equal(res.code, "SIGNATURE_MISMATCH");
  });

  it("rejects a body that was re-serialized with different whitespace", () => {
    const signed = shopifyProvider.sign({ body: '{"id":1,"ok":true}', secret, timestamp: now });
    const res = shopifyProvider.verify({ body: '{ "id": 1, "ok": true }', headers: signed.headers, secret, now });
    assert.equal(res.valid, false);
    assert.equal(res.code, "SIGNATURE_MISMATCH");
  });

  it("rejects the wrong secret", () => {
    const signed = shopifyProvider.sign({ body: '{"id":1}', secret, timestamp: now });
    const res = shopifyProvider.verify({ body: signed.body, headers: signed.headers, secret: "wrong", now });
    assert.equal(res.valid, false);
    assert.equal(res.code, "SIGNATURE_MISMATCH");
  });

  it("rejects a missing or empty signature header", () => {
    const signed = shopifyProvider.sign({ body: '{"id":1}', secret, timestamp: now });
    const headers = { ...signed.headers };
    delete headers["X-Shopify-Hmac-Sha256"];
    const missing = shopifyProvider.verify({ body: signed.body, headers, secret, now });
    assert.equal(missing.valid, false);
    assert.equal(missing.code, "MISSING_SIGNATURE");

    const empty = shopifyProvider.verify({
      body: signed.body,
      headers: { ...headers, "X-Shopify-Hmac-Sha256": "" },
      secret,
      now,
    });
    assert.equal(empty.valid, false);
    assert.equal(empty.code, "MISSING_SIGNATURE");
  });

  it("reports hex digests and truncated values as malformed", () => {
    const body = '{"id":1}';
    const hex = crypto.createHmac("sha256", secret).update(body).digest("hex");
    const hexRes = shopifyProvider.verify({ body, headers: { "X-Shopify-Hmac-Sha256": hex }, secret, now });
    assert.equal(hexRes.valid, false);
    assert.equal(hexRes.code, "MALFORMED_SIGNATURE");

    const signed = shopifyProvider.sign({ body, secret, timestamp: now });
    const truncated = signed.headers["X-Shopify-Hmac-Sha256"]!.slice(0, 20);
    const truncRes = shopifyProvider.verify({ body, headers: { "X-Shopify-Hmac-Sha256": truncated }, secret, now });
    assert.equal(truncRes.valid, false);
    assert.equal(truncRes.code, "MALFORMED_SIGNATURE");

    const unpadded = signed.headers["X-Shopify-Hmac-Sha256"]!.slice(0, 43);
    const padRes = shopifyProvider.verify({ body, headers: { "X-Shopify-Hmac-Sha256": unpadded }, secret, now });
    assert.equal(padRes.valid, false);
    assert.equal(padRes.code, "MALFORMED_SIGNATURE");
  });

  it("compares signatures safely when the header is much longer or shorter", () => {
    const body = '{"id":1}';
    const signed = shopifyProvider.sign({ body, secret, timestamp: now });
    const sig = signed.headers["X-Shopify-Hmac-Sha256"]!;
    for (const candidate of [sig + sig, sig.repeat(10), "A", ""]) {
      const res = shopifyProvider.verify({ body, headers: { "X-Shopify-Hmac-Sha256": candidate }, secret, now });
      assert.equal(res.valid, false);
    }
  });

  it("does not expire old signatures: Shopify has no timestamp replay check", () => {
    const signed = shopifyProvider.sign({ body: '{"id":1}', secret, timestamp: now - 86400 });
    const res = shopifyProvider.verify({ body: signed.body, headers: signed.headers, secret, now });
    assert.equal(res.valid, true, res.reason);
  });

  it("uses the default event when none is given", () => {
    const signed = shopifyProvider.sign({ body: '{"id":1}', secret, timestamp: now });
    assert.equal(signed.event, "orders/create");
    assert.equal(signed.headers["X-Shopify-Topic"], "orders/create");
    assert.ok(signed.headers["X-Shopify-Webhook-Id"]);
  });
});
