import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it } from "node:test";
import {
  BUILTIN_PROVIDERS,
  createSignedWebhook,
  generateEd25519KeyPair,
  getProvider,
  listProviders,
} from "../src/index.js";

describe("Provider registry & universal contract", () => {
  it("lists all built-in providers and resolves aliases", () => {
    const ids = listProviders().map((p) => p.id);
    assert.deepEqual(
      ids,
      BUILTIN_PROVIDERS.map((p) => p.id),
    );
    assert.ok(ids.includes("stripe"));
    assert.ok(ids.includes("gitlab"));
    assert.ok(ids.includes("sentry"));
    assert.ok(ids.includes("shopify"));
    assert.equal(getProvider("svix").id, "standard-webhooks");
    assert.equal(getProvider("STRIPE").id, "stripe");
    assert.throws(() => getProvider("nonexistent"), /Unknown webhook provider/);
  });

  for (const provider of BUILTIN_PROVIDERS) {
    describe(`Provider contract: ${provider.id}`, () => {
      const secret =
        provider.id === "standard-webhooks"
          ? `whsec_${Buffer.from("sigfire-test-secret-bytes-32char").toString("base64")}`
          : provider.id === "discord"
            ? generateEd25519KeyPair().privateKeyHex
            : "sigfire_test_secret_12345";

      const now = 1_750_000_000;

      it("signs and verifies every built-in fixture round-trip", () => {
        assert.ok(provider.fixtures.length > 0);
        for (const fixture of provider.fixtures) {
          const wh = createSignedWebhook({
            provider: provider.id,
            event: fixture.name,
            secret,
            timestamp: now,
          });
          assert.equal(wh.provider, provider.id);
          assert.ok(wh.headers[provider.signatureHeader]);
          const res = provider.verify({
            body: wh.body,
            headers: wh.headers,
            secret,
            now,
          });
          assert.equal(res.valid, true, `${provider.id}/${fixture.name}: ${res.reason}`);
        }
      });

      if (provider.id === "gitlab") {
        it("does not treat the shared token as a body signature", () => {
          const wh = createSignedWebhook({
            provider: provider.id,
            secret,
            timestamp: now,
          });
          const res = provider.verify({
            body: `${wh.body} `,
            headers: wh.headers,
            secret,
            now,
          });
          assert.equal(res.valid, true);
        });
      } else {
        it("rejects tampered body bytes", () => {
          const wh = createSignedWebhook({
            provider: provider.id,
            secret,
            timestamp: now,
          });
          const res = provider.verify({
            body: `${wh.body} `,
            headers: wh.headers,
            secret,
            now,
          });
          assert.equal(res.valid, false);
          assert.equal(res.code, "SIGNATURE_MISMATCH");
        });
      }

      it("rejects wrong secret", () => {
        const wh = createSignedWebhook({
          provider: provider.id,
          secret,
          timestamp: now,
        });
        const wrongSecret =
          provider.id === "discord"
            ? generateEd25519KeyPair().publicKeyHex
            : "completely_different_secret";
        const res = provider.verify({
          body: wh.body,
          headers: wh.headers,
          secret: wrongSecret,
          now,
        });
        assert.equal(res.valid, false);
        assert.equal(res.code, "SIGNATURE_MISMATCH");
      });

      it("rejects missing signature header", () => {
        const wh = createSignedWebhook({
          provider: provider.id,
          secret,
          timestamp: now,
        });
        const headers = { ...wh.headers };
        delete headers[provider.signatureHeader];
        const res = provider.verify({ body: wh.body, headers, secret, now });
        assert.equal(res.valid, false);
        assert.equal(res.code, "MISSING_SIGNATURE");
      });

      if (provider.supportsTimestamp) {
        it("rejects expired timestamps outside tolerance", () => {
          const wh = createSignedWebhook({
            provider: provider.id,
            secret,
            timestamp: now - 600,
          });
          const res = provider.verify({
            body: wh.body,
            headers: wh.headers,
            secret,
            now,
            toleranceSeconds: 300,
          });
          assert.equal(res.valid, false);
          assert.equal(res.code, "TIMESTAMP_EXPIRED");
        });
      }
    });
  }
});

describe("Official cryptographic spec vectors", () => {
  it("GitHub matches official docs vector (sha256 HMAC of 'Hello, World!' with 'It's a Secret to Everybody')", () => {
    // Official GitHub webhook validation docs test vector
    const body = "Hello, World!";
    const secret = "It's a Secret to Everybody";
    const expectedSig =
      "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    const github = getProvider("github");
    const signed = github.sign({ body, secret });
    assert.equal(signed.headers["X-Hub-Signature-256"], expectedSig);

    const verified = github.verify({
      body,
      headers: { "X-Hub-Signature-256": expectedSig },
      secret,
    });
    assert.equal(verified.valid, true);
  });

  it("Stripe supports multiple rotated v1 signatures in one header", () => {
    const stripe = getProvider("stripe");
    const ts = 1_750_000_000;
    const body = '{"id":"evt_1"}';
    const secret = "whsec_live_rotation";
    const realSig = crypto
      .createHmac("sha256", secret)
      .update(`${ts}.${body}`)
      .digest("hex");

    const res = stripe.verify({
      body,
      secret,
      now: ts + 5,
      headers: {
        "Stripe-Signature": `t=${ts},v1=0000000000000000000000000000000000000000000000000000000000000000,v1=${realSig}`,
      },
    });
    assert.equal(res.valid, true);
  });

  it("Slack matches official docs v0 HMAC test vector", () => {
    // Official Slack request verification docs test vector
    const secret = "8f742231b10e8888abcd99yyyzzz85a5";
    const timestamp = 1531420618;
    const body =
      "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c";
    const expected =
      "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503";

    const slack = getProvider("slack");
    const signed = slack.sign({ body, secret, timestamp });
    assert.equal(signed.headers["X-Slack-Signature"], expected);

    const verified = slack.verify({
      body,
      secret,
      now: timestamp,
      headers: {
        "X-Slack-Signature": expected,
        "X-Slack-Request-Timestamp": String(timestamp),
      },
    });
    assert.equal(verified.valid, true);
  });

  it("Discord signs with Ed25519 private key and verifies with raw 64-char hex public key", () => {
    const discord = getProvider("discord");
    const pair = generateEd25519KeyPair();
    const ts = 1_750_000_000;
    const body = JSON.stringify({ type: 1 });

    const signed = discord.sign({ body, secret: pair.privateKeyHex, timestamp: ts });
    assert.equal(signed.metadata?.["publicKeyHex"], pair.publicKeyHex);

    const verifiedWithPub = discord.verify({
      body,
      headers: signed.headers,
      secret: pair.publicKeyHex,
      now: ts,
    });
    assert.equal(verifiedWithPub.valid, true);
  });

  it("Standard Webhooks base64-decodes whsec_ secret and supports space-delimited rotated signatures", () => {
    const svix = getProvider("standard-webhooks");
    const rawKey = Buffer.from("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "base64");
    const secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    const msgId = "msg_p5jXN8AQM9LWM0D4loKWxJek";
    const ts = 1614265330;
    const body = '{"test": 2432232314}';

    const expectedB64 = crypto
      .createHmac("sha256", rawKey)
      .update(`${msgId}.${ts}.${body}`)
      .digest("base64");

    const signed = svix.sign({ body, secret, timestamp: ts, eventId: msgId });
    assert.equal(signed.headers["webhook-signature"], `v1,${expectedB64}`);

    const verifiedRotated = svix.verify({
      body,
      secret,
      now: ts,
      headers: {
        "webhook-id": msgId,
        "webhook-timestamp": String(ts),
        "webhook-signature": `v1,invalidBase64== v1,${expectedB64}`,
      },
    });
    assert.equal(verifiedRotated.valid, true);
  });
});
