import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it } from "node:test";
import { createSignedWebhook, explainSignature } from "../src/index.js";

describe("explainSignature diagnostics", () => {
  const now = 1_750_000_000;

  it("reports valid signature with zero diagnoses", () => {
    const wh = createSignedWebhook({
      provider: "stripe",
      secret: "whsec_demo",
      timestamp: now,
    });
    const res = explainSignature({
      provider: "stripe",
      body: wh.body,
      headers: wh.headers,
      secret: "whsec_demo",
      now,
    });
    assert.equal(res.valid, true);
    assert.equal(res.diagnoses.length, 0);
  });

  it("detects JSON reformatting (express.json() pretty-printed vs minified)", () => {
    const minified = JSON.stringify({ id: "evt_1", amount: 5000, nested: { ok: true } });
    const pretty = JSON.stringify(JSON.parse(minified), null, 2);
    const wh = createSignedWebhook({
      provider: "stripe",
      secret: "whsec_demo",
      body: minified,
      timestamp: now,
    });

    const res = explainSignature({
      provider: "stripe",
      body: pretty,
      headers: wh.headers,
      secret: "whsec_demo",
      now,
    });
    assert.equal(res.valid, false);
    assert.ok(res.diagnoses.some((d) => d.code === "JSON_REFORMATTED"));
  });

  it("detects trailing newline mismatch", () => {
    const raw = '{"hello":"world"}';
    const wh = createSignedWebhook({
      provider: "github",
      secret: "gh_sec",
      body: raw,
    });
    const res = explainSignature({
      provider: "github",
      body: `${raw}\n`,
      headers: wh.headers,
      secret: "gh_sec",
    });
    assert.equal(res.valid, false);
    assert.ok(res.diagnoses.some((d) => d.code === "TRAILING_NEWLINE"));
  });

  it("detects CRLF vs LF line-ending conversion", () => {
    const lfBody = '{\n  "a": 1,\n  "b": 2\n}';
    const crlfBody = lfBody.replace(/\n/g, "\r\n");
    const wh = createSignedWebhook({
      provider: "linear",
      secret: "lin_sec",
      body: lfBody,
    });
    const res = explainSignature({
      provider: "linear",
      body: crlfBody,
      headers: wh.headers,
      secret: "lin_sec",
    });
    assert.equal(res.valid, false);
    assert.ok(res.diagnoses.some((d) => d.code === "LINE_ENDINGS_CRLF_TO_LF"));
  });

  it("detects timestamp window expiration when crypto itself is valid", () => {
    const wh = createSignedWebhook({
      provider: "slack",
      secret: "slack_sec",
      timestamp: now - 900,
    });
    const res = explainSignature({
      provider: "slack",
      body: wh.body,
      headers: wh.headers,
      secret: "slack_sec",
      now,
    });
    assert.equal(res.valid, false);
    assert.ok(res.diagnoses.some((d) => d.code === "TIMESTAMP_WINDOW_ONLY"));
  });

  it("detects stray whitespace/newline in signing secret", () => {
    const wh = createSignedWebhook({
      provider: "github",
      secret: "my_clean_secret",
      body: '{"ok":true}',
    });
    const res = explainSignature({
      provider: "github",
      body: wh.body,
      headers: wh.headers,
      secret: "my_clean_secret\n",
    });
    assert.equal(res.valid, false);
    assert.ok(res.diagnoses.some((d) => d.code === "SECRET_WHITESPACE"));
  });

  it("detects missing sha256= prefix on GitHub signature", () => {
    const wh = createSignedWebhook({
      provider: "github",
      secret: "gh_sec",
      body: '{"ok":true}',
    });
    const stripped = wh.headers["X-Hub-Signature-256"]!.replace(/^sha256=/, "");
    const res = explainSignature({
      provider: "github",
      body: wh.body,
      headers: { "X-Hub-Signature-256": stripped },
      secret: "gh_sec",
    });
    assert.equal(res.valid, false);
    assert.ok(res.diagnoses.some((d) => d.code === "MISSING_PREFIX"));
  });

  it("detects Standard Webhooks whsec_ secret hashed as literal UTF-8 instead of base64", () => {
    const secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    const msgId = "msg_123";
    const body = '{"ok":true}';
    // Buggy sender hashed the literal `whsec_...` string instead of base64 decoding
    const buggySig = `v1,${crypto
      .createHmac("sha256", secret)
      .update(`${msgId}.${now}.${body}`)
      .digest("base64")}`;

    const res = explainSignature({
      provider: "standard-webhooks",
      body,
      secret,
      now,
      headers: {
        "webhook-id": msgId,
        "webhook-timestamp": String(now),
        "webhook-signature": buggySig,
      },
    });
    assert.equal(res.valid, false);
    assert.ok(res.diagnoses.some((d) => d.code === "WHSEC_NOT_BASE64_DECODED"));
  });
});
