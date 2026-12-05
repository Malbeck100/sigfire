import crypto from "node:crypto";
import { getHeader, hmacSha256, nowSeconds, safeEqualString, toBuffer } from "../crypto.js";
import type { EventFixture, SignedWebhook, SignInput, VerifyInput, VerifyResult, WebhookProvider } from "../types.js";

const fixtures: readonly EventFixture[] = [
  {
    name: "push",
    description: "One or more commits were pushed to a repository branch",
    headerEvent: "push",
    buildPayload: ({ eventId, timestamp }) => ({
      ref: "refs/heads/main",
      before: "0000000000000000000000000000000000000000",
      after: crypto.createHash("sha1").update(eventId).digest("hex"),
      repository: {
        id: 10042,
        name: "demo-app",
        full_name: "acme/demo-app",
        private: false,
      },
      pusher: { name: "octocat", email: "octocat@example.com" },
      head_commit: {
        id: crypto.createHash("sha1").update(eventId).digest("hex"),
        message: "fix: validate webhook signatures on raw body",
        timestamp: new Date(timestamp * 1000).toISOString(),
      },
    }),
  },
  {
    name: "pull_request.opened",
    description: "A pull request was opened",
    headerEvent: "pull_request",
    buildPayload: ({ eventId, timestamp }) => ({
      action: "opened",
      number: 42,
      pull_request: {
        id: 900042,
        node_id: `PR_${eventId.slice(0, 8)}`,
        state: "open",
        title: "Add webhook verification middleware",
        created_at: new Date(timestamp * 1000).toISOString(),
        user: { login: "octocat" },
        draft: false,
      },
      repository: {
        id: 10042,
        name: "demo-app",
        full_name: "acme/demo-app",
      },
    }),
  },
  {
    name: "issues.opened",
    description: "A new issue was opened",
    headerEvent: "issues",
    buildPayload: ({ timestamp }) => ({
      action: "opened",
      issue: {
        id: 500101,
        number: 101,
        title: "Webhook handler fails with 400 on valid signature",
        state: "open",
        created_at: new Date(timestamp * 1000).toISOString(),
        user: { login: "octocat" },
      },
      repository: {
        id: 10042,
        name: "demo-app",
        full_name: "acme/demo-app",
      },
    }),
  },
  {
    name: "release.published",
    description: "A release was published",
    headerEvent: "release",
    buildPayload: ({ timestamp }) => ({
      action: "published",
      release: {
        id: 7001,
        tag_name: "v1.0.0",
        name: "v1.0.0",
        draft: false,
        prerelease: false,
        published_at: new Date(timestamp * 1000).toISOString(),
      },
      repository: {
        id: 10042,
        name: "demo-app",
        full_name: "acme/demo-app",
      },
    }),
  },
];

export const githubProvider: WebhookProvider = {
  id: "github",
  name: "GitHub",
  docsUrl: "https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries",
  algorithm: "HMAC-SHA256 hex over raw body in `X-Hub-Signature-256: sha256=<hex>`",
  signatureHeader: "X-Hub-Signature-256",
  supportsTimestamp: false,
  defaultEvent: "push",
  fixtures,

  sign(input: SignInput): SignedWebhook {
    const timestamp = input.timestamp ?? nowSeconds();
    const eventId = input.eventId ?? crypto.randomUUID();
    const event = input.event ?? this.defaultEvent;
    const fixture = this.fixtures.find((f) => f.name === event);
    const headerEvent = fixture?.headerEvent ?? event.split(".")[0] ?? "push";

    const bodyBuf = toBuffer(input.body);
    const bodyStr = bodyBuf.toString("utf8");
    const sig = `sha256=${hmacSha256(input.secret, bodyBuf, "hex")}`;

    return {
      provider: this.id,
      event,
      body: bodyStr,
      timestamp,
      eventId,
      signatureHeader: this.signatureHeader,
      headers: {
        "Content-Type": "application/json",
        "X-Hub-Signature-256": sig,
        "X-GitHub-Event": headerEvent,
        "X-GitHub-Delivery": eventId,
        "User-Agent": "GitHub-Hookshot/sigfire",
      },
    };
  },

  verify(input: VerifyInput): VerifyResult {
    const header = getHeader(input.headers, this.signatureHeader);
    if (!header) {
      return {
        valid: false,
        code: "MISSING_SIGNATURE",
        reason: `Missing ${this.signatureHeader} header.`,
      };
    }

    if (!header.startsWith("sha256=")) {
      return {
        valid: false,
        code: "MALFORMED_SIGNATURE",
        reason: `Malformed ${this.signatureHeader} header. Expected prefix "sha256=".`,
        receivedSignature: header,
      };
    }

    const bodyBuf = toBuffer(input.body);
    const expected = `sha256=${hmacSha256(input.secret, bodyBuf, "hex")}`;

    if (!safeEqualString(header, expected)) {
      return {
        valid: false,
        code: "SIGNATURE_MISMATCH",
        reason: "GitHub HMAC-SHA256 signature does not match the raw request body.",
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
