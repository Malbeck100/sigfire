import crypto from "node:crypto";
import { getHeader, hmacSha256, nowSeconds, safeEqualString, toBuffer } from "../crypto.js";
import type { EventFixture, SignedWebhook, SignInput, VerifyInput, VerifyResult, WebhookProvider } from "../types.js";

const fixtures: readonly EventFixture[] = [
  {
    name: "Issue.create",
    description: "A new Linear issue was created",
    headerEvent: "Issue",
    buildPayload: ({ eventId, timestamp }) => ({
      action: "create",
      type: "Issue",
      createdAt: new Date(timestamp * 1000).toISOString(),
      webhookTimestamp: timestamp * 1000,
      webhookId: eventId,
      data: {
        id: crypto.randomUUID(),
        identifier: "ENG-123",
        title: "Verify Linear webhook signatures on raw request body",
        priority: 2,
        state: { name: "Todo", type: "unstarted" },
      },
    }),
  },
  {
    name: "Issue.update",
    description: "An existing Linear issue was updated",
    headerEvent: "Issue",
    buildPayload: ({ eventId, timestamp }) => ({
      action: "update",
      type: "Issue",
      createdAt: new Date(timestamp * 1000).toISOString(),
      webhookTimestamp: timestamp * 1000,
      webhookId: eventId,
      data: {
        id: crypto.randomUUID(),
        identifier: "ENG-123",
        title: "Verify Linear webhook signatures on raw request body",
        state: { name: "Done", type: "completed" },
      },
      updatedFrom: {
        stateId: "state_prev_in_progress",
      },
    }),
  },
  {
    name: "Comment.create",
    description: "A new comment was posted on a Linear issue",
    headerEvent: "Comment",
    buildPayload: ({ eventId, timestamp }) => ({
      action: "create",
      type: "Comment",
      createdAt: new Date(timestamp * 1000).toISOString(),
      webhookTimestamp: timestamp * 1000,
      webhookId: eventId,
      data: {
        id: crypto.randomUUID(),
        body: "Tested locally with sigfire!",
        issueId: "issue_eng_123",
      },
    }),
  },
];

export const linearProvider: WebhookProvider = {
  id: "linear",
  name: "Linear",
  docsUrl: "https://linear.app/developers/webhooks#securing-webhooks",
  algorithm: "HMAC-SHA256 hex over raw body in `Linear-Signature: <hex>`",
  signatureHeader: "Linear-Signature",
  supportsTimestamp: false,
  defaultEvent: "Issue.create",
  fixtures,

  sign(input: SignInput): SignedWebhook {
    const timestamp = input.timestamp ?? nowSeconds();
    const eventId = input.eventId ?? crypto.randomUUID();
    const event = input.event ?? this.defaultEvent;
    const fixture = this.fixtures.find((f) => f.name === event);
    const headerEvent = fixture?.headerEvent ?? event.split(".")[0] ?? "Issue";

    const bodyBuf = toBuffer(input.body);
    const bodyStr = bodyBuf.toString("utf8");
    const sig = hmacSha256(input.secret, bodyBuf, "hex");

    return {
      provider: this.id,
      event,
      body: bodyStr,
      timestamp,
      eventId,
      signatureHeader: this.signatureHeader,
      headers: {
        "Content-Type": "application/json",
        "Linear-Signature": sig,
        "Linear-Event": headerEvent,
        "Linear-Delivery": eventId,
        "User-Agent": "Linear-Webhook/1.0 (sigfire)",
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

    if (!/^[0-9a-fA-F]{64}$/.test(header)) {
      return {
        valid: false,
        code: "MALFORMED_SIGNATURE",
        reason: `Malformed ${this.signatureHeader} header. Expected 64 lowercase hex characters (no prefix).`,
        receivedSignature: header,
      };
    }

    const bodyBuf = toBuffer(input.body);
    const expected = hmacSha256(input.secret, bodyBuf, "hex");

    if (!safeEqualString(header.toLowerCase(), expected)) {
      return {
        valid: false,
        code: "SIGNATURE_MISMATCH",
        reason: "Linear HMAC-SHA256 signature does not match the raw request body.",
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
