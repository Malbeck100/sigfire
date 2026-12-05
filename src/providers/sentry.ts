import {
  getHeader,
  hmacSha256,
  nowSeconds,
  randomId,
  safeEqualString,
  toBuffer,
} from "../crypto.js";
import type { EventFixture, SignedWebhook, SignInput, VerifyInput, VerifyResult, WebhookProvider } from "../types.js";

const fixtures: readonly EventFixture[] = [
  {
    name: "issue.created",
    description: "A new issue was created in Sentry",
    headerEvent: "issue",
    buildPayload: ({ eventId, timestamp }) => ({
      action: "created",
      data: {
        issue: {
          id: eventId,
          title: "TypeError: Cannot read properties of undefined (reading 'id')",
          level: "error",
          culprit: "app/components/checkout.ts in handleSubmit",
          project: "sigfire-web",
          status: "unresolved",
          permalink: `https://sentry.io/organizations/sigfire/issues/${eventId}/`,
          firstSeen: new Date(timestamp * 1000).toISOString(),
          lastSeen: new Date(timestamp * 1000).toISOString(),
          count: 1,
        },
      },
      actor: { type: "application", id: "sentry", name: "Sentry" },
    }),
  },
  {
    name: "error.created",
    description: "A new error event was received by Sentry",
    headerEvent: "error",
    buildPayload: ({ eventId, timestamp }) => ({
      action: "created",
      data: {
        error: {
          event_id: eventId,
          title: "ReferenceError: paymentMethod is not defined",
          level: "error",
          culprit: "app/lib/billing.ts in chargeCustomer",
          project: "sigfire-web",
          timestamp: new Date(timestamp * 1000).toISOString(),
        },
      },
      actor: { type: "application", id: "sentry", name: "Sentry" },
    }),
  },
  {
    name: "event_alert.triggered",
    description: "An alert rule fired for a matching Sentry event",
    headerEvent: "event_alert",
    buildPayload: ({ eventId, timestamp }) => ({
      action: "triggered",
      data: {
        event: {
          event_id: eventId,
          title: "TypeError: Cannot read properties of undefined (reading 'id')",
          level: "warning",
          culprit: "app/components/checkout.ts in handleSubmit",
          project: "sigfire-web",
          timestamp: new Date(timestamp * 1000).toISOString(),
        },
        triggered_rule: "High error rate",
      },
      actor: { type: "application", id: "sentry", name: "Sentry" },
    }),
  },
];

export const sentryProvider: WebhookProvider = {
  id: "sentry",
  name: "Sentry",
  docsUrl: "https://docs.sentry.io/organization/integrations/integration-platform/webhooks/#sentry-hook-signature",
  algorithm: "HMAC-SHA256 hex over the raw JSON body, sent as `Sentry-Hook-Signature`",
  signatureHeader: "Sentry-Hook-Signature",
  supportsTimestamp: false,
  defaultEvent: "issue.created",
  fixtures,

  sign(input: SignInput): SignedWebhook {
    const timestamp = input.timestamp ?? nowSeconds();
    const eventId = input.eventId ?? randomId("evt");
    const event = input.event ?? this.defaultEvent;
    const bodyBuf = toBuffer(input.body);
    const bodyStr = bodyBuf.toString("utf8");
    const signature = hmacSha256(input.secret, bodyBuf, "hex");
    const resource = event.split(".")[0] ?? event;

    return {
      provider: this.id,
      event,
      body: bodyStr,
      timestamp,
      eventId,
      signatureHeader: this.signatureHeader,
      headers: {
        "Content-Type": "application/json",
        "Sentry-Hook-Signature": signature,
        "Sentry-Hook-Resource": resource,
        "Sentry-Hook-Timestamp": String(timestamp),
        "Request-ID": randomId("req"),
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

    const bodyBuf = toBuffer(input.body);
    const expected = hmacSha256(input.secret, bodyBuf, "hex");

    if (!safeEqualString(header, expected)) {
      return {
        valid: false,
        code: "SIGNATURE_MISMATCH",
        reason: "Sentry signature does not match the raw request body.",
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
