import {
  getHeader,
  hmacSha256,
  nowSeconds,
  randomId,
  safeEqualString,
  toBuffer,
} from "../crypto.js";
import type { EventFixture, SignedWebhook, SignInput, VerifyInput, VerifyResult, WebhookProvider } from "../types.js";

const DEFAULT_TOLERANCE = 300;

const fixtures: readonly EventFixture[] = [
  {
    name: "checkout.session.completed",
    description: "A Checkout Session has been successfully completed",
    buildPayload: ({ eventId, timestamp }) => ({
      id: eventId,
      object: "event",
      api_version: "2024-06-20",
      created: timestamp,
      livemode: false,
      type: "checkout.session.completed",
      data: {
        object: {
          id: `cs_test_${eventId.slice(-12)}`,
          object: "checkout.session",
          amount_total: 4900,
          currency: "usd",
          customer_email: "ada@example.com",
          mode: "payment",
          payment_status: "paid",
          status: "complete",
        },
      },
    }),
  },
  {
    name: "payment_intent.succeeded",
    description: "A PaymentIntent has successfully completed payment",
    buildPayload: ({ eventId, timestamp }) => ({
      id: eventId,
      object: "event",
      api_version: "2024-06-20",
      created: timestamp,
      livemode: false,
      type: "payment_intent.succeeded",
      data: {
        object: {
          id: `pi_test_${eventId.slice(-12)}`,
          object: "payment_intent",
          amount: 2500,
          amount_received: 2500,
          currency: "usd",
          status: "succeeded",
        },
      },
    }),
  },
  {
    name: "invoice.payment_failed",
    description: "A recurring invoice payment attempt failed",
    buildPayload: ({ eventId, timestamp }) => ({
      id: eventId,
      object: "event",
      api_version: "2024-06-20",
      created: timestamp,
      livemode: false,
      type: "invoice.payment_failed",
      data: {
        object: {
          id: `in_test_${eventId.slice(-12)}`,
          object: "invoice",
          amount_due: 1999,
          currency: "usd",
          attempt_count: 1,
          paid: false,
          status: "open",
        },
      },
    }),
  },
  {
    name: "customer.subscription.deleted",
    description: "A customer subscription was canceled and ended",
    buildPayload: ({ eventId, timestamp }) => ({
      id: eventId,
      object: "event",
      api_version: "2024-06-20",
      created: timestamp,
      livemode: false,
      type: "customer.subscription.deleted",
      data: {
        object: {
          id: `sub_test_${eventId.slice(-12)}`,
          object: "subscription",
          customer: "cus_test_sigfire",
          status: "canceled",
          canceled_at: timestamp,
        },
      },
    }),
  },
];

function parseStripeSignatureHeader(header: string): {
  timestamp?: number;
  v1Signatures: string[];
} {
  let timestamp: number | undefined;
  const v1Signatures: string[] = [];
  for (const part of header.split(",")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key === "t") {
      const parsed = Number(val);
      if (Number.isFinite(parsed)) {
        timestamp = parsed;
      }
    } else if (key === "v1" && val.length > 0) {
      v1Signatures.push(val);
    }
  }
  return { timestamp, v1Signatures };
}

export const stripeProvider: WebhookProvider = {
  id: "stripe",
  name: "Stripe",
  docsUrl: "https://docs.stripe.com/webhooks/signatures",
  algorithm: "HMAC-SHA256 hex over `${timestamp}.${rawBody}` in `Stripe-Signature: t=...,v1=...`",
  signatureHeader: "Stripe-Signature",
  supportsTimestamp: true,
  defaultToleranceSeconds: DEFAULT_TOLERANCE,
  defaultEvent: "checkout.session.completed",
  fixtures,

  sign(input: SignInput): SignedWebhook {
    const timestamp = input.timestamp ?? nowSeconds();
    const eventId = input.eventId ?? randomId("evt");
    const event = input.event ?? this.defaultEvent;
    const bodyBuf = toBuffer(input.body);
    const bodyStr = bodyBuf.toString("utf8");
    const signedPayload = Buffer.concat([Buffer.from(`${timestamp}.`, "utf8"), bodyBuf]);
    const sig = hmacSha256(input.secret, signedPayload, "hex");

    return {
      provider: this.id,
      event,
      body: bodyStr,
      timestamp,
      eventId,
      signatureHeader: this.signatureHeader,
      headers: {
        "Content-Type": "application/json",
        "Stripe-Signature": `t=${timestamp},v1=${sig}`,
        "User-Agent": "Stripe/1.0 (+https://stripe.com/docs/webhooks)",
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

    const { timestamp, v1Signatures } = parseStripeSignatureHeader(header);
    if (timestamp === undefined || v1Signatures.length === 0) {
      return {
        valid: false,
        code: "MALFORMED_SIGNATURE",
        reason: `Malformed ${this.signatureHeader} header. Expected format: t=<unix_seconds>,v1=<hex>.`,
        receivedSignature: header,
      };
    }

    const now = input.now ?? nowSeconds();
    const tolerance = input.toleranceSeconds ?? DEFAULT_TOLERANCE;
    const ageSeconds = now - timestamp;
    if (Math.abs(ageSeconds) > tolerance) {
      return {
        valid: false,
        code: "TIMESTAMP_EXPIRED",
        reason: `Timestamp ${timestamp} is outside tolerance (${Math.abs(ageSeconds)}s > ${tolerance}s).`,
        timestamp,
        ageSeconds,
        receivedSignature: header,
      };
    }

    const bodyBuf = toBuffer(input.body);
    const signedPayload = Buffer.concat([Buffer.from(`${timestamp}.`, "utf8"), bodyBuf]);
    const expected = hmacSha256(input.secret, signedPayload, "hex");

    const matched = v1Signatures.some((sig) => safeEqualString(sig, expected));
    if (!matched) {
      return {
        valid: false,
        code: "SIGNATURE_MISMATCH",
        reason: "Stripe v1 HMAC-SHA256 signature does not match the raw request body.",
        expectedSignature: `t=${timestamp},v1=${expected}`,
        receivedSignature: header,
        timestamp,
        ageSeconds,
      };
    }

    return {
      valid: true,
      code: "OK",
      expectedSignature: `t=${timestamp},v1=${expected}`,
      receivedSignature: header,
      timestamp,
      ageSeconds,
    };
  },
};
