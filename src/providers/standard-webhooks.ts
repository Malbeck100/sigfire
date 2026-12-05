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
const ID_HEADER = "webhook-id";
const TIMESTAMP_HEADER = "webhook-timestamp";
const SIG_HEADER = "webhook-signature";

/**
 * Per the Standard Webhooks specification:
 * Secrets prefixed with `whsec_` are base64-encoded after the prefix.
 */
export function decodeStandardWebhookSecret(secret: string): Buffer {
  if (secret.startsWith("whsec_")) {
    return Buffer.from(secret.slice("whsec_".length), "base64");
  }
  return Buffer.from(secret, "utf8");
}

const fixtures: readonly EventFixture[] = [
  {
    name: "user.created",
    description: "Standard Webhooks / Svix user creation event (Clerk, Supabase, etc.)",
    buildPayload: ({ eventId, timestamp }) => ({
      type: "user.created",
      timestamp: new Date(timestamp * 1000).toISOString(),
      data: {
        id: `user_${eventId.slice(-10)}`,
        email: "ada@example.com",
        created_at: timestamp,
      },
    }),
  },
  {
    name: "email.delivered",
    description: "Standard Webhooks transactional email delivered event (Resend / Svix)",
    buildPayload: ({ eventId, timestamp }) => ({
      type: "email.delivered",
      created_at: new Date(timestamp * 1000).toISOString(),
      data: {
        email_id: `em_${eventId.slice(-10)}`,
        from: "noreply@example.com",
        to: ["ada@example.com"],
        subject: "Welcome to sigfire",
      },
    }),
  },
  {
    name: "invoice.paid",
    description: "Standard Webhooks invoice payment event",
    buildPayload: ({ eventId, timestamp }) => ({
      type: "invoice.paid",
      timestamp: new Date(timestamp * 1000).toISOString(),
      data: {
        invoice_id: `inv_${eventId.slice(-10)}`,
        amount_cents: 4900,
        currency: "USD",
      },
    }),
  },
];

export const standardWebhooksProvider: WebhookProvider = {
  id: "standard-webhooks",
  name: "Standard Webhooks (Svix / Clerk / Resend)",
  aliases: ["svix", "standardwebhooks"],
  docsUrl: "https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md",
  algorithm: "HMAC-SHA256 base64 over `${webhook-id}.${webhook-timestamp}.${rawBody}` in `webhook-signature: v1,<b64>`",
  signatureHeader: SIG_HEADER,
  supportsTimestamp: true,
  defaultToleranceSeconds: DEFAULT_TOLERANCE,
  defaultEvent: "user.created",
  fixtures,

  sign(input: SignInput): SignedWebhook {
    const timestamp = input.timestamp ?? nowSeconds();
    const eventId = input.eventId ?? randomId("msg");
    const event = input.event ?? this.defaultEvent;
    const bodyBuf = toBuffer(input.body);
    const bodyStr = bodyBuf.toString("utf8");

    const key = decodeStandardWebhookSecret(input.secret);
    const signedPayload = Buffer.concat([Buffer.from(`${eventId}.${timestamp}.`, "utf8"), bodyBuf]);
    const sig = `v1,${hmacSha256(key, signedPayload, "base64")}`;

    return {
      provider: this.id,
      event,
      body: bodyStr,
      timestamp,
      eventId,
      signatureHeader: this.signatureHeader,
      headers: {
        "Content-Type": "application/json",
        [ID_HEADER]: eventId,
        [TIMESTAMP_HEADER]: String(timestamp),
        [SIG_HEADER]: sig,
        "User-Agent": "Standard-Webhooks/1.0 (sigfire)",
      },
    };
  },

  verify(input: VerifyInput): VerifyResult {
    const sigHeader = getHeader(input.headers, SIG_HEADER);
    if (!sigHeader) {
      return {
        valid: false,
        code: "MISSING_SIGNATURE",
        reason: `Missing ${SIG_HEADER} header.`,
      };
    }

    const msgId = getHeader(input.headers, ID_HEADER);
    if (!msgId) {
      return {
        valid: false,
        code: "MALFORMED_SIGNATURE",
        reason: `Missing ${ID_HEADER} header required by Standard Webhooks.`,
        receivedSignature: sigHeader,
      };
    }

    const tsHeader = getHeader(input.headers, TIMESTAMP_HEADER);
    if (!tsHeader) {
      return {
        valid: false,
        code: "MISSING_TIMESTAMP",
        reason: `Missing ${TIMESTAMP_HEADER} header.`,
        receivedSignature: sigHeader,
      };
    }

    const timestamp = Number(tsHeader);
    if (!Number.isFinite(timestamp)) {
      return {
        valid: false,
        code: "MALFORMED_SIGNATURE",
        reason: `Invalid ${TIMESTAMP_HEADER} value: "${tsHeader}".`,
        receivedSignature: sigHeader,
      };
    }

    const now = input.now ?? nowSeconds();
    const tolerance = input.toleranceSeconds ?? DEFAULT_TOLERANCE;
    const ageSeconds = now - timestamp;
    if (Math.abs(ageSeconds) > tolerance) {
      return {
        valid: false,
        code: "TIMESTAMP_EXPIRED",
        reason: `Webhook timestamp ${timestamp} is outside tolerance (${Math.abs(ageSeconds)}s > ${tolerance}s).`,
        timestamp,
        ageSeconds,
        receivedSignature: sigHeader,
      };
    }

    const signatures = sigHeader
      .trim()
      .split(/\s+/)
      .map((entry) => {
        const comma = entry.indexOf(",");
        if (comma === -1) return null;
        return { version: entry.slice(0, comma), value: entry.slice(comma + 1) };
      })
      .filter((item): item is { version: string; value: string } => item !== null && item.version === "v1");

    if (signatures.length === 0) {
      return {
        valid: false,
        code: "MALFORMED_SIGNATURE",
        reason: `Malformed ${SIG_HEADER} header. Expected space-delimited "v1,<base64>" entries.`,
        receivedSignature: sigHeader,
        timestamp,
        ageSeconds,
      };
    }

    const key = decodeStandardWebhookSecret(input.secret);
    const bodyBuf = toBuffer(input.body);
    const signedPayload = Buffer.concat([Buffer.from(`${msgId}.${tsHeader}.`, "utf8"), bodyBuf]);
    const expectedB64 = hmacSha256(key, signedPayload, "base64");

    const matched = signatures.some((s) => safeEqualString(s.value, expectedB64));
    if (!matched) {
      return {
        valid: false,
        code: "SIGNATURE_MISMATCH",
        reason: "Standard Webhooks v1 HMAC-SHA256 signature does not match.",
        expectedSignature: `v1,${expectedB64}`,
        receivedSignature: sigHeader,
        timestamp,
        ageSeconds,
      };
    }

    return {
      valid: true,
      code: "OK",
      expectedSignature: `v1,${expectedB64}`,
      receivedSignature: sigHeader,
      timestamp,
      ageSeconds,
    };
  },
};
