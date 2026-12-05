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
const TIMESTAMP_HEADER = "X-Slack-Request-Timestamp";

const fixtures: readonly EventFixture[] = [
  {
    name: "event_callback.app_mention",
    description: "A user mentioned your Slack app in a channel",
    buildPayload: ({ eventId, timestamp }) => ({
      token: "sigfire-deprecated-verification-token",
      team_id: "T0001SIGF",
      api_app_id: "A0001SIGF",
      type: "event_callback",
      event_id: eventId,
      event_time: timestamp,
      event: {
        type: "app_mention",
        user: "U0123USER",
        text: "<@U0999BOT> deploy status",
        ts: `${timestamp}.000100`,
        channel: "C0123CHAN",
      },
    }),
  },
  {
    name: "url_verification",
    description: "Slack Events API initial endpoint URL challenge",
    buildPayload: ({ eventId }) => ({
      token: "sigfire-deprecated-verification-token",
      challenge: `challenge_${eventId}`,
      type: "url_verification",
    }),
  },
  {
    name: "event_callback.message",
    description: "A message was posted in a channel",
    buildPayload: ({ eventId, timestamp }) => ({
      team_id: "T0001SIGF",
      api_app_id: "A0001SIGF",
      type: "event_callback",
      event_id: eventId,
      event_time: timestamp,
      event: {
        type: "message",
        channel: "C0123CHAN",
        user: "U0123USER",
        text: "Hello from sigfire",
        ts: `${timestamp}.000200`,
      },
    }),
  },
];

export const slackProvider: WebhookProvider = {
  id: "slack",
  name: "Slack",
  docsUrl: "https://api.slack.com/authentication/verifying-requests-from-slack",
  algorithm: "HMAC-SHA256 hex over `v0:${timestamp}:${rawBody}` in `X-Slack-Signature: v0=<hex>`",
  signatureHeader: "X-Slack-Signature",
  supportsTimestamp: true,
  defaultToleranceSeconds: DEFAULT_TOLERANCE,
  defaultEvent: "event_callback.app_mention",
  fixtures,

  sign(input: SignInput): SignedWebhook {
    const timestamp = input.timestamp ?? nowSeconds();
    const eventId = input.eventId ?? randomId("Ev");
    const event = input.event ?? this.defaultEvent;
    const bodyBuf = toBuffer(input.body);
    const bodyStr = bodyBuf.toString("utf8");

    const baseString = Buffer.concat([Buffer.from(`v0:${timestamp}:`, "utf8"), bodyBuf]);
    const sig = `v0=${hmacSha256(input.secret, baseString, "hex")}`;

    return {
      provider: this.id,
      event,
      body: bodyStr,
      timestamp,
      eventId,
      signatureHeader: this.signatureHeader,
      headers: {
        "Content-Type": "application/json",
        "X-Slack-Request-Timestamp": String(timestamp),
        "X-Slack-Signature": sig,
        "User-Agent": "Slackbot 1.0 (+https://api.slack.com/robots)",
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

    const tsHeader = getHeader(input.headers, TIMESTAMP_HEADER);
    if (!tsHeader) {
      return {
        valid: false,
        code: "MISSING_TIMESTAMP",
        reason: `Missing ${TIMESTAMP_HEADER} header.`,
        receivedSignature: header,
      };
    }

    const timestamp = Number(tsHeader);
    if (!Number.isFinite(timestamp)) {
      return {
        valid: false,
        code: "MALFORMED_SIGNATURE",
        reason: `Invalid ${TIMESTAMP_HEADER} value: "${tsHeader}".`,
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
        reason: `Slack timestamp ${timestamp} is outside tolerance (${Math.abs(ageSeconds)}s > ${tolerance}s).`,
        timestamp,
        ageSeconds,
        receivedSignature: header,
      };
    }

    if (!header.startsWith("v0=")) {
      return {
        valid: false,
        code: "MALFORMED_SIGNATURE",
        reason: `Malformed ${this.signatureHeader} header. Expected prefix "v0=".`,
        receivedSignature: header,
        timestamp,
        ageSeconds,
      };
    }

    const bodyBuf = toBuffer(input.body);
    const baseString = Buffer.concat([Buffer.from(`v0:${tsHeader}:`, "utf8"), bodyBuf]);
    const expected = `v0=${hmacSha256(input.secret, baseString, "hex")}`;

    if (!safeEqualString(header, expected)) {
      return {
        valid: false,
        code: "SIGNATURE_MISMATCH",
        reason: "Slack v0 HMAC-SHA256 signature does not match the raw request body.",
        expectedSignature: expected,
        receivedSignature: header,
        timestamp,
        ageSeconds,
      };
    }

    return {
      valid: true,
      code: "OK",
      expectedSignature: expected,
      receivedSignature: header,
      timestamp,
      ageSeconds,
    };
  },
};
