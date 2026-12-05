import {
  getHeader,
  nowSeconds,
  randomId,
  resolveEd25519PrivateKey,
  resolveEd25519PublicKey,
  signEd25519,
  toBuffer,
  verifyEd25519,
} from "../crypto.js";
import type { EventFixture, SignedWebhook, SignInput, VerifyInput, VerifyResult, WebhookProvider } from "../types.js";

const DEFAULT_TOLERANCE = 300;
const TIMESTAMP_HEADER = "X-Signature-Timestamp";

const fixtures: readonly EventFixture[] = [
  {
    name: "interaction.ping",
    description: "Discord Interactions Endpoint PING verification request (type 1)",
    buildPayload: ({ eventId }) => ({
      id: eventId,
      application_id: "123456789012345678",
      type: 1,
      token: "sigfire-test-interaction-token",
      version: 1,
    }),
  },
  {
    name: "interaction.application_command",
    description: "A user invoked a slash command (type 2)",
    buildPayload: ({ eventId }) => ({
      id: eventId,
      application_id: "123456789012345678",
      type: 2,
      token: "sigfire-test-interaction-token",
      version: 1,
      guild_id: "987654321098765432",
      channel_id: "555555555555555555",
      data: {
        id: "111111111111111111",
        name: "status",
        type: 1,
      },
      member: {
        user: {
          id: "222222222222222222",
          username: "sigfire_tester",
        },
      },
    }),
  },
];

export const discordProvider: WebhookProvider = {
  id: "discord",
  name: "Discord",
  docsUrl: "https://discord.com/developers/docs/interactions/overview#setting-up-an-endpoint-validating-security-request-headers",
  algorithm: "Ed25519 over `${timestamp}${rawBody}` in `X-Signature-Ed25519` + `X-Signature-Timestamp`",
  signatureHeader: "X-Signature-Ed25519",
  supportsTimestamp: true,
  defaultToleranceSeconds: DEFAULT_TOLERANCE,
  defaultEvent: "interaction.ping",
  fixtures,

  sign(input: SignInput): SignedWebhook {
    const timestamp = input.timestamp ?? nowSeconds();
    const eventId = input.eventId ?? randomId("int");
    const event = input.event ?? this.defaultEvent;
    const bodyBuf = toBuffer(input.body);
    const bodyStr = bodyBuf.toString("utf8");

    const { privateKey, publicKeyHex, derivedFromPassphrase } = resolveEd25519PrivateKey(
      input.secret,
    );
    const message = Buffer.concat([Buffer.from(String(timestamp), "utf8"), bodyBuf]);
    const signatureHex = signEd25519(message, privateKey);

    return {
      provider: this.id,
      event,
      body: bodyStr,
      timestamp,
      eventId,
      signatureHeader: this.signatureHeader,
      headers: {
        "Content-Type": "application/json",
        "X-Signature-Ed25519": signatureHex,
        "X-Signature-Timestamp": String(timestamp),
        "User-Agent": "Discord-Interactions/1.0 (+https://discord.com)",
      },
      metadata: {
        publicKeyHex,
        ...(derivedFromPassphrase
          ? { note: "Derived deterministic Ed25519 test keypair from passphrase; set DISCORD_PUBLIC_KEY to publicKeyHex" }
          : {}),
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
        reason: `Discord timestamp ${timestamp} is outside tolerance (${Math.abs(ageSeconds)}s > ${tolerance}s).`,
        timestamp,
        ageSeconds,
        receivedSignature: header,
      };
    }

    if (!/^[0-9a-fA-F]{128}$/.test(header)) {
      return {
        valid: false,
        code: "MALFORMED_SIGNATURE",
        reason: `Malformed ${this.signatureHeader} header. Expected 128 hex characters (64-byte Ed25519 signature).`,
        receivedSignature: header,
        timestamp,
        ageSeconds,
      };
    }

    const bodyBuf = toBuffer(input.body);
    const message = Buffer.concat([Buffer.from(tsHeader, "utf8"), bodyBuf]);

    try {
      const publicKey = resolveEd25519PublicKey(input.secret, false);
      if (verifyEd25519(message, header, publicKey)) {
        return {
          valid: true,
          code: "OK",
          receivedSignature: header,
          timestamp,
          ageSeconds,
        };
      }

      // If caller passed a 64-char raw private seed instead of public key hex,
      // also check its derived public key for ergonomic round-trip verification.
      if (/^[0-9a-fA-F]{64}$/.test(input.secret.trim())) {
        const derivedPub = resolveEd25519PublicKey(input.secret, true);
        if (verifyEd25519(message, header, derivedPub)) {
          return {
            valid: true,
            code: "OK",
            receivedSignature: header,
            timestamp,
            ageSeconds,
          };
        }
      }
    } catch (err) {
      return {
        valid: false,
        code: "INVALID_KEY",
        reason: `Invalid Ed25519 key: ${err instanceof Error ? err.message : String(err)}`,
        receivedSignature: header,
        timestamp,
        ageSeconds,
      };
    }

    return {
      valid: false,
      code: "SIGNATURE_MISMATCH",
      reason: "Discord Ed25519 signature failed verification against the raw request body.",
      receivedSignature: header,
      timestamp,
      ageSeconds,
    };
  },
};
