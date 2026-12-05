import { getHeader, hmacSha256, safeEqualString, toBuffer } from "../crypto.js";
import { getProvider } from "../providers/index.js";
import type { ExplainDiagnosis, ExplainResult, HeaderMap, VerifyInput } from "../types.js";

export interface ExplainOptions {
  provider: string;
  body: string | Buffer;
  headers: HeaderMap;
  secret: string;
  now?: number;
  toleranceSeconds?: number;
}

/**
 * Verify a webhook signature and, when verification fails, run automated
 * differential probes to pinpoint the exact root cause (e.g. reformatted JSON body,
 * CRLF vs LF, trailing newline, clock skew, whitespace in secret, prefix mismatch).
 */
export function explainSignature(options: ExplainOptions): ExplainResult {
  const provider = getProvider(options.provider);
  const baseInput: VerifyInput = {
    body: options.body,
    headers: options.headers,
    secret: options.secret,
    now: options.now,
    toleranceSeconds: options.toleranceSeconds,
  };

  const verification = provider.verify(baseInput);
  if (verification.valid) {
    return {
      provider: provider.id,
      valid: true,
      verification,
      diagnoses: [],
    };
  }

  const diagnoses: ExplainDiagnosis[] = [];
  const bodyStr = toBuffer(options.body).toString("utf8");

  // Probe 1: Timestamp expired — check if crypto itself matches when tolerance is infinite
  if (verification.code === "TIMESTAMP_EXPIRED") {
    const withoutTolerance = provider.verify({
      ...baseInput,
      toleranceSeconds: Number.MAX_SAFE_INTEGER,
    });
    if (withoutTolerance.valid) {
      diagnoses.push({
        code: "TIMESTAMP_WINDOW_ONLY",
        title: "Cryptographic signature is VALID — only the timestamp window failed",
        detail: `The signature math matches your secret and body, but the timestamp age (${verification.ageSeconds}s) exceeds the tolerance window (${options.toleranceSeconds ?? provider.defaultToleranceSeconds ?? 300}s).`,
        fix: "Check server clock sync (NTP), ensure you are not replaying an old captured request, or verify whether your provider sends seconds vs milliseconds.",
      });
    } else {
      diagnoses.push({
        code: "TIMESTAMP_AND_SIGNATURE_INVALID",
        title: "Both timestamp window and signature failed",
        detail: "Even with timestamp tolerance disabled, the signature did not match.",
        fix: "Verify both the timestamp header and the signing secret / raw body.",
      });
    }
  }

  // Probe 2: Secret has accidental leading/trailing whitespace or newline (e.g. from .env copy-paste)
  if (options.secret !== options.secret.trim()) {
    const trimmedCheck = provider.verify({
      ...baseInput,
      secret: options.secret.trim(),
      toleranceSeconds: Number.MAX_SAFE_INTEGER,
    });
    if (trimmedCheck.valid) {
      diagnoses.push({
        code: "SECRET_WHITESPACE",
        title: "Signing secret has stray leading/trailing whitespace or newline",
        detail: "Trimming whitespace/newlines from the secret produces an exact signature match.",
        fix: "Strip trailing newlines or spaces from your secret in `.env` or your secrets manager.",
      });
    }
  }

  // Probe 3: JSON body was parsed & re-serialized (Express express.json(), FastAPI Body, etc.)
  try {
    const parsed = JSON.parse(bodyStr);
    const variants: Array<{ label: string; value: string }> = [
      { label: "minified JSON (no whitespace)", value: JSON.stringify(parsed) },
      { label: "2-space pretty-printed JSON", value: JSON.stringify(parsed, null, 2) },
      { label: "4-space pretty-printed JSON", value: JSON.stringify(parsed, null, 4) },
    ];
    for (const variant of variants) {
      if (variant.value === bodyStr) continue;
      const probe = provider.verify({
        ...baseInput,
        body: variant.value,
        toleranceSeconds: Number.MAX_SAFE_INTEGER,
      });
      if (probe.valid) {
        diagnoses.push({
          code: "JSON_REFORMATTED",
          title: `Raw body was altered — signature matches ${variant.label}`,
          detail:
            "The sender signed a differently formatted JSON byte sequence than what your code passed to verification. This usually happens when web framework middleware parses JSON and re-serializes it.",
          fix: "Read the raw request bytes BEFORE JSON parsing (e.g. `express.raw({ type: 'application/json' })` in Express, `await request.text()` in Next.js/Fetch, or `await request.body()` in FastAPI).",
        });
        break;
      }
    }
  } catch {
    // Not JSON; skip JSON reformat probes
  }

  // Probe 4: Trailing newline added or stripped (common when saving payloads to files via echo/editors)
  const newlineVariants: Array<{ label: string; value: string }> = [
    { label: "trailing LF (`\\n`) stripped", value: bodyStr.replace(/\n$/, "") },
    { label: "trailing CRLF (`\\r\\n`) stripped", value: bodyStr.replace(/\r\n$/, "") },
    { label: "trailing LF (`\\n`) appended", value: `${bodyStr}\n` },
  ];
  for (const variant of newlineVariants) {
    if (variant.value === bodyStr) continue;
    const probe = provider.verify({
      ...baseInput,
      body: variant.value,
      toleranceSeconds: Number.MAX_SAFE_INTEGER,
    });
    if (probe.valid) {
      diagnoses.push({
        code: "TRAILING_NEWLINE",
        title: `Signature matches with ${variant.label}`,
        detail: "An extra or missing trailing newline changed the raw payload bytes.",
        fix: "Ensure you pass the exact HTTP body buffer without adding or trimming trailing newlines (e.g. `echo -n` or reading raw buffers).",
      });
      break;
    }
  }

  // Probe 5: CRLF vs LF line-ending conversion (Windows git checkout / editors)
  if (bodyStr.includes("\r\n")) {
    const lfOnly = bodyStr.replace(/\r\n/g, "\n");
    if (
      provider.verify({ ...baseInput, body: lfOnly, toleranceSeconds: Number.MAX_SAFE_INTEGER })
        .valid
    ) {
      diagnoses.push({
        code: "LINE_ENDINGS_CRLF_TO_LF",
        title: "Signature matches when CRLF (`\\r\\n`) line endings are converted to LF (`\\n`)",
        detail: "Your file or middleware introduced `\\r\\n` line endings, altering the payload hash.",
        fix: "Preserve exact raw request bytes and configure `.gitattributes` if storing webhook fixtures in git.",
      });
    }
  } else if (bodyStr.includes("\n")) {
    const crlf = bodyStr.replace(/\n/g, "\r\n");
    if (
      provider.verify({ ...baseInput, body: crlf, toleranceSeconds: Number.MAX_SAFE_INTEGER })
        .valid
    ) {
      diagnoses.push({
        code: "LINE_ENDINGS_LF_TO_CRLF",
        title: "Signature matches when LF (`\\n`) line endings are converted to CRLF (`\\r\\n`)",
        detail: "The sender signed CRLF bytes, while your verifier received LF-normalized text.",
        fix: "Read the raw binary body buffer instead of line-normalized text.",
      });
    }
  }

  // Probe 6: Provider-specific prefix & encoding pitfalls
  const rawSig = getHeader(options.headers, provider.signatureHeader);
  if (rawSig) {
    // GitHub missing `sha256=` prefix
    if (provider.id === "github" && !rawSig.startsWith("sha256=")) {
      const withPrefix = provider.verify({
        ...baseInput,
        headers: { ...options.headers, [provider.signatureHeader]: `sha256=${rawSig}` },
      });
      if (withPrefix.valid) {
        diagnoses.push({
          code: "MISSING_PREFIX",
          title: 'Missing "sha256=" prefix on X-Hub-Signature-256 header',
          detail: "The raw hex digest matches once `sha256=` is prepended.",
          fix: "Pass the full header value including the `sha256=` prefix.",
        });
      }
    }

    // Slack missing `v0=` prefix
    if (provider.id === "slack" && !rawSig.startsWith("v0=")) {
      const withPrefix = provider.verify({
        ...baseInput,
        headers: { ...options.headers, [provider.signatureHeader]: `v0=${rawSig}` },
        toleranceSeconds: Number.MAX_SAFE_INTEGER,
      });
      if (withPrefix.valid) {
        diagnoses.push({
          code: "MISSING_PREFIX",
          title: 'Missing "v0=" prefix on X-Slack-Signature header',
          detail: "The raw hex digest matches once `v0=` is prepended.",
          fix: "Pass the full header value including the `v0=` prefix.",
        });
      }
    }

    // Standard Webhooks: secret used as raw UTF-8 instead of base64-decoding after `whsec_`
    if (provider.id === "standard-webhooks" && options.secret.startsWith("whsec_")) {
      const msgId = getHeader(options.headers, "webhook-id");
      const ts = getHeader(options.headers, "webhook-timestamp");
      if (msgId && ts) {
        const signedPayload = Buffer.concat([
          Buffer.from(`${msgId}.${ts}.`, "utf8"),
          toBuffer(options.body),
        ]);
        const rawUtf8Sig = `v1,${hmacSha256(options.secret, signedPayload, "base64")}`;
        if (safeEqualString(rawSig.trim(), rawUtf8Sig)) {
          diagnoses.push({
            code: "WHSEC_NOT_BASE64_DECODED",
            title: "Secret was hashed as literal UTF-8 instead of base64-decoding `whsec_`",
            detail:
              "Per the Standard Webhooks spec, the `whsec_` prefix must be stripped and the remainder base64-decoded into raw key bytes.",
            fix: "Strip `whsec_` and decode the remaining string from base64 before computing HMAC-SHA256.",
          });
        }
      }
    }
  }

  // Fallback diagnosis if none of the specific mutations explained it
  if (diagnoses.length === 0) {
    diagnoses.push({
      code: verification.code ?? "UNKNOWN_FAILURE",
      title: verification.reason ?? "Signature verification failed",
      detail:
        verification.code === "MISSING_SIGNATURE" || verification.code === "MISSING_TIMESTAMP"
          ? "A required webhook header was not supplied."
          : "None of the common payload/whitespace/prefix mutations produced a match. Most likely the signing secret/key does not match the sender, or the body differs semantically.",
      fix:
        verification.code === "MISSING_SIGNATURE"
          ? `Pass the "${provider.signatureHeader}" header via --header or --headers-file.`
          : `Double-check your signing secret (test vs live mode), provider (${provider.id}), and docs: ${provider.docsUrl}`,
    });
  }

  return {
    provider: provider.id,
    valid: false,
    verification,
    diagnoses,
  };
}
