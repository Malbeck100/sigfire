import crypto from "node:crypto";
import { nowSeconds, omitHeaders } from "../crypto.js";
import { getProvider } from "../providers/index.js";
import type { AuditCheckResult, AuditOptions, AuditReport } from "../types.js";
import { createSignedWebhook, sendSignedRequest } from "./fire.js";

function tamperBody(body: string): string {
  try {
    const parsed = JSON.parse(body) as Record<string, unknown>;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return JSON.stringify({ ...parsed, _sigfire_tampered: true });
    }
  } catch {
    // Non-JSON payload: append a single byte
  }
  return `${body} `;
}

function formatStatus(status?: number, error?: string): string {
  if (error) return `NETWORK ERROR (${error})`;
  return status !== undefined ? `HTTP ${status}` : "NO RESPONSE";
}

function is4xx(status?: number): boolean {
  return status !== undefined && status >= 400 && status < 500;
}

function is2xx(status?: number): boolean {
  return status !== undefined && status >= 200 && status < 300;
}

/**
 * Run a 6-check live webhook security & resilience audit against a target endpoint.
 */
export async function auditEndpoint(options: AuditOptions): Promise<AuditReport> {
  const provider = getProvider(options.provider);
  const event = options.event ?? provider.defaultEvent;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const expiredAgeSeconds = options.expiredAgeSeconds ?? 600;
  const now = nowSeconds();

  const validWebhook = createSignedWebhook({
    provider: provider.id,
    secret: options.secret,
    event,
    body: options.body,
    timestamp: now,
    headers: options.headers,
  });

  const checks: AuditCheckResult[] = [];

  // 1. Valid signed delivery -> expect 2xx
  {
    const res = await sendSignedRequest(
      options.url,
      validWebhook.headers,
      validWebhook.body,
      timeoutMs,
    );
    const passed = is2xx(res.status);
    checks.push({
      id: "valid-signature",
      name: "Valid signed delivery",
      status: passed ? "PASS" : "FAIL",
      httpStatus: res.status,
      durationMs: res.durationMs,
      expected: "2xx",
      actual: formatStatus(res.status, res.error),
      remediation: passed
        ? undefined
        : "Ensure your endpoint accepts properly signed payloads with the configured secret and verifies raw body bytes.",
    });
  }

  // 2. Tampered body (valid signature over different bytes) -> expect 4xx
  {
    const mutatedBody = tamperBody(validWebhook.body);
    const res = await sendSignedRequest(
      options.url,
      validWebhook.headers,
      mutatedBody,
      timeoutMs,
    );
    const passed = is4xx(res.status);
    checks.push({
      id: "tampered-body",
      name: "Rejects tampered payload body",
      status: passed ? "PASS" : "FAIL",
      httpStatus: res.status,
      durationMs: res.durationMs,
      expected: "4xx",
      actual: formatStatus(res.status, res.error),
      remediation: passed
        ? undefined
        : "CRITICAL: Endpoint accepted a payload modified after signing! Verify the signature against the exact raw request body before processing.",
    });
  }

  // 3. Wrong secret / forged signature -> expect 4xx
  {
    const wrongSecret =
      provider.id === "standard-webhooks"
        ? `whsec_${crypto.randomBytes(24).toString("base64")}`
        : `wrong_${crypto.randomBytes(16).toString("hex")}`;

    const forged = createSignedWebhook({
      provider: provider.id,
      secret: wrongSecret,
      event,
      body: options.body,
      timestamp: now,
      headers: options.headers,
    });
    const res = await sendSignedRequest(options.url, forged.headers, forged.body, timeoutMs);
    const passed = is4xx(res.status);
    checks.push({
      id: "wrong-secret",
      name: "Rejects wrong signing secret",
      status: passed ? "PASS" : "FAIL",
      httpStatus: res.status,
      durationMs: res.durationMs,
      expected: "4xx",
      actual: formatStatus(res.status, res.error),
      remediation: passed
        ? undefined
        : "CRITICAL: Endpoint accepted a webhook signed with an invalid secret! Enforce cryptographic signature verification on every request.",
    });
  }

  // 4. Missing signature header -> expect 4xx
  {
    const unsignedHeaders = omitHeaders(validWebhook.headers, [validWebhook.signatureHeader]);
    const res = await sendSignedRequest(
      options.url,
      unsignedHeaders,
      validWebhook.body,
      timeoutMs,
    );
    const passed = is4xx(res.status);
    checks.push({
      id: "missing-signature",
      name: `Rejects missing ${validWebhook.signatureHeader}`,
      status: passed ? "PASS" : "FAIL",
      httpStatus: res.status,
      durationMs: res.durationMs,
      expected: "4xx",
      actual: formatStatus(res.status, res.error),
      remediation: passed
        ? undefined
        : `CRITICAL: Endpoint accepted an unsigned request without "${validWebhook.signatureHeader}". Fail closed when the signature header is absent.`,
    });
  }

  // 5. Expired timestamp (replay attack protection) -> expect 4xx (for timestamped providers)
  if (provider.supportsTimestamp) {
    const staleWebhook = createSignedWebhook({
      provider: provider.id,
      secret: options.secret,
      event,
      body: options.body,
      timestamp: now - expiredAgeSeconds,
      headers: options.headers,
    });
    const res = await sendSignedRequest(
      options.url,
      staleWebhook.headers,
      staleWebhook.body,
      timeoutMs,
    );
    const passed = is4xx(res.status);
    checks.push({
      id: "expired-timestamp",
      name: `Rejects stale timestamp (${expiredAgeSeconds}s old)`,
      status: passed ? "PASS" : "FAIL",
      httpStatus: res.status,
      durationMs: res.durationMs,
      expected: "4xx",
      actual: formatStatus(res.status, res.error),
      remediation: passed
        ? undefined
        : `Replay risk: Endpoint accepted a valid signature from ${expiredAgeSeconds}s ago. Enforce a timestamp tolerance window (recommended: ${provider.defaultToleranceSeconds ?? 300}s).`,
    });
  } else {
    checks.push({
      id: "expired-timestamp",
      name: "Rejects stale timestamp",
      status: "SKIP",
      durationMs: 0,
      expected: "N/A",
      actual: `${provider.name} signatures do not bind a header timestamp`,
    });
  }

  // 6. Duplicate delivery idempotency (re-send exact same signed event) -> expect 2xx (not 5xx)
  {
    const res = await sendSignedRequest(
      options.url,
      validWebhook.headers,
      validWebhook.body,
      timeoutMs,
    );
    let status: AuditCheckResult["status"];
    let remediation: string | undefined;
    if (is2xx(res.status)) {
      status = "PASS";
    } else if (res.status !== undefined && res.status >= 400 && res.status < 500) {
      status = "WARN";
      remediation =
        "Duplicate delivery returned 4xx. Most webhook providers expect 2xx on duplicate events so they stop retrying; deduplicate by event ID and return 200.";
    } else {
      status = "FAIL";
      remediation =
        "Duplicate delivery triggered a 5xx or connection failure. Store processed event IDs (idempotency keys) so retries do not crash or double-process.";
    }

    checks.push({
      id: "duplicate-delivery",
      name: "Handles duplicate delivery idempotently",
      status,
      httpStatus: res.status,
      durationMs: res.durationMs,
      expected: "2xx",
      actual: formatStatus(res.status, res.error),
      remediation,
    });
  }

  const summary = {
    pass: checks.filter((c) => c.status === "PASS").length,
    fail: checks.filter((c) => c.status === "FAIL").length,
    warn: checks.filter((c) => c.status === "WARN").length,
    skip: checks.filter((c) => c.status === "SKIP").length,
  };

  return {
    provider: provider.id,
    event,
    url: options.url,
    passed: summary.fail === 0,
    summary,
    checks,
    metadata: validWebhook.metadata,
  };
}
