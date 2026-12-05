import { nowSeconds, randomId } from "../crypto.js";
import { getProvider } from "../providers/index.js";
import type {
  DeliveryAttempt,
  FireOptions,
  FireResult,
  HeaderMap,
  SignedWebhook,
} from "../types.js";

export interface BuildWebhookOptions {
  provider: string;
  secret: string;
  event?: string;
  body?: string;
  timestamp?: number;
  eventId?: string;
  headers?: HeaderMap;
}

/**
 * Create a signed webhook request offline without sending it over HTTP.
 * Useful in unit/integration tests (pytest, vitest, node:test, jest, etc.).
 */
export function createSignedWebhook(options: BuildWebhookOptions): SignedWebhook {
  const provider = getProvider(options.provider);
  const event = options.event ?? provider.defaultEvent;
  const timestamp = options.timestamp ?? nowSeconds();
  const eventId = options.eventId ?? randomId("evt");

  let bodyStr: string;
  if (options.body !== undefined) {
    bodyStr = options.body;
  } else {
    const fixture =
      provider.fixtures.find((f) => f.name === event) ?? provider.fixtures[0];
    if (!fixture) {
      bodyStr = JSON.stringify({ id: eventId, event, timestamp });
    } else {
      bodyStr = JSON.stringify(fixture.buildPayload({ eventId, timestamp }));
    }
  }

  const signed = provider.sign({
    body: bodyStr,
    secret: options.secret,
    timestamp,
    event,
    eventId,
  });

  if (options.headers) {
    signed.headers = { ...signed.headers, ...options.headers };
  }

  return signed;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function sendSignedRequest(
  url: string,
  headers: HeaderMap,
  body: string,
  timeoutMs = 10_000,
): Promise<{
  status?: number;
  ok: boolean;
  durationMs: number;
  responseBody?: string;
  error?: string;
}> {
  const started = performance.now();
  try {
    const res = await fetch(url, {
      method: "POST",
      headers,
      body,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    return {
      status: res.status,
      ok: res.ok,
      durationMs: Math.round(performance.now() - started),
      responseBody: text.slice(0, 500),
    };
  } catch (err) {
    return {
      ok: false,
      durationMs: Math.round(performance.now() - started),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Sign and fire one or more webhook deliveries against a target URL.
 */
export async function fireWebhook(options: FireOptions): Promise<FireResult> {
  const provider = getProvider(options.provider);
  const event = options.event ?? provider.defaultEvent;
  const count = Math.max(1, options.duplicate ?? 1);
  const baseTimestamp = options.timestamp ?? nowSeconds();
  const baseEventId = options.eventId ?? randomId("evt");
  const delayMs = Math.max(0, options.delayMs ?? 0);
  const timeoutMs = options.timeoutMs ?? 10_000;

  // Build delivery plans.
  // - Duplicate mode sends the EXACT same eventId/body/signature N times to test idempotency.
  // - Out-of-order mode creates distinct events whose timestamps arrive newest-first.
  const webhooks: SignedWebhook[] = [];
  if (options.outOfOrder && count > 1) {
    for (let i = 0; i < count; i++) {
      const offsetSeconds = (count - 1 - i) * 15;
      webhooks.push(
        createSignedWebhook({
          provider: provider.id,
          secret: options.secret,
          event,
          body: options.body,
          timestamp: baseTimestamp - offsetSeconds,
          eventId: `${baseEventId}_${i + 1}`,
          headers: options.headers,
        }),
      );
    }
    // Reverse so the newest timestamp is delivered first and older timestamps arrive later.
    webhooks.reverse();
  } else {
    const primary = createSignedWebhook({
      provider: provider.id,
      secret: options.secret,
      event,
      body: options.body,
      timestamp: baseTimestamp,
      eventId: baseEventId,
      headers: options.headers,
    });
    for (let i = 0; i < count; i++) {
      webhooks.push(primary);
    }
  }

  const attempts: DeliveryAttempt[] = [];
  for (let i = 0; i < webhooks.length; i++) {
    const wh = webhooks[i]!;
    if (i > 0 && delayMs > 0) {
      await sleep(delayMs);
    }
    if (options.dryRun) {
      attempts.push({
        attempt: i + 1,
        eventId: wh.eventId,
        timestamp: wh.timestamp,
        ok: true,
        durationMs: 0,
        dryRun: true,
        requestHeaders: wh.headers,
        requestBody: wh.body,
      });
      continue;
    }

    const res = await sendSignedRequest(options.url, wh.headers, wh.body, timeoutMs);
    attempts.push({
      attempt: i + 1,
      eventId: wh.eventId,
      timestamp: wh.timestamp,
      status: res.status,
      ok: res.ok,
      durationMs: res.durationMs,
      responseBody: res.responseBody,
      error: res.error,
      requestHeaders: wh.headers,
      requestBody: wh.body,
    });
  }

  return {
    provider: provider.id,
    event,
    url: options.url,
    attempts,
    metadata: webhooks[0]?.metadata,
  };
}
