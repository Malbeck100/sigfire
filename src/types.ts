export type HeaderMap = Record<string, string>;

export interface EventFixture {
  /** Event identifier, e.g. "checkout.session.completed" */
  name: string;
  /** Short human-readable summary of what this event represents */
  description: string;
  /** Optional provider-specific event header value (e.g. X-GitHub-Event) */
  headerEvent?: string;
  /** Build a realistic JSON payload object for this event */
  buildPayload: (ctx: FixtureContext) => Record<string, unknown>;
}

export interface FixtureContext {
  /** Deterministic or random delivery/event ID */
  eventId: string;
  /** Unix timestamp in seconds */
  timestamp: number;
}

export interface SignInput {
  /** Exact raw request body bytes or UTF-8 string */
  body: string | Buffer;
  /** Provider signing secret (or private key for asymmetric schemes like Ed25519) */
  secret: string;
  /** Unix timestamp in seconds (defaults to current time) */
  timestamp?: number;
  /** Event name (used for event-type headers like X-GitHub-Event) */
  event?: string;
  /** Optional delivery/message ID (used for webhook-id / X-GitHub-Delivery) */
  eventId?: string;
}

export interface SignedWebhook {
  provider: string;
  event: string;
  body: string;
  headers: HeaderMap;
  timestamp: number;
  eventId: string;
  /** Primary signature header name (for tampering/missing-header tests) */
  signatureHeader: string;
  /** Optional extra info (e.g. derived Ed25519 public key hex for Discord) */
  metadata?: Record<string, string>;
}

export interface VerifyInput {
  body: string | Buffer;
  headers: HeaderMap;
  /** Signing secret (or public/private key for asymmetric schemes) */
  secret: string;
  /** Current Unix timestamp in seconds (for tolerance checks; defaults to Date.now()/1000) */
  now?: number;
  /** Allowed clock skew / replay window in seconds (defaults to provider default, usually 300) */
  toleranceSeconds?: number;
}

export interface VerifyResult {
  valid: boolean;
  reason?: string;
  code?:
    | "OK"
    | "MISSING_SIGNATURE"
    | "MISSING_TIMESTAMP"
    | "MALFORMED_SIGNATURE"
    | "TIMESTAMP_EXPIRED"
    | "SIGNATURE_MISMATCH"
    | "INVALID_KEY";
  expectedSignature?: string;
  receivedSignature?: string;
  timestamp?: number;
  ageSeconds?: number;
}

export interface WebhookProvider {
  /** Canonical lowercase provider ID (e.g. "stripe", "github", "standard-webhooks") */
  readonly id: string;
  /** Display name (e.g. "Stripe", "GitHub") */
  readonly name: string;
  /** Optional CLI/API aliases (e.g. ["svix"]) */
  readonly aliases?: readonly string[];
  /** Official documentation URL for the provider's webhook signature scheme */
  readonly docsUrl: string;
  /** Short description of the signing algorithm */
  readonly algorithm: string;
  /** Primary signature header name */
  readonly signatureHeader: string;
  /** Whether signatures bind a timestamp (enables replay-window audit check) */
  readonly supportsTimestamp: boolean;
  /** Default replay tolerance in seconds (when supportsTimestamp is true) */
  readonly defaultToleranceSeconds?: number;
  /** Default event fixture name when caller omits an event */
  readonly defaultEvent: string;
  /** Built-in realistic event fixtures */
  readonly fixtures: readonly EventFixture[];
  /** Sign a payload and produce all required HTTP headers */
  sign(input: SignInput): SignedWebhook;
  /** Verify a received payload + headers against the secret/key */
  verify(input: VerifyInput): VerifyResult;
}

export interface ExplainDiagnosis {
  code: string;
  title: string;
  detail: string;
  fix: string;
}

export interface ExplainResult {
  provider: string;
  valid: boolean;
  verification: VerifyResult;
  diagnoses: ExplainDiagnosis[];
}

export interface FireOptions {
  provider: string;
  url: string;
  secret: string;
  event?: string;
  body?: string;
  headers?: HeaderMap;
  timestamp?: number;
  eventId?: string;
  duplicate?: number;
  delayMs?: number;
  outOfOrder?: boolean;
  dryRun?: boolean;
  timeoutMs?: number;
}

export interface DeliveryAttempt {
  attempt: number;
  eventId: string;
  timestamp: number;
  status?: number;
  ok: boolean;
  durationMs: number;
  responseBody?: string;
  error?: string;
  dryRun?: boolean;
  requestHeaders: HeaderMap;
  requestBody: string;
}

export interface FireResult {
  provider: string;
  event: string;
  url: string;
  attempts: DeliveryAttempt[];
  metadata?: Record<string, string>;
}

export type AuditCheckStatus = "PASS" | "FAIL" | "WARN" | "SKIP";

export interface AuditCheckResult {
  id: string;
  name: string;
  status: AuditCheckStatus;
  httpStatus?: number;
  durationMs: number;
  expected: string;
  actual: string;
  remediation?: string;
}

export interface AuditOptions {
  provider: string;
  url: string;
  secret: string;
  event?: string;
  body?: string;
  headers?: HeaderMap;
  timeoutMs?: number;
  /** Optional custom expired age in seconds (default: 600s = 10 minutes) */
  expiredAgeSeconds?: number;
}

export interface AuditReport {
  provider: string;
  event: string;
  url: string;
  passed: boolean;
  summary: {
    pass: number;
    fail: number;
    warn: number;
    skip: number;
  };
  checks: AuditCheckResult[];
  metadata?: Record<string, string>;
}
