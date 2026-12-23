# sigfire

[![CI](https://github.com/Malbeck100/sigfire/actions/workflows/ci.yml/badge.svg)](https://github.com/Malbeck100/sigfire/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](package.json)

**Offline cryptographically signed webhook simulator, live security chaos auditor, and signature verification debugger.**

Stop spinning up tunnels (`ngrok`), juggling vendor-specific CLIs (`stripe listen`, `gh webhook forward`), or guessing why your HMAC check returns `401`. `sigfire` signs realistic payloads locally using each provider's exact cryptographic spec, audits your endpoint for signature bypass & replay vulnerabilities, and pinpoints *why* signature verification failed.

- **Zero runtime dependencies** — pure Node.js (`node:crypto`, `node:http`, `fetch`).
- **Offline & CI-ready** — deterministic exit codes and `--json` output for GitHub Actions.
- **CLI + Test SDK** — works with any backend (Express, Fastify, Next.js, FastAPI, Django, Go, Rails) from the terminal, or import directly in Node/TS unit tests.

---

## Try It in 10 Seconds

No app running yet? Start `sigfire`'s built-in demo receiver in `--buggy` mode and watch `sigfire audit` catch real security holes:

```bash
# Terminal 1: start a buggy local receiver
npx sigfire demo-server --provider stripe --secret whsec_test --buggy

# Terminal 2: run the 6-check security & resilience audit
npx sigfire audit stripe --url http://127.0.0.1:4040/webhook --secret whsec_test
```

```text
sigfire audit stripe → http://127.0.0.1:4040/webhook

  PASS  Valid signed delivery                      expected 2xx  got HTTP 200 (4ms)
  PASS  Rejects tampered payload body              expected 4xx  got HTTP 401 (2ms)
  PASS  Rejects wrong signing secret               expected 4xx  got HTTP 401 (1ms)
  FAIL  Rejects missing Stripe-Signature           expected 4xx  got HTTP 200 (1ms)
        ↳ CRITICAL: Endpoint accepted an unsigned request without "Stripe-Signature".
  FAIL  Rejects stale timestamp (600s old)         expected 4xx  got HTTP 200 (1ms)
        ↳ Replay risk: Endpoint accepted a valid signature from 600s ago.
  PASS  Handles duplicate delivery idempotently    expected 2xx  got HTTP 200 (1ms)

  AUDIT FAILED  4 passed, 2 failed, 0 warnings, 0 skipped
```

Drop `--buggy` on Terminal 1 and re-run — all 6 checks pass.

---

## Core Commands

### 1. `sigfire fire` — Send cryptographically signed webhooks locally

```bash
# Stripe checkout event
npx sigfire fire stripe checkout.session.completed \
  --url http://localhost:3000/webhooks/stripe \
  --secret whsec_test

# GitHub pull_request event with custom payload file
npx sigfire fire github pull_request.opened \
  --url http://localhost:3000/webhooks/github \
  --secret my_gh_secret \
  --body ./fixtures/pr.json

# Test idempotency (same signed event delivered 3x) or out-of-order delivery
npx sigfire fire standard-webhooks user.created \
  --url http://localhost:3000/webhooks/clerk \
  --secret whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw \
  --duplicate 3

# Preview signed headers & body without making any HTTP request
npx sigfire fire discord interaction.ping --secret my_dev_seed --dry-run
```

### 2. `sigfire audit` — 6-check webhook security & resilience suite

Fires 6 targeted probes against your endpoint and exits non-zero if any security check fails:

1. **Valid signed delivery** (`2xx`)
2. **Tampered payload body** after signing (`4xx`)
3. **Wrong signing secret** (`4xx`)
4. **Missing signature header** (`4xx`)
5. **Expired timestamp replay** — 10 minutes old (`4xx`, for timestamped providers)
6. **Duplicate delivery idempotency** — exact same event sent twice (`2xx`, no `5xx`)

```bash
npx sigfire audit slack --url http://localhost:3000/slack/events --secret $SLACK_SIGNING_SECRET
```

### 3. `sigfire explain` — Debug broken webhook signature verification

When verification fails, `sigfire explain` doesn't just say `"invalid signature"` — it runs automated differential probes to pinpoint the exact bug:

- JSON parsed & re-serialized by middleware (`express.json()` whitespace mismatch)
- Trailing `\n` added or stripped
- `CRLF` (`\r\n`) vs `LF` (`\n`) line-ending conversion
- Clock skew / expired timestamp (distinguishing valid crypto + stale timestamp from bad secret)
- Stray whitespace or newline in your `.env` secret
- Missing header prefixes (`sha256=`, `v0=`)
- Standard Webhooks `whsec_` hashed as raw UTF-8 instead of base64-decoded

```bash
npx sigfire explain stripe \
  --secret whsec_test \
  --signature "t=1750000000,v1=..." \
  --body ./captured-body.json
```

### 4. `sigfire keygen discord` — Instant Ed25519 dev keypairs

```bash
npx sigfire keygen discord
```

Generates a raw 32-byte hex Ed25519 private/public keypair matching Discord's Developer Portal format.

---

## Programmatic Test SDK

Import `sigfire` in `node:test`, `vitest`, or `jest` to test webhook handlers offline with real cryptographic signatures:

```ts
import { createSignedWebhook, auditEndpoint, explainSignature } from "sigfire";

// Build a real signed Stripe webhook in-memory
const webhook = createSignedWebhook({
  provider: "stripe",
  event: "checkout.session.completed",
  secret: "whsec_test",
});

const res = await fetch("http://localhost:3000/webhooks/stripe", {
  method: "POST",
  headers: webhook.headers,
  body: webhook.body,
});
```

---

## Use in CI (GitHub Actions)

Gate pull requests automatically so a middleware refactor never silently breaks webhook signature or replay checks:

```yaml
- name: Audit webhook security
  run: |
    npm start &
    npx wait-on http://127.0.0.1:3000/health
    npx sigfire audit stripe \
      --url http://127.0.0.1:3000/webhooks/stripe \
      --secret "${{ vars.TEST_STRIPE_WEBHOOK_SECRET || 'whsec_test' }}"
```

`sigfire audit` exits with code `1` if tampered bodies, forged secrets, missing signature headers, or expired timestamps are accepted.

---

## Supported Providers

| Provider | ID / Aliases | Algorithm | Signature Header | Timestamp Replay Check |
| --- | --- | --- | --- | --- |
| **Stripe** | `stripe` | HMAC-SHA256 hex (`t=...,v1=...`) | `Stripe-Signature` | Yes (300s) |
| **GitHub** | `github` | HMAC-SHA256 hex (`sha256=...`) | `X-Hub-Signature-256` | No |
| **Slack** | `slack` | HMAC-SHA256 hex (`v0=...`) | `X-Slack-Signature` | Yes (300s) |
| **Discord** | `discord` | Ed25519 hex (`timestamp + body`) | `X-Signature-Ed25519` | Yes (300s) |
| **Standard Webhooks** (Svix, Clerk, Resend, Supabase) | `standard-webhooks`, `svix` | HMAC-SHA256 base64 (`v1,...`, base64 `whsec_`) | `webhook-signature` | Yes (300s) |
| **Linear** | `linear` | HMAC-SHA256 hex (raw body) | `Linear-Signature` | No |
| **GitLab** | `gitlab` | Constant-time shared-secret comparison | `X-Gitlab-Token` | No |
| **Sentry** | `sentry` | HMAC-SHA256 hex (raw body) | `Sentry-Hook-Signature` | No |
| **Shopify** | `shopify` | HMAC-SHA256 base64 (raw body) | `X-Shopify-Hmac-Sha256` | No |

### Missing your provider? Add it in 10 minutes!

Want Twilio, Paddle, MercadoPago, PayPal, Adyen, Resend, or your favorite SaaS supported?

```bash
npm run new-provider -- <provider-name>
```

Check out our [`good first issue` provider list](https://github.com/Malbeck100/sigfire/labels/provider) and [CONTRIBUTING.md](CONTRIBUTING.md) — each provider is a clean single file with automatic contract tests.

---

## License

[MIT](LICENSE)
