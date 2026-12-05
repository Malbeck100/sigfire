# Contributing to `sigfire`

Thanks for helping make webhook testing less painful! The fastest way to contribute is adding support for a missing webhook provider — it usually takes **10–15 minutes** and is completely self-contained in one file + tests.

## Quickstart

```bash
git clone https://github.com/Malbeck100/sigfire.git
cd sigfire
npm install
npm run typecheck
npm test
```

`sigfire` intentionally has **zero runtime dependencies** — everything runs on Node.js built-ins (`node:crypto`, `node:http`, `node:util`, `node:test`). Please keep `dependencies` empty in `package.json`.

---

## Adding a Webhook Provider (in 4 steps)

Check the open [`provider`](https://github.com/Malbeck100/sigfire/labels/provider) issues to claim one (or open a PR directly for any provider you need).

### 1. Scaffold the provider and test file

```bash
npm run new-provider -- shopify
```

This creates:
- `src/providers/shopify.ts`
- `test/providers/shopify.test.ts`

### 2. Implement the official signing & verification spec

In `src/providers/<id>.ts`:
- Set `id`, `name`, `docsUrl` (link to official vendor docs), `algorithm`, `signatureHeader`, and `supportsTimestamp`.
- Implement `sign()` using `node:crypto` helpers from `src/crypto.ts`.
- Implement `verify()` using constant-time comparison (`safeEqualString` or `crypto.verify`). Never use `===` to compare HMAC digests.
- Add 2–4 realistic `fixtures` representing the most common events for that provider.
- If the provider's signature includes a timestamp, enforce `toleranceSeconds` (default `300`) so `sigfire audit` automatically runs replay-window checks.

### 3. Register the provider

Export and register your provider in:
- `src/providers/index.ts` (add to `BUILTIN_PROVIDERS`)
- `src/index.ts` (re-export `<name>Provider`)
- `README.md` (add a row to the Supported Providers table)

### 4. Test & open a PR

Every provider in `BUILTIN_PROVIDERS` is **automatically tested** by the universal contract suite in `test/providers.test.ts` (round-trip fixtures, tampered body rejection, wrong secret rejection, missing header rejection, and expired timestamp rejection).

Add at least one provider-specific test in `test/providers/<id>.test.ts` (ideally using an official test vector from the vendor's docs), then run:

```bash
npm run typecheck
npm test
```

Open a PR referencing the issue (`Closes #<number>`) and we'll review it quickly!

---

## Other Great Contributions

- **New `explain` heuristics** in `src/engine/explain.ts` for provider-specific signature pitfalls (e.g. URL-encoded form bodies, custom base64 padding, header casing quirks).
- **New `audit` checks** in `src/engine/audit.ts` (e.g. response timeout budgets, large payload handling, rotated-key verification).
- **Bug fixes & edge cases** in existing providers.
