import type { WebhookProvider } from "../types.js";
import { discordProvider } from "./discord.js";
import { githubProvider } from "./github.js";
import { gitlabProvider } from "./gitlab.js";
import { linearProvider } from "./linear.js";
import { sentryProvider } from "./sentry.js";
import { shopifyProvider } from "./shopify.js";
import { slackProvider } from "./slack.js";
import { standardWebhooksProvider } from "./standard-webhooks.js";
import { stripeProvider } from "./stripe.js";

/**
 * Built-in webhook providers.
 * To add a new provider, create `src/providers/<name>.ts` and register it here.
 */
export const BUILTIN_PROVIDERS: readonly WebhookProvider[] = [
  stripeProvider,
  githubProvider,
  slackProvider,
  discordProvider,
  standardWebhooksProvider,
  linearProvider,
  gitlabProvider,
  sentryProvider,
  shopifyProvider,
];

const registry = new Map<string, WebhookProvider>();

function indexProvider(provider: WebhookProvider): void {
  registry.set(provider.id.toLowerCase(), provider);
  for (const alias of provider.aliases ?? []) {
    registry.set(alias.toLowerCase(), provider);
  }
}

for (const provider of BUILTIN_PROVIDERS) {
  indexProvider(provider);
}

/**
 * Register a custom provider at runtime (useful for proprietary internal webhooks).
 */
export function registerProvider(provider: WebhookProvider): void {
  indexProvider(provider);
}

/**
 * Look up a provider by canonical id or alias (case-insensitive).
 */
export function getProvider(idOrAlias: string): WebhookProvider {
  const found = registry.get(idOrAlias.trim().toLowerCase());
  if (!found) {
    const available = listProviders()
      .map((p) => p.id)
      .join(", ");
    throw new Error(`Unknown webhook provider "${idOrAlias}". Available providers: ${available}`);
  }
  return found;
}

/**
 * Return unique registered providers in registration order.
 */
export function listProviders(): WebhookProvider[] {
  const seen = new Set<string>();
  const out: WebhookProvider[] = [];
  for (const provider of registry.values()) {
    if (!seen.has(provider.id)) {
      seen.add(provider.id);
      out.push(provider);
    }
  }
  return out;
}
