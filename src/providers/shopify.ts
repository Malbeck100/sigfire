import crypto from "node:crypto";
import {
  getHeader,
  hmacSha256,
  nowSeconds,
  safeEqualString,
  toBuffer,
} from "../crypto.js";
import type {
  EventFixture,
  SignedWebhook,
  SignInput,
  VerifyInput,
  VerifyResult,
  WebhookProvider,
} from "../types.js";

const SIGNATURE_HEADER = "X-Shopify-Hmac-Sha256";
const SHOP_DOMAIN = "snowdevil.myshopify.com";
const API_VERSION = "2026-10";

/** A base64-encoded SHA-256 digest is always 43 characters followed by "=". */
const BASE64_SHA256_RE = /^[A-Za-z0-9+/]{43}=$/;

function deterministicUuid(seed: string, label: string): string {
  const hex = crypto.createHash("sha256").update(`${label}:${seed}`).digest("hex");
  const variant = ((parseInt(hex[16]!, 16) & 0x3) | 0x8).toString(16);
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    `4${hex.slice(13, 16)}`,
    `${variant}${hex.slice(17, 20)}`,
    hex.slice(20, 32),
  ].join("-");
}

function isoTime(timestamp: number): string {
  return new Date(timestamp * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

const fixtures: readonly EventFixture[] = [
  {
    name: "orders/create",
    description: "A customer placed a new order",
    headerEvent: "orders/create",
    buildPayload: ({ eventId, timestamp }) => ({
      id: 820982911946154,
      admin_graphql_api_id: "gid://shopify/Order/820982911946154",
      app_id: null,
      browser_ip: "203.0.113.42",
      buyer_accepts_marketing: true,
      created_at: isoTime(timestamp),
      currency: "USD",
      email: "jon@example.com",
      financial_status: "pending",
      fulfillment_status: null,
      name: "#9999",
      note: null,
      order_number: 9999,
      processed_at: isoTime(timestamp),
      source_name: "web",
      subtotal_price: "398.00",
      test: true,
      token: eventId,
      total_discounts: "0.00",
      total_price: "409.94",
      total_tax: "11.94",
      updated_at: isoTime(timestamp),
      line_items: [
        {
          id: 866550311766439,
          name: "T-Shirt - Default Title",
          price: "199.00",
          product_id: 632910392,
          quantity: 2,
          sku: "TSHIRT-001",
          title: "T-Shirt",
          variant_id: 808950810,
          vendor: "My Store",
        },
      ],
      customer: {
        id: 1153106273147239,
        email: "jon@example.com",
        first_name: "Jon",
        last_name: "Snow",
      },
    }),
  },
  {
    name: "orders/paid",
    description: "An order was fully paid",
    headerEvent: "orders/paid",
    buildPayload: ({ eventId, timestamp }) => ({
      id: 820982911946154,
      admin_graphql_api_id: "gid://shopify/Order/820982911946154",
      created_at: isoTime(timestamp - 600),
      currency: "USD",
      email: "jon@example.com",
      financial_status: "paid",
      fulfillment_status: null,
      gateway: "shopify_payments",
      name: "#9999",
      order_number: 9999,
      test: true,
      token: eventId,
      total_price: "409.94",
      updated_at: isoTime(timestamp),
      payment_gateway_names: ["shopify_payments"],
    }),
  },
  {
    name: "products/update",
    description: "A product was changed",
    headerEvent: "products/update",
    buildPayload: ({ timestamp }) => ({
      id: 9554194432293,
      admin_graphql_api_id: "gid://shopify/Product/9554194432293",
      title: "T-Shirt",
      handle: "t-shirt",
      status: "active",
      vendor: "My Store",
      product_type: "Shirts",
      created_at: isoTime(timestamp - 86400),
      updated_at: isoTime(timestamp),
      variants: [
        {
          id: 123456789,
          product_id: 9554194432293,
          title: "Default Title",
          price: "29.99",
          sku: "TSHIRT-001",
          taxable: true,
          updated_at: isoTime(timestamp),
        },
      ],
      tags: "cotton, comfortable",
    }),
  },
  {
    name: "app/uninstalled",
    description: "The merchant uninstalled the app from their store",
    headerEvent: "app/uninstalled",
    buildPayload: ({ timestamp }) => ({
      id: 690933842,
      name: "Snowdevil",
      email: "owner@example.com",
      domain: "snowdevil.myshopify.com",
      myshopify_domain: SHOP_DOMAIN,
      plan_name: "basic",
      currency: "USD",
      country_code: "US",
      created_at: isoTime(timestamp - 86400 * 30),
      updated_at: isoTime(timestamp),
    }),
  },
];

export const shopifyProvider: WebhookProvider = {
  id: "shopify",
  name: "Shopify",
  docsUrl: "https://shopify.dev/docs/apps/build/webhooks/verify-deliveries",
  algorithm: "HMAC-SHA256 base64 over the raw request body, sent as `X-Shopify-Hmac-Sha256`",
  signatureHeader: SIGNATURE_HEADER,
  supportsTimestamp: false,
  defaultEvent: "orders/create",
  fixtures,

  sign(input: SignInput): SignedWebhook {
    const timestamp = input.timestamp ?? nowSeconds();
    const eventId = input.eventId ?? crypto.randomUUID();
    const requested = input.event ?? this.defaultEvent;
    const fixture = this.fixtures.find((item) => item.name === requested);
    const event = fixture?.name ?? requested;
    const topic = fixture?.headerEvent ?? requested;
    const bodyBuf = toBuffer(input.body);
    const bodyStr = bodyBuf.toString("utf8");
    const signature = hmacSha256(input.secret, bodyBuf, "base64");

    return {
      provider: this.id,
      event,
      body: bodyStr,
      timestamp,
      eventId,
      signatureHeader: this.signatureHeader,
      headers: {
        "Content-Type": "application/json",
        [SIGNATURE_HEADER]: signature,
        "X-Shopify-Topic": topic,
        "X-Shopify-Shop-Domain": SHOP_DOMAIN,
        "X-Shopify-API-Version": API_VERSION,
        "X-Shopify-Webhook-Id": eventId,
        "X-Shopify-Event-Id": deterministicUuid(eventId, "event"),
        "X-Shopify-Triggered-At": isoTime(timestamp),
      },
    };
  },

  verify(input: VerifyInput): VerifyResult {
    const header = getHeader(input.headers, this.signatureHeader)?.trim();
    if (!header) {
      return {
        valid: false,
        code: "MISSING_SIGNATURE",
        reason: `Missing ${this.signatureHeader} header.`,
      };
    }

    if (!BASE64_SHA256_RE.test(header)) {
      return {
        valid: false,
        code: "MALFORMED_SIGNATURE",
        reason: `Malformed ${this.signatureHeader} header. Expected a base64-encoded HMAC-SHA256 digest.`,
        receivedSignature: header,
      };
    }

    const bodyBuf = toBuffer(input.body);
    const expected = hmacSha256(input.secret, bodyBuf, "base64");

    if (!safeEqualString(header, expected)) {
      return {
        valid: false,
        code: "SIGNATURE_MISMATCH",
        reason: "Shopify HMAC does not match the raw request body.",
        expectedSignature: expected,
        receivedSignature: header,
      };
    }

    return {
      valid: true,
      code: "OK",
      expectedSignature: expected,
      receivedSignature: header,
    };
  },
};
