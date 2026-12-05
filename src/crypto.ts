import crypto from "node:crypto";
import type { HeaderMap } from "./types.js";

/**
 * Case-insensitive header lookup.
 */
export function getHeader(headers: HeaderMap, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) {
      return value;
    }
  }
  return undefined;
}

/**
 * Return a shallow copy of headers without the specified header names (case-insensitive).
 */
export function omitHeaders(headers: HeaderMap, names: string[]): HeaderMap {
  const blocked = new Set(names.map((n) => n.toLowerCase()));
  const result: HeaderMap = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!blocked.has(key.toLowerCase())) {
      result[key] = value;
    }
  }
  return result;
}

/**
 * Ensure payload is a Buffer without altering bytes.
 */
export function toBuffer(data: string | Buffer): Buffer {
  return Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
}

/**
 * Constant-time string comparison (UTF-8).
 */
export function safeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Compute HMAC-SHA256 digest in hex or base64.
 */
export function hmacSha256(
  secret: string | Buffer,
  payload: string | Buffer,
  encoding: "hex" | "base64" = "hex",
): string {
  return crypto.createHmac("sha256", secret).update(payload).digest(encoding);
}

/**
 * Generate a random URL-safe delivery/event ID with a prefix.
 */
export function randomId(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(12).toString("hex")}`;
}

/**
 * Current Unix timestamp in integer seconds.
 */
export function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

// ASN.1 DER prefixes for raw 32-byte Ed25519 keys (RFC 8410)
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface Ed25519KeyPairHex {
  privateKeyHex: string;
  publicKeyHex: string;
}

/**
 * Generate a fresh random Ed25519 keypair in raw 32-byte hex format
 * (matching Discord's Developer Portal public key format).
 */
export function generateEd25519KeyPair(): Ed25519KeyPairHex {
  const seed = crypto.randomBytes(32);
  return ed25519FromSeed(seed);
}

/**
 * Derive an Ed25519 keypair deterministically from a 32-byte seed buffer.
 */
export function ed25519FromSeed(seed: Buffer): Ed25519KeyPairHex {
  if (seed.length !== 32) {
    throw new Error(`Ed25519 seed must be 32 bytes, got ${seed.length}`);
  }
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = crypto.createPublicKey(privateKey);
  const spkiDer = publicKey.export({ format: "der", type: "spki" });
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  return {
    privateKeyHex: seed.toString("hex"),
    publicKeyHex: rawPub.toString("hex"),
  };
}

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;

/**
 * Resolve an Ed25519 private key from:
 * - PKCS8 PEM string
 * - 64-char hex raw 32-byte seed
 * - "<privateHex>:<publicHex>" pair
 * - Any arbitrary passphrase (deterministically hashed with SHA-256 into a 32-byte test seed)
 */
export function resolveEd25519PrivateKey(secret: string): {
  privateKey: crypto.KeyObject;
  publicKeyHex: string;
  derivedFromPassphrase: boolean;
} {
  const trimmed = secret.trim();
  if (trimmed.includes("BEGIN PRIVATE KEY")) {
    const privateKey = crypto.createPrivateKey(trimmed);
    const publicKey = crypto.createPublicKey(privateKey);
    const spkiDer = publicKey.export({ format: "der", type: "spki" });
    return {
      privateKey,
      publicKeyHex: spkiDer.subarray(spkiDer.length - 32).toString("hex"),
      derivedFromPassphrase: false,
    };
  }

  const colonParts = trimmed.split(":");
  if (colonParts.length === 2 && HEX_64_RE.test(colonParts[0]!) && HEX_64_RE.test(colonParts[1]!)) {
    const seed = Buffer.from(colonParts[0]!, "hex");
    const pair = ed25519FromSeed(seed);
    const privateKey = crypto.createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
      format: "der",
      type: "pkcs8",
    });
    return {
      privateKey,
      publicKeyHex: pair.publicKeyHex,
      derivedFromPassphrase: false,
    };
  }

  if (HEX_64_RE.test(trimmed)) {
    const seed = Buffer.from(trimmed, "hex");
    const pair = ed25519FromSeed(seed);
    const privateKey = crypto.createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
      format: "der",
      type: "pkcs8",
    });
    return {
      privateKey,
      publicKeyHex: pair.publicKeyHex,
      derivedFromPassphrase: false,
    };
  }

  // Ergonomic fallback for local testing: deterministic seed from passphrase
  const seed = crypto.createHash("sha256").update(secret, "utf8").digest();
  const pair = ed25519FromSeed(seed);
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  return {
    privateKey,
    publicKeyHex: pair.publicKeyHex,
    derivedFromPassphrase: true,
  };
}

/**
 * Resolve an Ed25519 public key for verification from:
 * - SPKI PEM public key
 * - PKCS8 PEM private key (extracts public key)
 * - 64-char hex raw 32-byte public key
 * - "<privateHex>:<publicHex>" pair
 * - Any passphrase (derives matching keypair's public key)
 */
export function resolveEd25519PublicKey(
  keyInput: string,
  treatHexAsPrivateSeed = false,
): crypto.KeyObject {
  const trimmed = keyInput.trim();
  if (trimmed.includes("BEGIN PUBLIC KEY")) {
    return crypto.createPublicKey(trimmed);
  }
  if (trimmed.includes("BEGIN PRIVATE KEY")) {
    return crypto.createPublicKey(crypto.createPrivateKey(trimmed));
  }
  const colonParts = trimmed.split(":");
  if (colonParts.length === 2 && HEX_64_RE.test(colonParts[0]!) && HEX_64_RE.test(colonParts[1]!)) {
    const pubRaw = Buffer.from(colonParts[1]!, "hex");
    return crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, pubRaw]),
      format: "der",
      type: "spki",
    });
  }
  if (HEX_64_RE.test(trimmed)) {
    if (treatHexAsPrivateSeed) {
      const pair = ed25519FromSeed(Buffer.from(trimmed, "hex"));
      return crypto.createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pair.publicKeyHex, "hex")]),
        format: "der",
        type: "spki",
      });
    }
    const pubRaw = Buffer.from(trimmed, "hex");
    return crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, pubRaw]),
      format: "der",
      type: "spki",
    });
  }
  const { publicKeyHex } = resolveEd25519PrivateKey(keyInput);
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyHex, "hex")]),
    format: "der",
    type: "spki",
  });
}

export function signEd25519(message: Buffer, privateKey: crypto.KeyObject): string {
  return crypto.sign(null, message, privateKey).toString("hex");
}

export function verifyEd25519(
  message: Buffer,
  signatureHex: string,
  publicKey: crypto.KeyObject,
): boolean {
  if (!/^[0-9a-fA-F]{128}$/.test(signatureHex)) {
    return false;
  }
  const sigBuf = Buffer.from(signatureHex, "hex");
  return crypto.verify(null, message, publicKey, sigBuf);
}
