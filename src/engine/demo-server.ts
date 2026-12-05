import http from "node:http";
import { getHeader } from "../crypto.js";
import { getProvider } from "../providers/index.js";
import type { HeaderMap } from "../types.js";

export interface DemoServerOptions {
  port?: number;
  host?: string;
  provider: string;
  secret: string;
  /**
   * When true, intentionally introduces common real-world webhook bugs
   * (skips signature check on missing headers, ignores timestamp expiry)
   * so you can watch `sigfire audit` catch them live.
   */
  buggy?: boolean;
  onLog?: (message: string) => void;
}

export interface RunningDemoServer {
  url: string;
  port: number;
  close: () => Promise<void>;
}

function normalizeHeaders(raw: http.IncomingHttpHeaders): HeaderMap {
  const headers: HeaderMap = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === "string") {
      headers[k] = v;
    } else if (Array.isArray(v)) {
      headers[k] = v.join(", ");
    }
  }
  return headers;
}

function readRawBody(req: http.IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function extractEventId(headers: HeaderMap, bodyStr: string): string | undefined {
  const fromHeader =
    getHeader(headers, "webhook-id") ??
    getHeader(headers, "x-github-delivery") ??
    getHeader(headers, "linear-delivery");
  if (fromHeader) return fromHeader;
  try {
    const parsed = JSON.parse(bodyStr) as Record<string, unknown>;
    if (typeof parsed["id"] === "string") return parsed["id"];
    if (typeof parsed["event_id"] === "string") return parsed["event_id"];
  } catch {
    // ignore
  }
  return undefined;
}

export async function startDemoServer(options: DemoServerOptions): Promise<RunningDemoServer> {
  const provider = getProvider(options.provider);
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 4040;
  const seenEvents = new Set<string>();
  const log = options.onLog ?? (() => {});

  const server = http.createServer(async (req, res) => {
    if (req.method !== "POST") {
      res.writeHead(405, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Method not allowed; send POST to /webhook" }));
      return;
    }

    const rawBody = await readRawBody(req);
    const headers = normalizeHeaders(req.headers);

    if (options.buggy) {
      // Intentional realistic bugs for demonstrating `sigfire audit`:
      // 1. Fails open if signature header is missing.
      // 2. Ignores timestamp replay window completely.
      const hasSig = getHeader(headers, provider.signatureHeader);
      if (!hasSig) {
        log(`[buggy] 200 OK (accepted unsigned request!)`);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ received: true, warning: "no signature checked" }));
        return;
      }

      const check = provider.verify({
        body: rawBody,
        headers,
        secret: options.secret,
        toleranceSeconds: Number.MAX_SAFE_INTEGER,
      });

      if (!check.valid) {
        log(`[buggy] 401 Rejected (${check.code})`);
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: check.reason }));
        return;
      }

      log(`[buggy] 200 OK (skipped timestamp window check)`);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ received: true }));
      return;
    }

    // Secure reference receiver: verifies raw bytes + timestamp tolerance + idempotency.
    const check = provider.verify({
      body: rawBody,
      headers,
      secret: options.secret,
    });

    if (!check.valid) {
      log(`[secure] 401 Rejected (${check.code}: ${check.reason})`);
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: check.reason, code: check.code }));
      return;
    }

    const eventId = extractEventId(headers, rawBody.toString("utf8"));
    const duplicate = eventId !== undefined && seenEvents.has(eventId);
    if (eventId) {
      seenEvents.add(eventId);
    }

    log(`[secure] 200 OK${duplicate ? ` (idempotent duplicate: ${eventId})` : ""}`);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ received: true, duplicate, eventId }));
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;

  return {
    port: actualPort,
    url: `http://${host}:${actualPort}/webhook`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
