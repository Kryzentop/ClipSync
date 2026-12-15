import { createHash, timingSafeEqual } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import http, { type IncomingMessage, type Server, type ServerResponse } from "node:http";
import path from "node:path";
import type { ClipStore, CreateClipInput, UpdateClipInput } from "./store.js";

export interface ClipSyncServerOptions {
  store: ClipStore;
  token: string;
  webDir?: string;
  corsOrigin?: string;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  maxBodyBytes?: number;
}

export interface ClipSyncServerInstance {
  server: Server;
  close: () => Promise<void>;
}

interface RateLimitBucket {
  count: number;
  resetAt: number;
}

const FORBIDDEN_PLAINTEXT_FIELDS = new Set([
  "plaintext",
  "content",
  "text",
  "body",
  "passphrase",
  "password",
  "secret",
]);

const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const LANGUAGE_PATTERN = /^[a-z0-9_+#.-]{1,32}$/i;

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
};

export function createClipSyncServer(options: ClipSyncServerOptions): ClipSyncServerInstance {
  const {
    store,
    token,
    webDir,
    corsOrigin = "*",
    rateLimitMax = 120,
    rateLimitWindowMs = 60_000,
    maxBodyBytes = 1_048_576,
  } = options;

  if (!token || token.trim().length < 8) {
    throw new Error("CLIPSYNC_TOKEN must be at least 8 characters long.");
  }

  const expectedTokenDigest = sha256(token);
  const resolvedWebDir = webDir ? path.resolve(webDir) : undefined;
  const buckets = new Map<string, RateLimitBucket>();

  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [ip, bucket] of buckets) {
      if (bucket.resetAt <= now) {
        buckets.delete(ip);
      }
    }
  }, Math.max(rateLimitWindowMs, 30_000));
  cleanupTimer.unref();

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err: unknown) => {
      if (!res.headersSent) {
        sendJson(res, 500, {
          error: "Internal Server Error",
          message: err instanceof Error ? err.message : "Unexpected error",
        });
      }
    });
  });

  async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    applySecurityAndCorsHeaders(res, corsOrigin);

    const method = (req.method ?? "GET").toUpperCase();
    if (method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    const host = req.headers.host ?? "localhost";
    let url: URL;
    try {
      url = new URL(req.url ?? "/", `http://${host}`);
    } catch {
      sendJson(res, 400, { error: "Bad Request", message: "Invalid request URL." });
      return;
    }

    const pathname = url.pathname;

    if (pathname.startsWith("/api/")) {
      res.setHeader("Cache-Control", "no-store");

      // Rate limit API traffic per client IP
      const clientIp = getClientIp(req);
      const rate = checkRateLimit(buckets, clientIp, rateLimitMax, rateLimitWindowMs);
      res.setHeader("X-RateLimit-Limit", String(rateLimitMax));
      res.setHeader("X-RateLimit-Remaining", String(rate.remaining));
      res.setHeader("X-RateLimit-Reset", String(Math.ceil(rate.resetAt / 1000)));

      if (!rate.allowed) {
        const retryAfterSec = Math.max(1, Math.ceil((rate.resetAt - Date.now()) / 1000));
        res.setHeader("Retry-After", String(retryAfterSec));
        sendJson(res, 429, {
          error: "Too Many Requests",
          message: "Rate limit exceeded. Please retry later.",
        });
        return;
      }

      if (pathname === "/api/health" && method === "GET") {
        const clipsCount = await store.count();
        sendJson(res, 200, {
          status: "ok",
          service: "clipsync",
          zeroKnowledge: true,
          clipsCount,
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (!isAuthorized(req, expectedTokenDigest)) {
        res.setHeader("WWW-Authenticate", 'Bearer realm="ClipSync"');
        sendJson(res, 401, {
          error: "Unauthorized",
          message: "Missing or invalid Bearer API token.",
        });
        return;
      }

      if (pathname === "/api/clips") {
        if (method === "GET") {
          await handleListClips(url, res);
          return;
        }
        if (method === "POST") {
          await handleCreateClip(req, res, maxBodyBytes);
          return;
        }
        sendJson(res, 405, { error: "Method Not Allowed" });
        return;
      }

      const clipMatch = /^\/api\/clips\/([A-Za-z0-9_-]{1,128})$/.exec(pathname);
      if (clipMatch) {
        const clipId = clipMatch[1]!;
        if (method === "GET") {
          const clip = await store.get(clipId);
          if (!clip) {
            sendJson(res, 404, { error: "Not Found", message: "Clip not found." });
            return;
          }
          sendJson(res, 200, { clip });
          return;
        }
        if (method === "PATCH") {
          await handleUpdateClip(req, res, clipId, maxBodyBytes);
          return;
        }
        if (method === "DELETE") {
          const deleted = await store.delete(clipId);
          if (!deleted) {
            sendJson(res, 404, { error: "Not Found", message: "Clip not found." });
            return;
          }
          sendJson(res, 200, { deleted: true, id: clipId });
          return;
        }
        sendJson(res, 405, { error: "Method Not Allowed" });
        return;
      }

      sendJson(res, 404, { error: "Not Found", message: "Unknown API endpoint." });
      return;
    }

    // Serve static Web Dashboard from web/
    if (resolvedWebDir && (method === "GET" || method === "HEAD")) {
      await serveStaticAsset(resolvedWebDir, pathname, method, res);
      return;
    }

    sendJson(res, 404, { error: "Not Found" });
  }

  async function handleListClips(url: URL, res: ServerResponse): Promise<void> {
    const language = url.searchParams.get("language") ?? undefined;
    const pinnedParam = url.searchParams.get("pinned");
    const limitParam = url.searchParams.get("limit");

    let pinned: boolean | undefined;
    if (pinnedParam === "true") {
      pinned = true;
    } else if (pinnedParam === "false") {
      pinned = false;
    }

    let limit: number | undefined;
    if (limitParam !== null) {
      const parsed = Number.parseInt(limitParam, 10);
      if (Number.isFinite(parsed) && parsed > 0) {
        limit = Math.min(parsed, 500);
      }
    }

    const clips = await store.list({ language, pinned, limit });
    sendJson(res, 200, { clips, count: clips.length });
  }

  async function handleCreateClip(
    req: IncomingMessage,
    res: ServerResponse,
    limitBytes: number,
  ): Promise<void> {
    const body = await readJsonBody(req, limitBytes);
    if (!body.ok) {
      sendJson(res, body.status, { error: body.error, message: body.message });
      return;
    }

    const validation = validateCreatePayload(body.data);
    if (!validation.ok) {
      sendJson(res, 400, { error: "Bad Request", message: validation.message });
      return;
    }

    const clip = await store.create(validation.value);
    sendJson(res, 201, { clip });
  }

  async function handleUpdateClip(
    req: IncomingMessage,
    res: ServerResponse,
    clipId: string,
    limitBytes: number,
  ): Promise<void> {
    const body = await readJsonBody(req, limitBytes);
    if (!body.ok) {
      sendJson(res, body.status, { error: body.error, message: body.message });
      return;
    }

    const validation = validateUpdatePayload(body.data);
    if (!validation.ok) {
      sendJson(res, 400, { error: "Bad Request", message: validation.message });
      return;
    }

    const updated = await store.update(clipId, validation.value);
    if (!updated) {
      sendJson(res, 404, { error: "Not Found", message: "Clip not found." });
      return;
    }

    sendJson(res, 200, { clip: updated });
  }

  async function close(): Promise<void> {
    clearInterval(cleanupTimer);
    await new Promise<void>((resolve, reject) => {
      server.close((err) => {
        if (err) {
          reject(err);
        } else {
          resolve();
        }
      });
    });
  }

  return { server, close };
}

function applySecurityAndCorsHeaders(res: ServerResponse, corsOrigin: string): void {
  res.setHeader("Access-Control-Allow-Origin", corsOrigin);
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
  res.setHeader("Access-Control-Max-Age", "86400");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
}

function sha256(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

function isAuthorized(req: IncomingMessage, expectedDigest: Buffer): boolean {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) {
    return false;
  }
  const provided = header.slice("Bearer ".length).trim();
  if (!provided) {
    return false;
  }
  const providedDigest = sha256(provided);
  return timingSafeEqual(providedDigest, expectedDigest);
}

function getClientIp(req: IncomingMessage): string {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.trim().length > 0) {
    return forwarded.split(",")[0]!.trim();
  }
  return req.socket.remoteAddress ?? "unknown";
}

function checkRateLimit(
  buckets: Map<string, RateLimitBucket>,
  ip: string,
  maxRequests: number,
  windowMs: number,
): { allowed: boolean; remaining: number; resetAt: number } {
  const now = Date.now();
  const existing = buckets.get(ip);

  if (!existing || existing.resetAt <= now) {
    const fresh: RateLimitBucket = { count: 1, resetAt: now + windowMs };
    buckets.set(ip, fresh);
    return { allowed: true, remaining: Math.max(0, maxRequests - 1), resetAt: fresh.resetAt };
  }

  existing.count += 1;
  const allowed = existing.count <= maxRequests;
  const remaining = Math.max(0, maxRequests - existing.count);
  return { allowed, remaining, resetAt: existing.resetAt };
}

async function readJsonBody(
  req: IncomingMessage,
  maxBytes: number,
): Promise<
  { ok: true; data: Record<string, unknown> } | { ok: false; status: number; error: string; message: string }
> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
    totalBytes += buf.length;
    if (totalBytes > maxBytes) {
      return {
        ok: false,
        status: 413,
        error: "Payload Too Large",
        message: `Request body exceeds ${maxBytes} bytes.`,
      };
    }
    chunks.push(buf);
  }

  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) {
    return {
      ok: false,
      status: 400,
      error: "Bad Request",
      message: "Request body must be valid JSON.",
    };
  }

  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        status: 400,
        error: "Bad Request",
        message: "JSON body must be an object.",
      };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return {
      ok: false,
      status: 400,
      error: "Bad Request",
      message: "Malformed JSON body.",
    };
  }
}

function validateCreatePayload(
  data: Record<string, unknown>,
): { ok: true; value: CreateClipInput } | { ok: false; message: string } {
  for (const key of Object.keys(data)) {
    if (FORBIDDEN_PLAINTEXT_FIELDS.has(key.toLowerCase())) {
      return {
        ok: false,
        message: `Zero-knowledge violation: field "${key}" is rejected. Encrypt client-side first.`,
      };
    }
  }

  const ciphertext = validateBase64Field(data.ciphertext, "ciphertext");
  if (!ciphertext.ok) return ciphertext;

  const iv = validateBase64Field(data.iv, "iv", 12);
  if (!iv.ok) return iv;

  const tag = validateBase64Field(data.tag, "tag", 16);
  if (!tag.ok) return tag;

  const salt = validateBase64Field(data.salt, "salt", 16);
  if (!salt.ok) return salt;

  const rawLanguage = data.language === undefined ? "text" : data.language;
  if (typeof rawLanguage !== "string" || !LANGUAGE_PATTERN.test(rawLanguage.trim())) {
    return { ok: false, message: "Field 'language' must be an identifier (1-32 chars)." };
  }

  const rawPinned = data.pinned === undefined ? false : data.pinned;
  if (typeof rawPinned !== "boolean") {
    return { ok: false, message: "Field 'pinned' must be a boolean." };
  }

  const rawDevice = data.device === undefined ? "unknown" : data.device;
  if (typeof rawDevice !== "string" || rawDevice.trim().length === 0 || rawDevice.trim().length > 64) {
    return { ok: false, message: "Field 'device' must be a non-empty string (max 64 chars)." };
  }

  return {
    ok: true,
    value: {
      ciphertext: ciphertext.value,
      iv: iv.value,
      tag: tag.value,
      salt: salt.value,
      language: rawLanguage.trim().toLowerCase(),
      pinned: rawPinned,
      device: rawDevice.trim(),
    },
  };
}

function validateUpdatePayload(
  data: Record<string, unknown>,
): { ok: true; value: UpdateClipInput } | { ok: false; message: string } {
  for (const key of Object.keys(data)) {
    if (FORBIDDEN_PLAINTEXT_FIELDS.has(key.toLowerCase())) {
      return {
        ok: false,
        message: `Zero-knowledge violation: field "${key}" is rejected. Encrypt client-side first.`,
      };
    }
  }

  const patch: UpdateClipInput = {};

  if (data.pinned !== undefined) {
    if (typeof data.pinned !== "boolean") {
      return { ok: false, message: "Field 'pinned' must be a boolean." };
    }
    patch.pinned = data.pinned;
  }

  if (data.language !== undefined) {
    if (typeof data.language !== "string" || !LANGUAGE_PATTERN.test(data.language.trim())) {
      return { ok: false, message: "Field 'language' must be an identifier (1-32 chars)." };
    }
    patch.language = data.language.trim().toLowerCase();
  }

  if (data.device !== undefined) {
    if (typeof data.device !== "string" || data.device.trim().length === 0 || data.device.trim().length > 64) {
      return { ok: false, message: "Field 'device' must be a non-empty string (max 64 chars)." };
    }
    patch.device = data.device.trim();
  }

  const cryptoFieldsPresent =
    data.ciphertext !== undefined ||
    data.iv !== undefined ||
    data.tag !== undefined ||
    data.salt !== undefined;

  if (cryptoFieldsPresent) {
    const ciphertext = validateBase64Field(data.ciphertext, "ciphertext");
    if (!ciphertext.ok) return ciphertext;
    const iv = validateBase64Field(data.iv, "iv", 12);
    if (!iv.ok) return iv;
    const tag = validateBase64Field(data.tag, "tag", 16);
    if (!tag.ok) return tag;
    const salt = validateBase64Field(data.salt, "salt", 16);
    if (!salt.ok) return salt;

    patch.ciphertext = ciphertext.value;
    patch.iv = iv.value;
    patch.tag = tag.value;
    patch.salt = salt.value;
  }

  if (Object.keys(patch).length === 0) {
    return { ok: false, message: "No updatable fields provided." };
  }

  return { ok: true, value: patch };
}

function validateBase64Field(
  raw: unknown,
  fieldName: string,
  expectedByteLength?: number,
): { ok: true; value: string } | { ok: false; message: string } {
  if (typeof raw !== "string") {
    return { ok: false, message: `Field '${fieldName}' must be a base64 string.` };
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || !BASE64_PATTERN.test(trimmed)) {
    return { ok: false, message: `Field '${fieldName}' must be valid base64.` };
  }
  const decoded = Buffer.from(trimmed, "base64");
  if (expectedByteLength !== undefined && decoded.length !== expectedByteLength) {
    return {
      ok: false,
      message: `Field '${fieldName}' must decode to exactly ${expectedByteLength} bytes.`,
    };
  }
  return { ok: true, value: trimmed };
}

async function serveStaticAsset(
  webDir: string,
  pathname: string,
  method: string,
  res: ServerResponse,
): Promise<void> {
  const safePath = pathname === "/" ? "/index.html" : pathname;
  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(safePath);
  } catch {
    sendJson(res, 400, { error: "Bad Request" });
    return;
  }

  const candidate = path.resolve(webDir, `.${decodedPath}`);
  if (!candidate.startsWith(webDir + path.sep) && candidate !== webDir) {
    sendJson(res, 403, { error: "Forbidden" });
    return;
  }

  try {
    const info = await stat(candidate);
    if (!info.isFile()) {
      sendJson(res, 404, { error: "Not Found" });
      return;
    }

    const ext = path.extname(candidate).toLowerCase();
    const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
    res.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": info.size,
      "Cache-Control": ext === ".html" ? "no-cache" : "public, max-age=300",
    });

    if (method === "HEAD") {
      res.end();
      return;
    }

    const content = await readFile(candidate);
    res.end(content);
  } catch {
    sendJson(res, 404, { error: "Not Found" });
  }
}

function sendJson(res: ServerResponse, statusCode: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}
