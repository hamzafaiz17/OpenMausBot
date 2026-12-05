import { createHmac, createHash, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";

interface TokenPayload {
  email: string;
  iat: number;
  exp: number;
}

const DEFAULT_AUTH_EMAIL = "admin.pilot84@mauslocal.dev";
const DEFAULT_AUTH_PASSWORD = "Maus#94Kx!27Pq";
const DEFAULT_AUTH_SECRET = "MausBotSecretKey!2026!rock-solid-auth-gate-token-signing";
const TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60;

function getAuthEmail(): string {
  return process.env.APP_AUTH_EMAIL?.trim() || DEFAULT_AUTH_EMAIL;
}

function getAuthPassword(): string {
  return process.env.APP_AUTH_PASSWORD || DEFAULT_AUTH_PASSWORD;
}

function getAuthSecret(): string {
  return process.env.APP_AUTH_SECRET?.trim() || DEFAULT_AUTH_SECRET;
}

function safeCompare(a: string, b: string): boolean {
  const hashA = createHash("sha256").update(a).digest();
  const hashB = createHash("sha256").update(b).digest();
  return timingSafeEqual(hashA, hashB);
}

function base64UrlEncode(data: string | Buffer): string {
  return Buffer.from(data)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function base64UrlDecode(data: string): string {
  let normalized = data.replace(/-/g, "+").replace(/_/g, "/");
  while (normalized.length % 4) normalized += "=";
  return Buffer.from(normalized, "base64").toString("utf8");
}

export function createAuthToken(email: string): string {
  const header = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const now = Math.floor(Date.now() / 1000);
  const payload = base64UrlEncode(JSON.stringify({ email, iat: now, exp: now + TOKEN_TTL_SECONDS }));
  const signature = base64UrlEncode(
    createHmac("sha256", getAuthSecret()).update(`${header}.${payload}`).digest()
  );
  return `${header}.${payload}.${signature}`;
}

export function verifyAuthToken(token: string): { valid: true; email: string } | { valid: false } {
  if (!token || typeof token !== "string") return { valid: false };
  const parts = token.split(".");
  if (parts.length !== 3) return { valid: false };
  const [header, payload, signature] = parts;
  const expectedSig = base64UrlEncode(
    createHmac("sha256", getAuthSecret()).update(`${header}.${payload}`).digest()
  );
  const sigBuf = Buffer.from(signature);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !timingSafeEqual(sigBuf, expBuf)) {
    return { valid: false };
  }
  try {
    const parsed: TokenPayload = JSON.parse(base64UrlDecode(payload));
    const now = Math.floor(Date.now() / 1000);
    if (typeof parsed.exp === "number" && parsed.exp < now) return { valid: false };
    if (typeof parsed.email !== "string" || !parsed.email) return { valid: false };
    return { valid: true, email: parsed.email };
  } catch {
    return { valid: false };
  }
}

export function extractToken(req: IncomingMessage, url?: URL): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7).trim();
  }
  const cookies = req.headers.cookie;
  if (cookies) {
    const match = cookies.match(/(?:^|;\s*)omb_auth=([^;]+)/);
    if (match) return decodeURIComponent(match[1].trim());
  }
  if (url && url.searchParams.has("auth_token")) {
    return url.searchParams.get("auth_token");
  }
  return null;
}

export function checkAuth(req: IncomingMessage, url?: URL): { authenticated: true; email: string } | { authenticated: false } {
  const token = extractToken(req, url);
  if (!token) return { authenticated: false };
  const result = verifyAuthToken(token);
  if (result.valid) return { authenticated: true, email: result.email };
  return { authenticated: false };
}

export function applyCorsHeaders(req: IncomingMessage, res: ServerResponse): void {
  const origin = req.headers.origin;
  if (origin) {
    res.setHeader("access-control-allow-origin", origin);
    res.setHeader("access-control-allow-credentials", "true");
    res.setHeader("access-control-allow-methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
    res.setHeader("access-control-allow-headers", "content-type, authorization, x-requested-with, accept");
  }
}

export async function handleAuthRoutes(
  req: IncomingMessage,
  res: ServerResponse,
  path: string,
  method: string,
  readBody: (r: IncomingMessage) => Promise<unknown>
): Promise<boolean> {
  applyCorsHeaders(req, res);

  if (method === "OPTIONS") {
    res.writeHead(204).end();
    return true;
  }

  if (path === "/api/auth/login" && method === "POST") {
    const body = (await readBody(req)) as Record<string, unknown> | null;
    const email = typeof body?.email === "string" ? body.email.trim() : "";
    const password = typeof body?.password === "string" ? body.password : "";

    const expectedEmail = getAuthEmail();
    const expectedPassword = getAuthPassword();

    if (!email || !password || !safeCompare(email, expectedEmail) || !safeCompare(password, expectedPassword)) {
      res.writeHead(401, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify({ error: "Invalid email or password", authenticated: false }));
      return true;
    }

    const token = createAuthToken(email);
    const isSecure = req.headers["x-forwarded-proto"] === "https" || Boolean("encrypted" in req.socket && req.socket.encrypted);
    const cookieHeader = `omb_auth=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${TOKEN_TTL_SECONDS}${isSecure ? "; Secure" : ""}`;

    res.setHeader("set-cookie", cookieHeader);
    res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
    res.end(JSON.stringify({ authenticated: true, email, token }));
    return true;
  }

  if (path === "/api/auth/logout" && method === "POST") {
    const isSecure = req.headers["x-forwarded-proto"] === "https" || Boolean("encrypted" in req.socket && req.socket.encrypted);
    const cookieHeader = `omb_auth=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${isSecure ? "; Secure" : ""}`;
    res.setHeader("set-cookie", cookieHeader);
    res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
    res.end(JSON.stringify({ authenticated: false }));
    return true;
  }

  if (path === "/api/auth/me" && method === "GET") {
    const auth = checkAuth(req);
    if (auth.authenticated) {
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify({ authenticated: true, email: auth.email }));
    } else {
      res.writeHead(401, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify({ authenticated: false, error: "Unauthorized" }));
    }
    return true;
  }

  return false;
}

export function isExemptPath(path: string): boolean {
  if (
    path === "/api/auth/login" ||
    path === "/api/auth/logout" ||
    path === "/api/auth/me" ||
    path === "/api/health" ||
    path === "/health" ||
    path.startsWith("/api/internal/")
  ) {
    return true;
  }
  return !path.startsWith("/api/");
}
