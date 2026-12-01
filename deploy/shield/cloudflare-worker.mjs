/**
 * artexpot-shield Cloudflare Worker edge adapter (Web APIs only).
 *
 * Security invariants enforced at the edge:
 * 1. Real routes, /.well-known/*, /robots.txt, verified bots, and non-beacon
 *    write methods ALWAYS pass straight through to origin untouched.
 * 2. Decoy/check subrequests to SHIELD_ORIGIN NEVER forward Cookie,
 *    Authorization, Proxy-Authorization, X-API-Key, or request bodies (except
 *    small JSON telemetry on the exact beacon path).
 * 3. Short timeout (default 250ms): real/origin routes (including precheckBlock)
 *    ALWAYS FAIL OPEN to origin, while decoy/sensor/beacon routes degrade to a
 *    plain 404 Not Found (`X-Robots-Tag: noindex, nofollow`) so DoSing Shield
 *    can NEVER force `/.env` through to origin.
 * 4. Keep `workers_dev = false` in wrangler.toml (never expose a public
 *    unrouted *.workers.dev endpoint).
 */

export const DEFAULT_CONFIG = Object.freeze({
  probeMode: "exact",
  probePaths: [
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.git/config",
    "/.aws/credentials",
    "/backup.sql",
    "/wp-config.php",
    "/phpinfo.php",
  ],
  journeyPrefix: "/__shield/j/",
  sensorPath: "/__shield/watch.js",
  sensorMapPath: "/__shield/watch.js.map",
  beaconPath: "/__shield/beacon",
  timeoutMs: 250,
  precheckBlock: false,
});

const STRIPPED_HEADERS = new Set([
  "cookie",
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
  "host",
  "content-length",
]);

/**
 * Canonicalize a URL pathname safely; returns null on traversal or invalid escapes.
 */
export function canonicalizePath(rawPathname) {
  if (typeof rawPathname !== "string" || !rawPathname.startsWith("/")) {
    return null;
  }
  if (rawPathname.includes("\\") || rawPathname.includes("\0")) {
    return null;
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    return null;
  }
  if (decoded.includes("\\") || decoded.includes("\0")) {
    return null;
  }
  const parts = decoded.split("/");
  for (const seg of parts) {
    if (seg === "." || seg === "..") {
      return null;
    }
  }
  const collapsed = decoded.replace(/\/{2,}/g, "/");
  return collapsed || "/";
}

export function loadConfig(env) {
  const cfg = { ...DEFAULT_CONFIG };
  if (env && typeof env.SHIELD_ROUTES_JSON === "string" && env.SHIELD_ROUTES_JSON.trim()) {
    try {
      const parsed = JSON.parse(env.SHIELD_ROUTES_JSON);
      if (parsed && typeof parsed === "object") {
        if (parsed.probeMode === "exact" || parsed.probeMode === "path") {
          cfg.probeMode = parsed.probeMode;
        }
        if (Array.isArray(parsed.probePaths)) {
          cfg.probePaths = parsed.probePaths.filter(
            (p) => typeof p === "string" && p.startsWith("/")
          );
        }
        if (typeof parsed.journeyPrefix === "string" && parsed.journeyPrefix.startsWith("/")) {
          cfg.journeyPrefix = parsed.journeyPrefix.endsWith("/")
            ? parsed.journeyPrefix
            : `${parsed.journeyPrefix}/`;
        }
        if (typeof parsed.sensorPath === "string" && parsed.sensorPath.startsWith("/")) {
          cfg.sensorPath = parsed.sensorPath;
        }
        if (typeof parsed.sensorMapPath === "string" && parsed.sensorMapPath.startsWith("/")) {
          cfg.sensorMapPath = parsed.sensorMapPath;
        }
        if (typeof parsed.beaconPath === "string" && parsed.beaconPath.startsWith("/")) {
          cfg.beaconPath = parsed.beaconPath;
        }
      }
    } catch {
      // Fail-safe: keep DEFAULT_CONFIG on malformed SHIELD_ROUTES_JSON
    }
  }
  if (env && env.SHIELD_TIMEOUT_MS !== undefined) {
    const ms = Number(env.SHIELD_TIMEOUT_MS);
    if (Number.isFinite(ms) && ms >= 50 && ms <= 1000) {
      cfg.timeoutMs = ms;
    }
  }
  if (env && String(env.SHIELD_PRECHECK_BLOCK || "").toLowerCase() === "true") {
    cfg.precheckBlock = true;
  }
  return cfg;
}

export function isVerifiedBot(request) {
  // Trust ONLY Cloudflare runtime verified-bot metadata, never untrusted client headers or User-Agent.
  if (request.cf && typeof request.cf === "object") {
    if (request.cf.verifiedBotCategory || request.cf.botManagement?.verifiedBot === true) {
      return true;
    }
  }
  return false;
}

export function classifyEdgeRoute(request, cfg) {
  if (isVerifiedBot(request)) {
    return { kind: "origin", reason: "verified_bot" };
  }
  const url = new URL(request.url);
  const canonical = canonicalizePath(url.pathname);
  if (!canonical) {
    return { kind: "origin", reason: "invalid_or_traversal" };
  }
  if (
    canonical === "/.well-known" ||
    canonical.startsWith("/.well-known/") ||
    canonical === "/robots.txt"
  ) {
    return { kind: "origin", reason: "well_known" };
  }

  const method = request.method.toUpperCase();
  if (method === "POST" && canonical === cfg.beaconPath) {
    return { kind: "shield_beacon", canonical };
  }
  if (method !== "GET" && method !== "HEAD") {
    return { kind: "origin", reason: "write_method" };
  }
  if (canonical === cfg.sensorPath || canonical === cfg.sensorMapPath) {
    return { kind: "shield_sensor", canonical };
  }
  if (canonical.startsWith(cfg.journeyPrefix) && canonical.length > cfg.journeyPrefix.length) {
    return { kind: "shield_decoy", canonical };
  }
  for (const probe of cfg.probePaths) {
    if (cfg.probeMode === "exact") {
      if (canonical === probe) {
        return { kind: "shield_decoy", canonical };
      }
    } else if (canonical === probe || canonical.startsWith(`${probe}/`)) {
      return { kind: "shield_decoy", canonical };
    }
  }
  return { kind: "origin", reason: "public_route" };
}

function buildSanitizedHeaders(request, verifiedBot) {
  const out = new Headers();
  const clientIp =
    request.headers.get("cf-connecting-ip") ||
    request.headers.get("x-forwarded-for") ||
    "0.0.0.0";
  const normalizedIp = clientIp.split(",")[0].trim() || "0.0.0.0";
  out.set("x-forwarded-for", normalizedIp);

  const ua = request.headers.get("user-agent");
  if (ua) {
    out.set("user-agent", ua.slice(0, 512));
  }
  const accept = request.headers.get("accept");
  if (accept) {
    out.set("accept", accept.slice(0, 256));
  }
  if (verifiedBot) {
    out.set("x-shield-verified-bot", "1");
  }
  for (const [k] of out) {
    if (STRIPPED_HEADERS.has(k.toLowerCase())) {
      out.delete(k);
    }
  }
  return { headers: out, clientIp: normalizedIp };
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function generateNonce() {
  const buf = new Uint8Array(16);
  globalThis.crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

/**
 * Compute X-Shield-Edge-Sig ("sha256=<hex>") using Web Crypto HMAC-SHA256 over:
 * "{ts}.{nonce}.{method}.{path}.{client_ip}.{verified_bot_0_or_1}"
 */
export async function computeEdgeSignature(
  secret,
  ts,
  nonce,
  method,
  path,
  clientIp,
  verifiedBot
) {
  const encoder = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const payload = `${ts}.${nonce}.${method.toUpperCase()}.${path}.${clientIp}.${verifiedBot ? "1" : "0"}`;
  const sigBuf = await globalThis.crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  return `sha256=${bytesToHex(new Uint8Array(sigBuf))}`;
}

async function attachEdgeAuthHeaders(headers, env, method, path, clientIp, verifiedBot) {
  const secret = env && typeof env.SHIELD_EDGE_SECRET === "string" ? env.SHIELD_EDGE_SECRET.trim() : "";
  if (!secret) {
    return;
  }
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = generateNonce();
  const sig = await computeEdgeSignature(secret, ts, nonce, method, path, clientIp, verifiedBot);
  headers.set("x-shield-edge-ts", ts);
  headers.set("x-shield-nonce", nonce);
  headers.set("x-shield-edge-sig", sig);
}

async function fetchWithTimeout(fetchImpl, url, init, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function degradeDecoyNotFound() {
  return new Response("Not Found\n", {
    status: 404,
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "x-robots-tag": "noindex, nofollow",
      "x-shield-decision": "degrade-404",
    },
  });
}

export async function handleRequest(request, env = {}, fetchImpl = globalThis.fetch) {
  const shieldOrigin = env.SHIELD_ORIGIN ? String(env.SHIELD_ORIGIN).replace(/\/+$/, "") : "";
  if (!shieldOrigin) {
    return fetchImpl(request);
  }

  const cfg = loadConfig(env);
  const decision = classifyEdgeRoute(request, cfg);

  if (decision.kind === "origin") {
    // Optional fast fail-open precheck against /internal/shield/check for confirmed attackers
    if (cfg.precheckBlock && decision.reason === "public_route") {
      try {
        const { headers, clientIp } = buildSanitizedHeaders(request, false);
        await attachEdgeAuthHeaders(
          headers,
          env,
          "GET",
          "/internal/shield/check",
          clientIp,
          false
        );
        const checkResp = await fetchWithTimeout(
          fetchImpl,
          `${shieldOrigin}/internal/shield/check`,
          { method: "GET", headers },
          cfg.timeoutMs
        );
        if (checkResp.status === 403) {
          return checkResp;
        }
      } catch {
        // Fail open on timeout or network error
      }
    }
    return fetchImpl(request);
  }

  // Forward ONLY sanitized headers (no Cookie/Authorization/API keys) and bounded beacon body
  const method = request.method.toUpperCase();
  const { headers, clientIp } = buildSanitizedHeaders(request, false);
  await attachEdgeAuthHeaders(headers, env, method, decision.canonical, clientIp, false);
  const targetUrl = `${shieldOrigin}${decision.canonical}`;
  const init = {
    method,
    headers,
  };

  if (decision.kind === "shield_beacon") {
    headers.set("content-type", "application/json");
    try {
      const text = await request.text();
      init.body = text.slice(0, 4096);
    } catch {
      init.body = "{}";
    }
  }

  try {
    const shieldResp = await fetchWithTimeout(fetchImpl, targetUrl, init, cfg.timeoutMs);
    if (shieldResp.status >= 500) {
      // Degrade decoy/sensor/beacon 5xx to plain 404 (never forward /.env to origin)
      return degradeDecoyNotFound();
    }
    // If Shield decides pass-real (e.g. unexpected route mismatch), fall through to origin
    if (shieldResp.headers.get("x-shield-decision") === "pass-real") {
      return fetchImpl(request);
    }
    return shieldResp;
  } catch {
    // Degrade decoy/sensor/beacon timeout or network failure to plain 404
    return degradeDecoyNotFound();
  }
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env, globalThis.fetch);
  },
};
