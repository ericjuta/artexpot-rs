import test from "node:test";
import assert from "node:assert/strict";
import {
  computeEdgeSignature,
  generateNonce,
  handleRequest,
} from "./cloudflare-worker.mjs";

test("Web Crypto HMAC-SHA256 matches Rust artexpot-shield golden vector exactly", async () => {
  const sig = await computeEdgeSignature(
    "edge-parity-secret-v2",
    "1764547200",
    "deadbeef01020304",
    "GET",
    "/.env",
    "203.0.113.42",
    false
  );
  assert.equal(
    sig,
    "sha256=d11d7f67c87d6b39abe0091b327e05aa98c73a6c23cfc507285fd02aa5c376f7"
  );
});

test("generateNonce produces unique 32-char lowercase hex nonces", () => {
  const seen = new Set();
  for (let i = 0; i < 64; i += 1) {
    const n = generateNonce();
    assert.match(n, /^[0-9a-f]{32}$/);
    assert.equal(seen.has(n), false);
    seen.add(n);
  }
});

test("decoy subrequests sign with Web Crypto HMAC, use unique nonces, and strip sensitive headers", async () => {
  const captured = [];
  const mockFetch = async (url, init) => {
    captured.push({ url, init });
    return new Response("Not Found\n", {
      status: 404,
      headers: { "x-robots-tag": "noindex, nofollow" },
    });
  };

  const env = {
    SHIELD_ORIGIN: "https://shield.internal",
    SHIELD_EDGE_SECRET: "edge-parity-secret-v2",
  };

  for (let i = 0; i < 2; i += 1) {
    const req = new Request("https://example.com/.env", {
      method: "GET",
      headers: {
        "cf-connecting-ip": "203.0.113.42",
        cookie: "session=topsecret",
        authorization: "Bearer real-user-jwt",
        "proxy-authorization": "Basic abc",
        "x-api-key": "sk_live_secret",
        "x-auth-token": "tok_secret",
        "x-shield-verified-bot": "1",
        "user-agent": "scanner/1.0",
      },
    });
    const resp = await handleRequest(req, env, mockFetch);
    assert.equal(resp.status, 404);
  }

  assert.equal(captured.length, 2);
  const nonces = new Set();
  for (const call of captured) {
    assert.equal(call.url, "https://shield.internal/.env");
    const h = call.init.headers;
    assert.equal(h.get("cookie"), null);
    assert.equal(h.get("authorization"), null);
    assert.equal(h.get("proxy-authorization"), null);
    assert.equal(h.get("x-api-key"), null);
    assert.equal(h.get("x-auth-token"), null);
    assert.equal(h.get("x-shield-verified-bot"), null);
    assert.equal(h.get("x-forwarded-for"), "203.0.113.42");

    const ts = h.get("x-shield-edge-ts");
    const nonce = h.get("x-shield-nonce");
    const sig = h.get("x-shield-edge-sig");
    assert.ok(ts && /^\d+$/.test(ts));
    assert.ok(nonce && /^[0-9a-f]{32}$/.test(nonce));
    nonces.add(nonce);

    const expected = await computeEdgeSignature(
      "edge-parity-secret-v2",
      ts,
      nonce,
      "GET",
      "/.env",
      "203.0.113.42",
      false
    );
    assert.equal(sig, expected);
  }
  assert.equal(nonces.size, 2);
});

test("precheckBlock signs /internal/shield/check and fails open on 401 while decoy degrades 5xx to 404", async () => {
  const calls = [];
  const mockFetch = async (urlOrReq, init) => {
    if (typeof urlOrReq === "string" && urlOrReq.endsWith("/internal/shield/check")) {
      calls.push({ kind: "check", url: urlOrReq, headers: init.headers });
      // Simulate edge-auth 401 -> must fail open to origin, never misclassify as 403!
      return new Response("Unauthorized\n", { status: 401 });
    }
    if (typeof urlOrReq === "string" && urlOrReq.endsWith("/.env")) {
      calls.push({ kind: "decoy", url: urlOrReq, headers: init.headers });
      return new Response("Bad Gateway", { status: 502 });
    }
    calls.push({ kind: "origin", url: urlOrReq.url });
    return new Response("origin-ok", { status: 200 });
  };

  const env = {
    SHIELD_ORIGIN: "https://shield.internal",
    SHIELD_EDGE_SECRET: "edge-parity-secret-v2",
    SHIELD_PRECHECK_BLOCK: "true",
  };

  const realResp = await handleRequest(
    new Request("https://example.com/", {
      headers: { "cf-connecting-ip": "198.51.100.7" },
    }),
    env,
    mockFetch
  );
  assert.equal(realResp.status, 200);
  assert.equal(await realResp.text(), "origin-ok");
  assert.equal(calls[0].kind, "check");
  assert.ok(calls[0].headers.get("x-shield-edge-sig")?.startsWith("sha256="));
  assert.equal(calls[1].kind, "origin");

  const decoyResp = await handleRequest(
    new Request("https://example.com/.env", {
      headers: { "cf-connecting-ip": "198.51.100.7" },
    }),
    env,
    mockFetch
  );
  assert.equal(decoyResp.status, 404);
  assert.equal(decoyResp.headers.get("x-robots-tag"), "noindex, nofollow");
  assert.equal(decoyResp.headers.get("x-shield-decision"), "degrade-404");
});
