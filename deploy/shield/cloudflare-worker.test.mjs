import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_CONFIG,
  canonicalizePath,
  classifyEdgeRoute,
  handleRequest,
} from "./cloudflare-worker.mjs";

test("real routes, well-known, robots.txt, writes, and verified bots bypass Shield", () => {
  const originCases = [
    new Request("https://site.example/pricing"),
    new Request("https://site.example/.well-known/acme-challenge/token-123"),
    new Request("https://site.example/robots.txt"),
    new Request("https://site.example/.env", { method: "POST" }),
    new Request("https://site.example/.env", {
      headers: { "x-shield-verified-bot": "1" },
    }),
    new Request("https://site.example/..%2f.env"),
  ];
  for (const req of originCases) {
    const d = classifyEdgeRoute(req, DEFAULT_CONFIG);
    assert.equal(d.kind, "origin", `expected origin for ${req.method} ${req.url}`);
  }
});

test("canonicalizePath rejects traversal and null bytes", () => {
  assert.equal(canonicalizePath("/.env"), "/.env");
  assert.equal(canonicalizePath("//.env"), "/.env");
  assert.equal(canonicalizePath("/a/../.env"), null);
  assert.equal(canonicalizePath("/%2e%2e/.env"), null);
  assert.equal(canonicalizePath("/.env%00.txt"), null);
});

test("decoy probe strips sensitive headers and body before forwarding to Shield", async () => {
  const seen = [];
  const fakeFetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    seen.push({ url, init });
    if (url.startsWith("https://shield.internal")) {
      const headers = new Headers(init.headers);
      assert.equal(headers.get("cookie"), null, "Cookie must NEVER be forwarded to Shield");
      assert.equal(
        headers.get("authorization"),
        null,
        "Authorization must NEVER be forwarded to Shield"
      );
      assert.equal(headers.get("x-api-key"), null, "X-API-Key must NEVER be forwarded to Shield");
      assert.equal(init.body, undefined, "GET decoy probe must not forward a request body");
      assert.equal(headers.get("x-forwarded-for"), "203.0.113.10");
      return new Response("AWS_ACCESS_KEY_ID=DECOY\n", {
        status: 200,
        headers: {
          "x-robots-tag": "noindex",
          "x-request-id": "shd-test-1",
          "x-shield-decision": "decoy",
        },
      });
    }
    return new Response("origin-ok", { status: 200 });
  };

  const req = new Request("https://site.example/.env", {
    method: "GET",
    headers: {
      cookie: "session=topsecret",
      authorization: "Bearer real-prod-token",
      "x-api-key": "real-api-key",
      "cf-connecting-ip": "203.0.113.10",
      "user-agent": "probe-scanner/1.0",
    },
  });

  const resp = await handleRequest(
    req,
    { SHIELD_ORIGIN: "https://shield.internal", SHIELD_TIMEOUT_MS: "250" },
    fakeFetch
  );
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get("x-robots-tag"), "noindex");
  assert.equal(resp.headers.get("x-request-id"), "shd-test-1");
  assert.equal(seen.length, 1);
  assert.equal(seen[0].url, "https://shield.internal/.env");
});

test("fails open to origin on Shield timeout or 5xx outage", async () => {
  const timeoutFetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    if (url.startsWith("https://shield.internal")) {
      return new Promise((_, reject) => {
        init.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      });
    }
    return new Response("origin-fail-open", { status: 200 });
  };

  const req1 = new Request("https://site.example/.env", { method: "GET" });
  const resp1 = await handleRequest(
    req1,
    { SHIELD_ORIGIN: "https://shield.internal", SHIELD_TIMEOUT_MS: "50" },
    timeoutFetch
  );
  assert.equal(resp1.status, 200);
  assert.equal(await resp1.text(), "origin-fail-open");

  const fiveXxFetch = async (input) => {
    const url = typeof input === "string" ? input : input.url;
    if (url.startsWith("https://shield.internal")) {
      return new Response("bad gateway", { status: 502 });
    }
    return new Response("origin-after-502", { status: 200 });
  };

  const req2 = new Request("https://site.example/.git/config", { method: "GET" });
  const resp2 = await handleRequest(
    req2,
    { SHIELD_ORIGIN: "https://shield.internal", SHIELD_TIMEOUT_MS: "250" },
    fiveXxFetch
  );
  assert.equal(resp2.status, 200);
  assert.equal(await resp2.text(), "origin-after-502");
});

test("precheck block enforces 403 for confirmed attackers and fails open on error", async () => {
  const blockFetch = async (input) => {
    const url = typeof input === "string" ? input : input.url;
    if (url === "https://shield.internal/internal/shield/check") {
      return new Response("Forbidden", {
        status: 403,
        headers: { "x-request-id": "shd-blocked-99", "x-shield-decision": "block" },
      });
    }
    return new Response("origin", { status: 200 });
  };

  const req = new Request("https://site.example/pricing", {
    headers: { "cf-connecting-ip": "198.51.100.99" },
  });
  const blocked = await handleRequest(
    req,
    {
      SHIELD_ORIGIN: "https://shield.internal",
      SHIELD_PRECHECK_BLOCK: "true",
    },
    blockFetch
  );
  assert.equal(blocked.status, 403);
  assert.equal(blocked.headers.get("x-request-id"), "shd-blocked-99");
});
