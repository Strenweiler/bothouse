import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { request } from "node:http";
import { connect } from "node:net";
import { test } from "node:test";
import WebSocket from "ws";
import { connectHost, newIdentity } from "../src/host.mjs";
import { createRelay } from "../src/server.mjs";

const vector = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url)));
const { encryptionKey } = vector.registration;
const sampleRecord = vector.response[0].record;
const sampleId = "0".repeat(64);

async function start(t, options) {
  const relay = createRelay(options);
  t.after(() => relay.close());
  relay.server.listen(0, "127.0.0.1");
  await once(relay.server, "listening");
  const origin = `http://127.0.0.1:${relay.server.address().port}`;
  return { relay, origin, endpoint: origin.replace("http:", "ws:") + "/v1/host" };
}

async function frame(ws) {
  const [raw] = await once(ws, "message");
  return JSON.parse(raw.toString());
}

async function registerDesktop(t, endpoint) {
  const ws = new WebSocket(endpoint);
  t.after(() => { if (ws.readyState < WebSocket.CLOSING) ws.terminate(); });
  const { challenge } = await frame(ws);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const identityKey = publicKey.export({ format: "jwk" }).x;
  const signed = (...fields) => sign(null, Buffer.from(fields.join("\n")), privateKey).toString("base64url");
  const reply = frame(ws);
  ws.send(JSON.stringify({
    type: "register",
    v: 1,
    identityKey,
    encryptionKey,
    keySignature: signed("bothouse-tunnel-v1/key", encryptionKey),
    challengeSignature: signed("bothouse-tunnel-v1/register", challenge, identityKey, encryptionKey),
  }));
  const ready = await reply;
  assert.equal(ready.type, "ready");
  return { ws, hostId: ready.hostId };
}

async function upgradeStatus(t, endpoint, options) {
  const ws = new WebSocket(endpoint, options);
  ws.on("error", () => {});
  t.after(() => { if (ws.readyState < WebSocket.CLOSING) ws.terminate(); });
  const [, res] = await once(ws, "unexpected-response");
  const raw = Buffer.concat(await res.toArray()).toString();
  return {
    status: res.statusCode,
    retryAfter: res.headers["retry-after"],
    body: raw ? JSON.parse(raw) : undefined,
  };
}

function sendChunked(url, headers, chunks) {
  return new Promise((resolve, reject) => {
    const req = request(url, { method: "POST", headers });
    // The server closes the socket early on 413, which may reset the client write stream.
    req.on("error", () => {});
    req.on("response", async (res) => {
      try {
        const raw = Buffer.concat(await res.toArray()).toString();
        resolve({ status: res.statusCode, body: raw ? JSON.parse(raw) : undefined });
      } catch (err) {
        reject(err);
      }
    });
    for (const chunk of chunks) req.write(chunk);
    req.end();
  });
}

async function syncSocket(ws) {
  const pong = once(ws, "pong");
  ws.ping();
  await pong;
}

// Guards against a single IP flooding HTTP routes within the 1-minute window and verifies window reset.
test("per-IP HTTP rate limit rejects over-limit requests and resets after 60s", { timeout: 4000 }, async (t) => {
  let now = 1_700_000_000_000;
  t.mock.method(Date, "now", () => now);

  const desktop = await start(t, { desktop: true, httpPerMinute: 2 });
  assert.equal((await fetch(`${desktop.origin}/h/${sampleId}/key`)).status, 503);
  assert.equal((await fetch(`${desktop.origin}/h/${sampleId}/key`)).status, 503);
  const limited = await fetch(`${desktop.origin}/h/${sampleId}/key`);
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get("retry-after"), "60");
  assert.deepEqual(await limited.json(), { code: "rate_limited" });

  now += 30_000;
  const stillLimited = await fetch(`${desktop.origin}/h/${sampleId}/key`);
  assert.equal(stillLimited.status, 429);
  assert.equal(stillLimited.headers.get("retry-after"), "30");

  now += 30_000;
  assert.equal((await fetch(`${desktop.origin}/h/${sampleId}/key`)).status, 503);

  const legacy = await start(t, { desktop: false, httpPerMinute: 2 });
  assert.equal((await fetch(`${legacy.origin}/h/${sampleId}/key`)).status, 503);
  assert.equal((await fetch(`${legacy.origin}/h/${sampleId}/key`)).status, 503);
  const legacyLimited = await fetch(`${legacy.origin}/h/${sampleId}/key`);
  assert.equal(legacyLimited.status, 429);
  assert.deepEqual(await legacyLimited.json(), { error: "RATE_LIMITED" });

  now += 60_000;
  assert.equal((await fetch(`${legacy.origin}/h/${sampleId}/key`)).status, 503);
});

// Guards against callers spoofing X-Forwarded-For to bypass per-IP HTTP rate limiting.
test("untrusted X-Forwarded-For cannot bypass HTTP rate limits", { timeout: 4000 }, async (t) => {
  const desktop = await start(t, { desktop: true, httpPerMinute: 1 });
  assert.equal((await fetch(`${desktop.origin}/h/${sampleId}/key`, { headers: { "x-forwarded-for": "198.51.100.1" } })).status, 503);
  const dSpoof = await fetch(`${desktop.origin}/h/${sampleId}/key`, { headers: { "x-forwarded-for": "198.51.100.2" } });
  assert.equal(dSpoof.status, 429);
  assert.deepEqual(await dSpoof.json(), { code: "rate_limited" });

  const legacy = await start(t, { desktop: false, httpPerMinute: 1, trustProxy: false });
  assert.equal((await fetch(`${legacy.origin}/h/${sampleId}/key`, { headers: { "x-forwarded-for": "198.51.100.1" } })).status, 503);
  const lSpoof = await fetch(`${legacy.origin}/h/${sampleId}/key`, { headers: { "x-forwarded-for": "198.51.100.2" } });
  assert.equal(lSpoof.status, 429);
  assert.deepEqual(await lSpoof.json(), { error: "RATE_LIMITED" });
});

// Guards against WebSocket handshake storms and browser-origin cross-site upgrade attempts.
test("excessive WebSocket handshakes and Origin headers are rejected and reset after 60s", { timeout: 4000 }, async (t) => {
  let now = 1_700_000_000_000;
  t.mock.method(Date, "now", () => now);

  const desktop = await start(t, { desktop: true, upgradesPerMinute: 2 });
  const originReject = await upgradeStatus(t, desktop.endpoint, { headers: { Origin: "https://evil.example" } });
  assert.equal(originReject.status, 403);
  assert.deepEqual(originReject.body, { code: "origin_forbidden" });

  for (let i = 0; i < 2; i++) {
    const ws = new WebSocket(desktop.endpoint);
    t.after(() => { if (ws.readyState < WebSocket.CLOSING) ws.terminate(); });
    assert.equal((await frame(ws)).type, "challenge");
  }
  const blocked = await upgradeStatus(t, desktop.endpoint);
  assert.equal(blocked.status, 429);
  assert.equal(blocked.retryAfter, "60");
  assert.deepEqual(blocked.body, { code: "rate_limited" });

  now += 60_000;
  const recovered = new WebSocket(desktop.endpoint);
  t.after(() => { if (recovered.readyState < WebSocket.CLOSING) recovered.terminate(); });
  assert.equal((await frame(recovered)).type, "challenge");

  const legacy = await start(t, { desktop: false, upgradesPerMinute: 1 });
  const lFirst = new WebSocket(legacy.endpoint);
  t.after(() => { if (lFirst.readyState < WebSocket.CLOSING) lFirst.terminate(); });
  assert.equal((await frame(lFirst)).type, "challenge");
  assert.equal((await upgradeStatus(t, legacy.endpoint)).status, 403);

  now += 60_000;
  const lRecovered = new WebSocket(legacy.endpoint);
  t.after(() => { if (lRecovered.readyState < WebSocket.CLOSING) lRecovered.terminate(); });
  assert.equal((await frame(lRecovered)).type, "challenge");
});

// Guards against malformed or uppercase hostIds matching host routes or leaking lookup state.
test("malformed hostIds return 404 across routes", { timeout: 4000 }, async (t) => {
  const badIds = ["not-hex", "a".repeat(63), "a".repeat(65), "A".repeat(64), "..%2F..%2Fetc"];

  const desktop = await start(t, { desktop: true, forward: true });
  for (const id of badIds) {
    const keyRes = await fetch(`${desktop.origin}/h/${id}/key`);
    assert.equal(keyRes.status, 404, `desktop key ${id}`);
    assert.deepEqual(await keyRes.json(), { code: "not_found" });
    const postRes = await fetch(`${desktop.origin}/h/${id}/t`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    assert.equal(postRes.status, 404, `desktop tunnel ${id}`);
    assert.deepEqual(await postRes.json(), { code: "not_found" });
  }

  const legacy = await start(t, { desktop: false, forward: true });
  for (const id of badIds) {
    const keyRes = await fetch(`${legacy.origin}/h/${id}/key`);
    assert.equal(keyRes.status, 404, `legacy key ${id}`);
    assert.deepEqual(await keyRes.json(), { error: "NOT_FOUND" });
    const postRes = await fetch(`${legacy.origin}/h/${id}/t`, { method: "POST", body: "x" });
    assert.equal(postRes.status, 404, `legacy tunnel ${id}`);
    assert.deepEqual(await postRes.json(), { error: "NOT_FOUND" });
    const signalRes = await fetch(`${legacy.origin}/h/${id}/signal`, { method: "POST", body: "x" });
    assert.equal(signalRes.status, 404, `legacy signal ${id}`);
    assert.deepEqual(await signalRes.json(), { error: "NOT_FOUND" });
  }
});

// Guards against oversized bodies (declared or chunked) reaching the host or exhausting relay memory.
test("oversized request bodies are rejected with 413 without forwarding to the host", { timeout: 5000 }, async (t) => {
  const desktop = await start(t, { desktop: true, forward: true, maxBody: 64 });
  const dHost = await registerDesktop(t, desktop.endpoint);
  let dForwarded = 0;
  dHost.ws.on("message", (raw) => {
    if (JSON.parse(raw.toString()).type === "request") dForwarded++;
  });

  const dDeclared = await fetch(`${desktop.origin}/h/${dHost.hostId}/t`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: Buffer.alloc(65),
  });
  assert.equal(dDeclared.status, 413);
  assert.deepEqual(await dDeclared.json(), { code: "request_too_large" });

  const dChunked = await sendChunked(
    `${desktop.origin}/h/${dHost.hostId}/t`,
    { "content-type": "application/json" },
    [Buffer.alloc(40), Buffer.alloc(30)],
  );
  assert.equal(dChunked.status, 413);
  assert.deepEqual(dChunked.body, { code: "request_too_large" });
  await syncSocket(dHost.ws);
  assert.equal(dForwarded, 0);

  // Keep maxBody above the ~250-byte Ed25519 authenticate frame since legacy maxPayload is 2 * maxBody.
  const legacy = await start(t, { desktop: false, forward: true, maxBody: 512, signalMaxBody: 32 });
  let lForwarded = 0;
  const lHost = connectHost(legacy.origin, { handle: () => { lForwarded++; return "ok"; } });
  t.after(() => lHost.close());
  const lHostId = await lHost.ready;
  lHost.ws.on("message", (raw) => {
    const m = JSON.parse(raw.toString());
    if (m.type === "request" || m.type === "signal") lForwarded++;
  });

  for (const [path, limit] of [[`/h/${lHostId}/t`, 512], [`/h/${lHostId}/signal`, 32]]) {
    const declared = await fetch(`${legacy.origin}${path}`, { method: "POST", body: Buffer.alloc(limit + 1) });
    assert.equal(declared.status, 413);
    assert.deepEqual(await declared.json(), { error: "TOO_LARGE" });
    const chunked = await sendChunked(`${legacy.origin}${path}`, {}, [Buffer.alloc(limit - 10), Buffer.alloc(15)]);
    assert.equal(chunked.status, 413);
    assert.deepEqual(chunked.body, { error: "TOO_LARGE" });
  }
  await syncSocket(lHost.ws);
  assert.equal(lForwarded, 0);
});

// Guards against slow HTTP clients blocking normal requests and confirms slowloris timeouts are configured.
test("slow partial HTTP connections do not block healthy requests", { timeout: 4000 }, async (t) => {
  const { relay, origin } = await start(t, { desktop: true });
  assert.equal(relay.server.headersTimeout, 15000);
  assert.equal(relay.server.requestTimeout, 30000);

  const port = relay.server.address().port;
  const openSlow = (payload) => new Promise((resolve) => {
    const sock = connect(port, "127.0.0.1", () => {
      sock.write(payload);
      resolve(sock);
    });
    sock.on("error", () => {});
    t.after(() => sock.destroy());
  });
  await openSlow("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n");
  await openSlow(`POST /h/${sampleId}/t HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{`);

  const health = await fetch(`${origin}/healthz`);
  assert.equal(health.status, 200);
});

// Guards against stalled unauthenticated sockets and unresponsive hosts leaking connections or slots.
test("slow unauthenticated WebSockets and stalled host replies time out cleanly", { timeout: 5000 }, async (t) => {
  const desktop = await start(t, { desktop: true, forward: true, authTimeoutMs: 100, firstRecordTimeoutMs: 120, maxPerHost: 1 });
  const dStall = new WebSocket(desktop.endpoint);
  t.after(() => { if (dStall.readyState < WebSocket.CLOSING) dStall.terminate(); });
  assert.equal((await frame(dStall)).type, "challenge");
  const dReject = frame(dStall);
  const dClosed = once(dStall, "close");
  assert.deepEqual(await dReject, { type: "reject", code: "registration_timeout" });
  assert.equal((await dClosed)[0], 1008);
  assert.equal(desktop.relay.hosts.size, 0);

  const dHost = await registerDesktop(t, desktop.endpoint);
  const firstReq = frame(dHost.ws);
  const visitor = fetch(`${desktop.origin}/h/${dHost.hostId}/t`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  const { id } = await firstReq;
  const cancel = frame(dHost.ws);
  const timedOut = await visitor;
  assert.equal(timedOut.status, 504);
  assert.deepEqual(await timedOut.json(), { code: "host_timeout" });
  assert.deepEqual(await cancel, { type: "cancel", id });

  // Slot is released so a subsequent request under maxPerHost: 1 succeeds.
  const nextReq = frame(dHost.ws);
  const followUp = fetch(`${desktop.origin}/h/${dHost.hostId}/t`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  const nextId = (await nextReq).id;
  dHost.ws.send(JSON.stringify({ type: "chunk", id: nextId, record: sampleRecord }));
  dHost.ws.send(JSON.stringify({ type: "done", id: nextId }));
  assert.equal((await followUp).status, 200);

  const legacy = await start(t, { desktop: false, forward: true, authTimeoutMs: 100, requestTimeoutMs: 120 });
  const lStall = new WebSocket(legacy.endpoint);
  t.after(() => { if (lStall.readyState < WebSocket.CLOSING) lStall.terminate(); });
  assert.equal((await frame(lStall)).type, "challenge");
  assert.equal((await once(lStall, "close"))[0], 1008);

  const lHost = connectHost(legacy.origin, { identity: newIdentity(), handle: () => new Promise(() => {}) });
  t.after(() => lHost.close());
  const lHostId = await lHost.ready;
  const lEvents = [];
  lHost.ws.on("message", (raw) => lEvents.push(JSON.parse(raw.toString())));
  const lRes = await fetch(`${legacy.origin}/h/${lHostId}/t`, { method: "POST", body: "hi" });
  assert.equal(lRes.status, 504);
  assert.deepEqual(await lRes.json(), { error: "RELAY_TIMEOUT" });
  assert.ok(lEvents.some((m) => m.type === "cancel"));
});

// Guards against a host pushing more response data than the relay's pending buffer limit allows.
test("response exceeding maxPendingResponseBytes cancels the stream", { timeout: 4000 }, async (t) => {
  const desktop = await start(t, { desktop: true, forward: true, maxPendingResponseBytes: 10 });
  const { ws, hostId } = await registerDesktop(t, desktop.endpoint);
  const incoming = frame(ws);
  const visitor = fetch(`${desktop.origin}/h/${hostId}/t`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  const { id } = await incoming;
  const cancel = frame(ws);
  ws.send(JSON.stringify({ type: "chunk", id, record: sampleRecord }));
  assert.deepEqual(await cancel, { type: "cancel", id });
  const res = await visitor;
  assert.equal(res.status, 502);
  assert.deepEqual(await res.json(), { code: "host_error" });
});

// Guards against unknown, cross-host, or late duplicate response frames corrupting active streams or disconnecting hosts.
test("host replies for unknown, cross-host, or finished request ids are ignored", { timeout: 5000 }, async (t) => {
  const desktop = await start(t, { desktop: true, forward: true });
  const hostA = await registerDesktop(t, desktop.endpoint);
  const hostB = await registerDesktop(t, desktop.endpoint);

  for (const frameObj of [
    { type: "chunk", id: "nonexistent-request-id", record: sampleRecord },
    { type: "done", id: "nonexistent-request-id" },
    { type: "abort", id: "nonexistent-request-id", code: "host_error" },
  ]) hostA.ws.send(JSON.stringify(frameObj));

  const incomingA = frame(hostA.ws);
  const visitorA = fetch(`${desktop.origin}/h/${hostA.hostId}/t`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  const { id } = await incomingA;

  for (const frameObj of [
    { type: "chunk", id, record: sampleRecord },
    { type: "done", id },
    { type: "abort", id, code: "host_error" },
  ]) hostB.ws.send(JSON.stringify(frameObj));
  await syncSocket(hostA.ws);
  await syncSocket(hostB.ws);

  hostA.ws.send(JSON.stringify({ type: "chunk", id, record: sampleRecord }));
  hostA.ws.send(JSON.stringify({ type: "done", id }));
  const resA = await visitorA;
  assert.equal(resA.status, 200);
  assert.equal(await resA.text(), JSON.stringify(sampleRecord) + "\n");
  assert.equal(hostA.ws.readyState, WebSocket.OPEN);
  assert.equal(hostB.ws.readyState, WebSocket.OPEN);

  // Late duplicate chunk for the already-finished id must be dropped safely.
  hostA.ws.send(JSON.stringify({ type: "chunk", id, record: { ...sampleRecord, seq: 1 } }));
  await syncSocket(hostA.ws);
  const nextReq = frame(hostA.ws);
  const followUp = fetch(`${desktop.origin}/h/${hostA.hostId}/t`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  const nextId = (await nextReq).id;
  hostA.ws.send(JSON.stringify({ type: "chunk", id: nextId, record: sampleRecord }));
  hostA.ws.send(JSON.stringify({ type: "done", id: nextId }));
  assert.equal((await followUp).status, 200);

  const legacy = await start(t, { desktop: false, forward: true });
  const legacyA = connectHost(legacy.origin, { identity: newIdentity(), handle: () => "from-a" });
  const legacyB = connectHost(legacy.origin, { identity: newIdentity(), handle: () => "from-b" });
  t.after(() => { legacyA.close(); legacyB.close(); });
  const legacyAId = await legacyA.ready;
  await legacyB.ready;

  for (const frameObj of [
    { type: "head", id: "unknown-id", status: 200 },
    { type: "chunk", id: "unknown-id", data: Buffer.from("x").toString("base64") },
    { type: "end", id: "unknown-id" },
    { type: "error", id: "unknown-id" },
  ]) legacyA.ws.send(JSON.stringify(frameObj));

  const legacyReq = new Promise((resolve) => {
    legacyA.ws.on("message", (raw) => {
      const m = JSON.parse(raw.toString());
      if (m.type === "request") resolve(m.id);
    });
  });
  const legacyVisitor = fetch(`${legacy.origin}/h/${legacyAId}/t`, { method: "POST", body: "hello" });
  const lId = await legacyReq;
  for (const frameObj of [
    { type: "head", id: lId, status: 500 },
    { type: "end", id: lId },
    { type: "error", id: lId },
  ]) legacyB.ws.send(JSON.stringify(frameObj));
  await syncSocket(legacyB.ws);

  const lRes = await legacyVisitor;
  assert.equal(lRes.status, 200);
  assert.equal(await lRes.text(), "from-a");
  assert.equal(legacyA.ws.readyState, WebSocket.OPEN);
  assert.equal(legacyB.ws.readyState, WebSocket.OPEN);
});
