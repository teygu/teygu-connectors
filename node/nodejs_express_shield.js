/**
 * TEYGU Shield: Level 2 Node.js 18+ / Express Critical Action Middleware
 *
 * Features (zero external npm packages; pure node:crypto + built-in single-chunk BLAKE3):
 * - HMAC-SHA256 (X-Teygu-Client-Mac) client request authentication.
 * - Local Ed25519 verification of the Shield signature and optional Detached Witness
 *   dual signature on the returned execution_permit, plus expires_at_unix, audience,
 *   intent_id/actor_id binding, shadow_only === false enforcement, and in-process
 *   single-use permit_id replay rejection.
 * - Strictly fail-closed by default (HTTP 403 on invalid decision/permit, HTTP 503 if
 *   the local sidecar is unreachable).
 *
 * PRODUCTION REQUIREMENT (Multi-Worker / Clustered Deployments):
 * This middleware handles cryptographic pre-verification and in-process replay rejection.
 * Across multiple worker processes, route the final payment, outbound HTTP call, or
 * signing action through teygu-enforcer (/enforcer/v1/http, /enforcer/v1/mcp, or
 * /enforcer/v1/sign) so atomic SQLite single-use consumption (verify_and_consume_once)
 * is enforced across the cluster.
 *
 * Usage:
 *   app.post("/api/withdraw", teyguShieldGuard({
 *     shieldUrl: "http://127.0.0.1:8910",
 *     clientHmacKeyHex: process.env.TEYGU_CLIENT_HMAC_KEY_HEX,
 *     expectedShieldPubkeyHex: process.env.TEYGU_SHIELD_PUBKEY_HEX,
 *     expectedWitnessPubkeyHex: process.env.TEYGU_WITNESS_PUBKEY_HEX,
 *     expectedAudience: "payout-service",
 *   }), handler);
 */

import { createHmac, createPublicKey, verify } from "node:crypto";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

// Spec-exact single-chunk BLAKE3 (supports inputs <= 1024 bytes, matching TEYGU permit/witness digests)
const B3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function b3G(s, a, b, c, d, mx, my) {
  s[a] = (s[a] + s[b] + mx) >>> 0;
  s[d] = rotr32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotr32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) >>> 0;
  s[d] = rotr32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotr32(s[b] ^ s[c], 7);
}

function b3Compress(cv, blockWords, blockLen, flags) {
  const s = new Uint32Array(16);
  for (let i = 0; i < 8; i++) s[i] = cv[i];
  s[8] = B3_IV[0];
  s[9] = B3_IV[1];
  s[10] = B3_IV[2];
  s[11] = B3_IV[3];
  s[12] = 0;
  s[13] = 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;
  const m = new Uint32Array(blockWords);
  const nextM = new Uint32Array(16);
  for (let round = 0; round < 7; round++) {
    b3G(s, 0, 4, 8, 12, m[0], m[1]);
    b3G(s, 1, 5, 9, 13, m[2], m[3]);
    b3G(s, 2, 6, 10, 14, m[4], m[5]);
    b3G(s, 3, 7, 11, 15, m[6], m[7]);
    b3G(s, 0, 5, 10, 15, m[8], m[9]);
    b3G(s, 1, 6, 11, 12, m[10], m[11]);
    b3G(s, 2, 7, 8, 13, m[12], m[13]);
    b3G(s, 3, 4, 9, 14, m[14], m[15]);
    if (round < 6) {
      for (let i = 0; i < 16; i++) nextM[i] = m[B3_PERM[i]];
      m.set(nextM);
    }
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i++) out[i] = (s[i] ^ s[i + 8]) >>> 0;
  return out;
}

export function blake3SingleChunk(inputBuf) {
  const buf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  if (buf.length > 1024) {
    throw new RangeError("blake3SingleChunk supports inputs up to 1024 bytes");
  }
  let cv = new Uint32Array(B3_IV);
  const totalBlocks = Math.max(1, Math.ceil(buf.length / 64));
  for (let b = 0; b < totalBlocks; b++) {
    const start = b * 64;
    const slice = buf.subarray(start, Math.min(buf.length, start + 64));
    const padded = Buffer.alloc(64);
    slice.copy(padded);
    const words = new Uint32Array(16);
    for (let i = 0; i < 16; i++) words[i] = padded.readUInt32LE(i * 4);
    let flags = 0;
    if (b === 0) flags |= 1; // CHUNK_START
    if (b === totalBlocks - 1) flags |= 2 | 8; // CHUNK_END | ROOT
    cv = b3Compress(cv, words, slice.length, flags);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) out.writeUInt32LE(cv[i], i * 4);
  return out;
}

function u64Le(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
}

function lenPrefixed(str) {
  const raw = Buffer.from(String(str), "utf8");
  return Buffer.concat([u64Le(raw.length), raw]);
}

function normId(str) {
  return String(str).trim().toLowerCase();
}

function ed25519KeyFromHex(pubkeyHex) {
  const raw = Buffer.from(String(pubkeyHex).trim(), "hex");
  if (raw.length !== 32) {
    throw new Error("Expected 32-byte Ed25519 public key hex");
  }
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

function verifyEd25519Hex(pubkeyHex, signatureHex, digestBuf) {
  if (typeof signatureHex !== "string" || !/^[a-fA-F0-9]{128}$/.test(signatureHex.trim())) {
    return false;
  }
  try {
    const key = ed25519KeyFromHex(pubkeyHex);
    const sig = Buffer.from(signatureHex.trim(), "hex");
    return verify(null, digestBuf, key, sig);
  } catch {
    return false;
  }
}

export function computeClientMacHex(clientHmacKeyHex, rawBody) {
  const keyBuf = Buffer.from(String(clientHmacKeyHex).trim(), "hex");
  return createHmac("sha256", keyBuf).update(rawBody, "utf8").digest("hex");
}

export function verifyExecutionPermit(
  permit,
  {
    expectedShieldPubkeyHex,
    expectedWitnessPubkeyHex = null,
    expectedAudience = null,
    expectedIntentId = null,
    expectedActorId = null,
    nowUnix = Math.floor(Date.now() / 1000),
  } = {}
) {
  if (!permit || typeof permit !== "object") {
    return { ok: false, error: "missing_execution_permit" };
  }
  if (!expectedShieldPubkeyHex || !/^[a-fA-F0-9]{64}$/.test(String(expectedShieldPubkeyHex).trim())) {
    return { ok: false, error: "missing_expected_shield_pubkey" };
  }
  if (permit.shadow_only !== false) {
    return { ok: false, error: "shadow_only_permit_rejected" };
  }
  if (!Number.isSafeInteger(permit.expires_at_unix) || nowUnix >= permit.expires_at_unix) {
    return { ok: false, error: "permit_expired" };
  }
  if (normId(permit.shield_pubkey_hex) !== normId(expectedShieldPubkeyHex)) {
    return { ok: false, error: "unexpected_shield_pubkey" };
  }
  if (expectedIntentId != null && permit.intent_id !== expectedIntentId) {
    return { ok: false, error: "permit_intent_mismatch" };
  }
  if (expectedActorId != null && normId(permit.actor_id) !== normId(expectedActorId)) {
    return { ok: false, error: "permit_actor_mismatch" };
  }
  if (expectedAudience != null) {
    if (typeof permit.audience !== "string" || normId(permit.audience) !== normId(expectedAudience)) {
      return { ok: false, error: "permit_audience_mismatch" };
    }
  }

  const parts = [
    Buffer.from("TEYGU_EXEC_PERMIT_V1", "utf8"),
    lenPrefixed(permit.permit_id),
    u64Le(permit.seq),
    lenPrefixed(permit.intent_id),
    lenPrefixed(normId(permit.actor_id)),
    lenPrefixed(permit.payload_hash),
    lenPrefixed(permit.witness_head_hash),
    u64Le(permit.expires_at_unix),
  ];
  if (typeof permit.audience === "string") {
    parts.push(Buffer.from("TEYGU_PERMIT_AUD_V1", "utf8"));
    parts.push(lenPrefixed(normId(permit.audience)));
  }

  const permitDigest = blake3SingleChunk(Buffer.concat(parts));
  if (!verifyEd25519Hex(expectedShieldPubkeyHex, permit.shield_signature_hex, permitDigest)) {
    return { ok: false, error: "invalid_shield_signature" };
  }

  if (expectedWitnessPubkeyHex) {
    const wr = permit.witness_receipt;
    if (!wr || typeof wr !== "object") {
      return { ok: false, error: "missing_witness_receipt" };
    }
    if (normId(wr.witness_pubkey_hex) !== normId(expectedWitnessPubkeyHex)) {
      return { ok: false, error: "unexpected_witness_pubkey" };
    }
    if (wr.seq !== permit.seq || wr.entry_hash !== permit.witness_head_hash) {
      return { ok: false, error: "witness_binding_mismatch" };
    }
    const witnessDigest = blake3SingleChunk(
      Buffer.concat([
        Buffer.from("TEYGU_WITNESS_CHECKPOINT_V1|", "utf8"),
        u64Le(wr.seq),
        lenPrefixed(wr.entry_hash),
      ])
    );
    if (!verifyEd25519Hex(expectedWitnessPubkeyHex, wr.signature_hex, witnessDigest)) {
      return { ok: false, error: "invalid_witness_signature" };
    }
  }

  return { ok: true };
}

export function teyguShieldGuard({
  shieldUrl = "http://127.0.0.1:8910",
  clientHmacKeyHex = null,
  expectedShieldPubkeyHex,
  expectedWitnessPubkeyHex = null,
  expectedAudience = null,
  buildPayload,
  timeoutMs = 1500,
  maxReplayCache = 10000,
} = {}) {
  if (!expectedShieldPubkeyHex || !/^[a-fA-F0-9]{64}$/.test(String(expectedShieldPubkeyHex).trim())) {
    throw new Error("teyguShieldGuard requires a 64-hex expectedShieldPubkeyHex");
  }
  const endpoint = `${shieldUrl.replace(/\/+$/, "")}/v1/evaluate`;
  const consumedPermits = new Map();

  function consumeOnce(permitId, expiresAtUnix, nowUnix) {
    if (consumedPermits.has(permitId)) return false;
    if (consumedPermits.size >= maxReplayCache) {
      for (const [id, exp] of consumedPermits) {
        if (nowUnix >= exp) consumedPermits.delete(id);
      }
      if (consumedPermits.size >= maxReplayCache) return false;
    }
    consumedPermits.set(permitId, expiresAtUnix);
    return true;
  }

  return async function shieldMiddleware(req, res, next) {
    const { intent, action } = buildPayload
      ? buildPayload(req)
      : { intent: req.body?.intent, action: req.body?.action };
    const rawBody = JSON.stringify({ intent, action });
    const headers = { "Content-Type": "application/json" };
    if (clientHmacKeyHex) {
      headers["X-Teygu-Client-Mac"] = computeClientMacHex(clientHmacKeyHex, rawBody);
    }

    let resp;
    try {
      resp = await fetch(endpoint, {
        method: "POST",
        headers,
        body: rawBody,
        signal: AbortSignal.timeout(timeoutMs),
        redirect: "manual",
      });
    } catch (err) {
      return res.status(503).json({
        ok: false,
        blocked_by: "teygu-shield",
        error: `Shield sidecar unreachable (fail-closed): ${err.message}`,
      });
    }

    const data = await resp.json().catch(() => null);
    if (
      resp.status !== 200 ||
      resp.headers.get("X-Teygu-Decision") !== "allow" ||
      data?.allowed !== true
    ) {
      return res.status(403).json({
        ok: false,
        blocked_by: "teygu-shield",
        decision: data?.decision ?? "BLOCK",
        violations: data?.violations ?? [],
        diagnosis: data?.diagnosis ?? null,
      });
    }

    const nowUnix = Math.floor(Date.now() / 1000);
    const verified = verifyExecutionPermit(data.execution_permit, {
      expectedShieldPubkeyHex,
      expectedWitnessPubkeyHex,
      expectedAudience,
      expectedIntentId: intent?.intent_id ?? null,
      expectedActorId: intent?.actor_id ?? null,
      nowUnix,
    });
    if (!verified.ok) {
      return res.status(403).json({
        ok: false,
        blocked_by: "teygu-shield-connector",
        error: verified.error,
      });
    }
    if (!consumeOnce(data.execution_permit.permit_id, data.execution_permit.expires_at_unix, nowUnix)) {
      return res.status(403).json({
        ok: false,
        blocked_by: "teygu-shield-connector",
        error: "permit_replayed_or_cache_full",
      });
    }

    req.teyguPermit = data.execution_permit;
    req.teyguShadowWouldBlock = false;
    return next();
  };
}
