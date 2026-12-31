// Anchor Suite Worker — stateless relay + MCP endpoint.
//
// Routes handled by this Worker (all others served from static ASSETS):
//   /relay/*   POST-only relay to classic CA timestamp authorities. DER in, DER out.
//              CORS allows https://anchor.ainumbers.co for browser callers.
//   /mcp       MCP JSON-RPC: initialize, tools/list, tools/call.
//              Tools: list_anchor_authorities, anchor_hash, anchor_batch,
//              verify_anchor_binding, upgrade_ots_proof, create_signature_envelope,
//              verify_signature_envelope, verify_escalation_closure (OCG §22.8.4).
//              Stateless; stores nothing.
//              CORS: echo-origin allowlist (MCP_ORIGIN_ALLOWLIST); NOT wildcard.
//
// Shared constraint: outbound calls go only to the pinned authority list — with
// TWO verification-only exceptions, both fetches to CALLER-SUPPLIED RPC
// endpoints because those binding types structurally cannot be verified
// offline: verify_anchor_binding's solana-memo leg (OCG §20.4, read-only
// getTransaction at finalized) and its evm-eas-timestamp leg (read-only
// eth_chainId + eth_call getTimestamp(bytes32) at finalized against the
// per-chain allowlisted EAS contract). No key, no secret and no write ever
// rides on either path.
// anchor_hash is rate-limited per caller IP (reuses RELAY_LIMITER, 4/min/IP).

import {
  hexToBytes, bytesHex, bytesToBase64, base64ToBytes, freshNonce, freshNonce6,
  buildTsqDer,
} from '../public/lib/tsq.mjs';
import { parseTstDer, extractTstMeta, verifyTstBinding } from '../public/js/tst.js';
import {
  createEnvelope, hashEvent, verifyAssertion, base64ToBytes as apBase64ToBytes,
} from '../public/lib/anchorproof.mjs';
import { buildJadesBT } from '../public/lib/jades.mjs';
import { pkijs, asn1js } from '../public/vendor/pkijs.bundle.mjs';
import { jcsStringify } from '../public/vendor/ocg/lib/_hash.mjs';
import { buildMerkleBatch, verifyMerkleInclusion } from '../public/lib/merkle.mjs';
import { verifySigsumBinding } from '../public/lib/sigsum.mjs';
import { verifySolanaMemoBinding } from '../public/lib/solana.mjs';
import { verifyEvmEasBinding, evmChainName } from '../public/lib/evm.mjs';

// ---------------------------------------------------------------------------
// Relay config
// ---------------------------------------------------------------------------

const RELAY_UPSTREAMS = {
  digicert: 'http://timestamp.digicert.com',
  sectigo:  'http://timestamp.sectigo.com',
  freetsa:  'https://freetsa.org/tsr',
};

// Sigsum's seasalp log (no CORS headers of its own — relayed same-origin,
// same reason as the RFC 3161 authorities above). ASCII wire protocol, not
// DER, so it gets its own handler (handleSigsumRelay) rather than reusing
// handleRelay's DER-in/DER-out shape.
const SIGSUM_LOG_URL = 'https://seasalp.glasklar.is';

// seasalp's log public key — same provenance as repo/scripts/register-sigsum.mjs:
// https://git.glasklar.is/glasklar/services/sigsum-logs/-/blob/main/instances/seasalp.md
// The submit token is an Ed25519 signature over THIS key (namespaced), so it is
// bound to the log, not to any leaf.
const SIGSUM_LOG_PUBLIC_KEY_HEX = '0ec7e16843119b120377a73913ac6acbc2d03d82432e2c36b841b09a95841f25';

// Domain-bound rate-limit token (sigsum-go pkg/submit-token/token.go).
// Header shape: `Sigsum-Token: <domain> <hex-ed25519-signature>` where the
// signature covers "sigsum.org/v1/submit-token" \x00 <log public key bytes>,
// and seasalp verifies it against the Ed25519 key published in the DNS TXT
// record at _sigsum_v1.<domain>. This moves our submissions out of the shared
// "unknown domain" bucket (the 2026-08-20 HTTP 429) into ainumbers.co's own
// 288-entries/24h budget.
const SIGSUM_SUBMIT_TOKEN_NAMESPACE = 'sigsum.org/v1/submit-token';
const SIGSUM_TOKEN_DOMAIN = 'ainumbers.co';

// Ed25519 signatures are deterministic and the signed message is a constant,
// so the token is a constant per key: mint once per isolate and reuse.
let sigsumTokenHeaderPromise = null;

// hexToBytes / bytesHex come from the shared helpers imported at the top of
// this file — no local reimplementation.

// Returns the full header value ("<domain> <hex-sig>") or null when the
// secret is not configured / unusable. Null means: submit tokenless, exactly
// today's behavior — deleting the secret reverts the Worker to the shared
// bucket with no code change (the reversibility property the fix plan names).
async function mintSigsumTokenHeader(env) {
  const jwkText = env.SIGSUM_TOKEN_PRIVATE_KEY_JWK;
  if (!jwkText) return null;
  if (!sigsumTokenHeaderPromise) {
    sigsumTokenHeaderPromise = (async () => {
      const jwk = JSON.parse(jwkText);
      // workerd's WebCrypto is stricter than Node's about optional JWK fields
      // (Node exports `alg: "Ed25519"`; some runtimes only accept it absent or
      // as "EdDSA"). Try as-is, then retry with the optional fields stripped.
      let key;
      try {
        key = await crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['sign']);
      } catch {
        const { alg, ext, key_ops, ...core } = jwk;
        key = await crypto.subtle.importKey('jwk', core, { name: 'Ed25519' }, false, ['sign']);
      }
      const ns = new TextEncoder().encode(SIGSUM_SUBMIT_TOKEN_NAMESPACE);
      const logKey = hexToBytes(SIGSUM_LOG_PUBLIC_KEY_HEX);
      const data = new Uint8Array(ns.length + 1 + logKey.length);
      data.set(ns, 0);
      data[ns.length] = 0x00; // namespace \x00 separator (attachNamespace shape)
      data.set(logKey, ns.length + 1);
      const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, data));
      return `${SIGSUM_TOKEN_DOMAIN} ${bytesHex(sig)}`;
    })().catch(() => {
      // A malformed secret must degrade to tokenless submission, never break
      // the relay. Reset so a corrected secret takes effect on redeploy.
      sigsumTokenHeaderPromise = null;
      return null;
    });
  }
  return sigsumTokenHeaderPromise;
}

// ---------------------------------------------------------------------------
// First-party session artifact — decides WHO spends ainumbers.co's Sigsum budget
// ---------------------------------------------------------------------------
// The token above is domain-bound, so seasalp counts every submission carrying
// it against ainumbers.co's 288-entries/24h bucket. Attaching it to every
// add-leaf regardless of caller made that bucket drainable by anyone able to
// POST: the per-IP limiter does not bind an IP-diverse caller, and the daily
// counter below is a hint that must never pre-block (SO #34c). So the token now
// rides ONLY on requests carrying a valid session artifact.
//
// What this is NOT: authentication. Minting is open, because there are no
// accounts here and anonymous anchoring must keep working. What it buys:
//   - a request WITHOUT a valid artifact submits TOKENLESS, into the log's
//     shared pool, which is exactly the shipped secret-absent degradation path
//     ("deleting the secret reverts to the shared bucket") — the submission is
//     still relayed, so the drain target moves, no legitimate caller loses;
//   - the artifact is bound to the caller, so one mint cannot be sprayed across
//     a rotating-IP pool: a drain now costs a mint per address;
//   - one choke point, the mint route, where cost can be added later (Turnstile
//     in front of GET /relay/sigsum/session) without touching the relay.
//
// Shape mirrors the compute worker's MRTR requestState sealer (mrtrSeal /
// mrtrOpen in mcp-apps-poc/worker.mjs): "<prefix><b64u payload>.<b64u HMAC>",
// short TTL inside the protected payload, verification that never throws on
// hostile input and reports its reason to our logs only.
const SIGSUM_SESSION_HEADER = 'X-Anchor-Session';
const SIGSUM_SESSION_PREFIX = 'ains.v1.';
const SIGSUM_SESSION_TTL_MS = 10 * 60 * 1000;
const SIGSUM_SESSION_KEY_LABEL = 'anchor-suite/v1/sigsum-session';
const SIGSUM_CALLER_TAG_LABEL = 'anchor-suite/v1/sigsum-caller';

// base64url over the shared base64 helpers already imported above.
function sessionB64u(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function sessionB64uToBytes(s) {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  return base64ToBytes(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
}

let sigsumSessionKeyCache = null;

// HMAC key for the artifact. DERIVED — one-way and domain-separated — from the
// minted token header rather than read from a second secret, so there is no new
// value for a future maintainer to configure, and the gate cannot go missing
// while the thing it protects is present. The token header is itself
// secret-derived, constant per key, and never leaves this Worker; SHA-256 is
// one-way, so the derived key cannot yield the Ed25519 key back. No token
// secret ⇒ no session key ⇒ no artifact, which is correct: with no token there
// is no domain budget to protect and every submission is already tokenless.
async function sigsumSessionKey(env) {
  if (sigsumSessionKeyCache) return sigsumSessionKeyCache;
  const tokenHeader = await mintSigsumTokenHeader(env);
  if (!tokenHeader) return null;
  const material = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(SIGSUM_SESSION_KEY_LABEL + '|' + tokenHeader),
  );
  sigsumSessionKeyCache = await crypto.subtle.importKey(
    'raw', material, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'],
  );
  return sigsumSessionKeyCache;
}

// Caller tag sealed into the payload: a digest of the client address, never the
// address itself (the artifact is handed to the client and may be logged
// upstream). Binding one artifact to one caller is what stops a single mint
// being shared across a proxy pool. No address header — a non-browser caller —
// gives the constant 'anon', which binds nothing: the mint is still required,
// the tag check simply degenerates, exactly as MRTR's principal check does on
// an anonymous endpoint.
async function sigsumCallerTag(request) {
  const ip = request.headers.get('CF-Connecting-IP');
  if (!ip) return 'anon';
  const digest = await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode(SIGSUM_CALLER_TAG_LABEL + '|' + ip),
  );
  return 'sha256:' + bytesHex(new Uint8Array(digest)).slice(0, 32);
}

// Returns the artifact string, or null when no token secret is configured.
async function sealSigsumSession(env, request) {
  const key = await sigsumSessionKey(env);
  if (!key) return null;
  const payload = { exp: Date.now() + SIGSUM_SESSION_TTL_MS, tag: await sigsumCallerTag(request) };
  const body = sessionB64u(new TextEncoder().encode(JSON.stringify(payload)));
  const mac = new Uint8Array(await crypto.subtle.sign(
    'HMAC', key, new TextEncoder().encode(SIGSUM_SESSION_PREFIX + body),
  ));
  return SIGSUM_SESSION_PREFIX + body + '.' + sessionB64u(mac);
}

// Returns { ok: true } or { ok: false, reason } and NEVER throws, whatever the
// caller sends. The reason is for our logs alone: echoing session or token
// state to the caller is the drain-confirmation oracle this row removes (A3).
async function openSigsumSession(env, request, artifact) {
  if (typeof artifact !== 'string' || artifact.length === 0) return { ok: false, reason: 'absent' };
  if (!artifact.startsWith(SIGSUM_SESSION_PREFIX)) return { ok: false, reason: 'malformed' };
  const rest = artifact.slice(SIGSUM_SESSION_PREFIX.length);
  const dot = rest.indexOf('.');
  if (dot < 1 || dot === rest.length - 1) return { ok: false, reason: 'malformed' };
  const bodyPart = rest.slice(0, dot);
  const macPart = rest.slice(dot + 1);
  const key = await sigsumSessionKey(env);
  if (!key) return { ok: false, reason: 'unavailable' };
  let verified = false;
  try {
    verified = await crypto.subtle.verify(
      'HMAC', key, sessionB64uToBytes(macPart),
      new TextEncoder().encode(SIGSUM_SESSION_PREFIX + bodyPart),
    );
  } catch (_) { return { ok: false, reason: 'malformed' }; }
  if (!verified) return { ok: false, reason: 'integrity' };
  let payload;
  try { payload = JSON.parse(new TextDecoder().decode(sessionB64uToBytes(bodyPart))); }
  catch (_) { return { ok: false, reason: 'malformed' }; }
  if (!payload || typeof payload !== 'object') return { ok: false, reason: 'malformed' };
  if (typeof payload.exp !== 'number' || Date.now() > payload.exp) return { ok: false, reason: 'expired' };
  if (payload.tag !== await sigsumCallerTag(request)) return { ok: false, reason: 'caller_mismatch' };
  return { ok: true };
}

// Outbound allowlist shared by relay and anchor_hash MCP tool.
const AUTHORITY_URLS = {
  sigstore: 'https://timestamp.sigstore.dev/api/v1/timestamp',
  github:   'https://timestamp.githubapp.com/api/v1/timestamp',
  digicert: 'http://timestamp.digicert.com',
  sectigo:  'http://timestamp.sectigo.com',
  freetsa:  'https://freetsa.org/tsr',
};

const OTS_CALENDARS = [
  'https://alice.btc.calendar.opentimestamps.org',
  'https://bob.btc.calendar.opentimestamps.org',
  'https://finney.calendar.eternitywall.com',
  'https://btc.calendar.catallaxy.com',
];

// Suffix rule for the OTS calendar allowlist (used by isAllowedOtsCalendarUrl,
// near toolUpgradeOtsProof below). The four pinned hosts above belong to three
// calendar operators; accepting any subdomain under these three suffixes (never
// the bare registrable domain) lets an operator add a calendar host later
// without a code change, while staying far narrower than "any host".
const OTS_CALENDAR_SUFFIXES = [
  '.opentimestamps.org',
  '.calendar.eternitywall.com',
  '.calendar.catallaxy.com',
];

// ── MCP protocol versions — dual-era window (MCP-728 §T4; spec 2026-07-28) ──
// This worker is STATELESS: every /mcp request is handled independently of whether
// `initialize` was ever called, there is no connection and no session memory. So both
// eras already work on the same endpoint — the legacy (initialize-first) handshake and
// the modern (call tools/list or tools/call directly) one — which is exactly the
// dual-era service the versioning spec blesses. `initialize` therefore stays supported
// forever; it selects legacy semantics, it is never a precondition.
// Versions listed here are versions this worker actually IMPLEMENTS (the tool surface
// and result shapes are identical across them), so echoing any of them is honest.
// A version outside this list is handled by PATH, not by one blanket rule
// (ANCHOR-MCP-NEGOTIATE-1): ASSERTED off-list (MCP-Protocol-Version header or _meta) is
// -32022 + HTTP 400 with data.supported, because an asserted version is already
// negotiated; OFFERED off-list on `initialize` negotiates to MCP_PROTOCOL_VERSION with
// HTTP 200, because initialize is a proposal and the client decides whether to accept.
// Neither path ever echoes a version we do not implement.
const MCP_PROTOCOL_VERSION = '2026-07-28';
const MCP_SUPPORTED_VERSIONS = ['2026-07-28', '2025-06-18', '2024-11-05'];
const MCP_SERVER_INFO = { name: 'anchor-suite', version: '1.0.0' };
const MCP_CAPABILITIES = { tools: {} };

const ALLOWED_RELAY_ORIGIN = 'https://anchor.ainumbers.co';
const MAX_BODY_BYTES = 2048;
const UPSTREAM_TIMEOUT_MS = 25_000;
const TSA_TIMEOUT_MS = 30_000;

const RELAY_CORS = {
  'Access-Control-Allow-Origin':  ALLOWED_RELAY_ORIGIN,
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Anchor-Session',
  'Access-Control-Max-Age':       '86400',
  'Vary':                         'Origin',
};

// Allowlist for /mcp CORS. NOT wildcard — rate limit is worth protecting.
// Only echo the matched origin; unknown origins get no Allow-Origin header.
const MCP_ORIGIN_ALLOWLIST = new Set(['https://ledger.ainumbers.co']);

function getMcpCors(request) {
  const origin = request.headers.get('Origin');
  if (origin && MCP_ORIGIN_ALLOWLIST.has(origin)) {
    return {
      'Access-Control-Allow-Origin':  origin,
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Max-Age':       '86400',
      'Vary':                         'Origin',
    };
  }
  return { 'Vary': 'Origin' };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function textResponse(status, message, extraHeaders = {}) {
  return new Response(message + '\n', {
    status,
    headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders },
  });
}

// ---------------------------------------------------------------------------
// SEP-2243 — HTTP header standardization for Streamable HTTP (MCP 2026-07-28)
// ---------------------------------------------------------------------------
// A server that parses the body MUST validate that the SEP-2243 routing headers
// agree with it, and MUST reject a disagreement with HTTP 400 + JSON-RPC -32020
// (HeaderMismatch). -32020, not -32001: renumbered by modelcontextprotocol#2907
// (research/MCP728-Q1-MISMATCH-1-2026-07-27.md). -32602 is a different condition
// (unknown tool/resource) and must not be reused here.
//
// ⛔ DUAL-SUPPORT IS ERA-GATED, NOT BLANKET-PERMISSIVE (MCP728-CONFORM-FIX-1).
// The final text makes these headers "REQUIRED for compliance" and makes a MISSING
// one a 400 + -32020 — the same code as a mismatch. But every legacy client in the
// field sends none of them, so rejecting absence unconditionally takes /mcp down for
// all of them. §T0.3 Q4 settles the interaction: `ver` §Backward Compatibility says a
// dual-era server "MAY serve both eras concurrently on the same endpoint", selecting
// era from how the client opens. So:
//   • a request that EXPLICITLY asserts 2026-07-28 (version header or _meta) is a
//     MODERN request and is held to the modern rules — presence included;
//   • anything else is a LEGACY request and keeps today's permissive behavior.
// ⚠ The era is decided by an EXPLICIT assertion, never by the server default falling
// through to 2026-07-28 — otherwise an unversioned legacy client would be judged
// modern and rejected, which is exactly the stranding this discipline exists to stop.
// Kept deliberately identical in shape to the compute worker's copy
// (mcp-apps-poc/worker.mjs) — two repos, no shared module.

const MCP_B64_SENTINEL = /^=\?base64\?(.*)\?=$/;

function decodeMcpHeaderValue(raw) {
  const m = MCP_B64_SENTINEL.exec(raw);
  if (!m) return { ok: true, value: raw };
  try {
    const bin = atob(m[1]);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return { ok: true, value: new TextDecoder('utf-8', { fatal: true }).decode(bytes) };
  } catch {
    return { ok: false, value: null };
  }
}

function mcpNameBodyValue(body) {
  const m = body?.method;
  if (m === 'tools/call' || m === 'prompts/get') return body?.params?.name;
  if (m === 'resources/read') return body?.params?.uri;
  return undefined;
}

// Mcp-Name is REQUIRED only on the methods that carry a name/uri in params.
function mcpNameApplies(method) {
  return method === 'tools/call' || method === 'prompts/get' || method === 'resources/read';
}

// Per-request protocol fields live in params._meta, NOT at the body root
// (spec 2026-07-28, Basic §Per-request protocol fields; Q5 locked the key strings).
function requestMeta(body) {
  return body?.params?._meta;
}

function assertedProtocolVersion(request, body) {
  return request.headers.get('mcp-protocol-version') ||
    requestMeta(body)?.['io.modelcontextprotocol/protocolVersion'] ||
    undefined;
}

/**
 * @returns {null} when conformant (including when no SEP-2243 headers are sent by a
 *   legacy-era client), or `{ header, headerValue, bodyValue, reason }`.
 */
function validateMcpHeaders(request, body, modernEra) {
  if (!body || typeof body !== 'object') return null;
  const h = request.headers; // case-insensitive per fetch spec
  const checks = [
    ['MCP-Protocol-Version', h.get('mcp-protocol-version'),
      requestMeta(body)?.['io.modelcontextprotocol/protocolVersion'], true],
    ['Mcp-Method', h.get('mcp-method'), body?.method, true],
    ['Mcp-Name', h.get('mcp-name'), mcpNameBodyValue(body), mcpNameApplies(body?.method)],
  ];
  for (const [name, rawHeader, bodyValue, required] of checks) {
    if (rawHeader === null || rawHeader === undefined) {
      // Absence is a violation only for a MODERN-era request, and only for a header
      // that applies to this method. Same code and status as a mismatch — the final
      // text gives one code for missing, mismatched and invalid-character alike.
      if (modernEra && required) {
        return { header: name, headerValue: null, bodyValue: null, reason: 'missing' };
      }
      continue;
    }
    const decoded = decodeMcpHeaderValue(rawHeader.trim());
    if (!decoded.ok) {
      return { header: name, headerValue: rawHeader, bodyValue: null, reason: 'undecodable Base64 sentinel value' };
    }
    if (bodyValue === undefined) continue; // header does not apply to this method
    // Header NAMES are case-insensitive; header VALUES are not.
    if (decoded.value !== String(bodyValue)) {
      return { header: name, headerValue: decoded.value, bodyValue: String(bodyValue), reason: 'does not match the request body' };
    }
  }
  // Mcp-Param-{Name} headers: we declare no `x-mcp-header` annotations, and unknown
  // Mcp-Param-* headers MUST be forwarded and ignored, never rejected.
  return null;
}

// Per-request `_meta` (spec 2026-07-28, Basic §Per-request protocol fields). Both keys
// are REQUIRED on every modern request; "A request missing any required field is
// malformed; the server MUST reject it with JSON-RPC error code -32602 ... the response
// status MUST be 400 Bad Request." Legacy-era requests carry no _meta and are exempt.
const MCP_REQUIRED_META_KEYS = [
  'io.modelcontextprotocol/protocolVersion',
  'io.modelcontextprotocol/clientCapabilities',
];

function missingRequiredMeta(body) {
  const meta = requestMeta(body);
  if (!meta || typeof meta !== 'object') return MCP_REQUIRED_META_KEYS.slice();
  return MCP_REQUIRED_META_KEYS.filter((k) => meta[k] === undefined || meta[k] === null);
}

// -32021 MissingRequiredClientCapability. The mechanism is wired here so that any
// handler needing a declared client capability can demand it; `data.requiredCapabilities`
// lists what was missing, and the status MUST be 400.
// ⚠ ANCHOR CURRENTLY HAS NO SUCH HANDLER — this worker declares no extensions and no
// tool requires a client capability to be served, so nothing reaches this check today.
// It is deliberately NOT given an artificial trigger: inventing a required capability
// purely to make -32021 observable would be a fabricated conformance claim.
function missingClientCapabilities(body, required) {
  if (!required || required.length === 0) return [];
  const declared = requestMeta(body)?.['io.modelcontextprotocol/clientCapabilities'] || {};
  const extensions = declared.extensions || {};
  return required.filter((c) => extensions[c] === undefined && declared[c] === undefined);
}

function jsonResponse(status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extraHeaders },
  });
}

function mcpError(id, code, message, cors = {}, status = 200, data = undefined) {
  const error = data === undefined ? { code, message } : { code, message, data };
  return jsonResponse(status, { jsonrpc: '2.0', id: id ?? null, error }, cors);
}

// Every success result stamps resultType (spec 2026-07-28, Basic §ResultType). An absent
// resultType is only tolerated FROM older servers, so it is stamped unconditionally — it is
// an additive field that legacy (2024-11-05 / 2025-06-18) clients ignore.
function mcpResult(id, result, cors = {}) {
  return jsonResponse(200, { jsonrpc: '2.0', id, result: { resultType: 'complete', ...result } }, cors);
}

// ---------------------------------------------------------------------------
// Authority metadata for list_anchor_authorities
// ---------------------------------------------------------------------------

const AUTHORITY_META = [
  {
    id: 'sigstore',
    name: 'Sigstore TSA',
    kind: 'rfc3161',
    cost: 'free',
    notes: 'OpenSSF public-good TSA. ECDSA-P384 root. CORS-open; no relay needed.',
  },
  {
    id: 'digicert',
    name: 'DigiCert Timestamp Authority',
    kind: 'rfc3161',
    cost: 'free',
    notes: 'Commercial CA. RSA root (DigiCert Trusted Root G4). Instant.',
  },
  {
    id: 'sectigo',
    name: 'Sectigo Timestamp Authority',
    kind: 'rfc3161',
    cost: 'free',
    notes: 'Commercial CA. RSA root (Sectigo Public Time Stamping Root R46). 15-second pacing required.',
  },
  {
    id: 'freetsa',
    name: 'FreeTSA',
    kind: 'rfc3161',
    cost: 'free',
    notes: 'Community TSA. RSA root. Pair with another authority for reliability.',
  },
  {
    id: 'github',
    name: 'GitHub Timestamp Authority',
    kind: 'rfc3161',
    cost: 'free',
    notes: 'HSM-backed. ECDSA-P384 root. Not publicly documented for third-party use.',
  },
  {
    id: 'opentimestamps',
    name: 'OpenTimestamps',
    kind: 'opentimestamps',
    cost: 'free',
    notes: 'Bitcoin-anchored. Proof is pending for several hours until Bitcoin confirmation.',
  },
];

// ---------------------------------------------------------------------------
// OTS minimal pending proof builder
// ---------------------------------------------------------------------------
// Assembles a minimal .ots pending file from raw calendar responses.
// Format: MAGIC(31) + VERSION(1) + SHA256_TAG(1) + hash(32) + [FORK(1) + cal_bytes]* + last_cal_bytes
// The 0x01 version byte after the magic is required by the standard .ots wire
// format (and by every standard client: javascript-opentimestamps, `ots` CLI,
// OTS Navigator). Proofs issued before ANCHOR-WORKER-OTS-FORMAT-FIX-1 lack it;
// parseOtsPending still accepts that legacy no-version form so already-issued
// proofs keep parsing.

const OTS_MAGIC = new Uint8Array([
  0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61,
  0x6d, 0x70, 0x73, 0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf,
  0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94,
]);
const OTS_VERSION     = new Uint8Array([0x01]); // standard detached-file version byte
const OTS_SHA256_TAG  = new Uint8Array([0x08]);
const OTS_FORK        = new Uint8Array([0xff]);
const OTS_PENDING_HEX = '83dfe30d2ef90c8e';
const OTS_BTC_HEX     = '0588960d73d71901';

function buildOtsPending(hashBytes, calResponses) {
  const parts = [OTS_MAGIC, OTS_VERSION, OTS_SHA256_TAG, hashBytes];
  for (let i = 0; i < calResponses.length; i++) {
    if (i < calResponses.length - 1) parts.push(OTS_FORK);
    parts.push(calResponses[i]);
  }
  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

// ---------------------------------------------------------------------------
// TSA stamping helpers
// ---------------------------------------------------------------------------

async function stampSigstore(hashBytes) {
  const nonce6 = freshNonce6();
  const nonceNum = parseInt(bytesHex(nonce6), 16);
  const res = await fetch(AUTHORITY_URLS.sigstore, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      artifactHash: bytesToBase64(hashBytes),
      hashAlgorithm: 'sha256',
      nonce: nonceNum,
      certificates: true,
    }),
    signal: AbortSignal.timeout(TSA_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error('Sigstore HTTP ' + res.status);
  return new Uint8Array(await res.arrayBuffer());
}

async function stampRfc3161Direct(authorityId, hashBytes) {
  const url = AUTHORITY_URLS[authorityId];
  if (!url) throw new Error('Unknown authority: ' + authorityId);
  const nonce = freshNonce();
  const tsqDer = buildTsqDer(hashBytes, nonce);
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/timestamp-query' },
    body: tsqDer,
    signal: AbortSignal.timeout(TSA_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(authorityId + ' HTTP ' + res.status);
  const ct = (res.headers.get('Content-Type') || '').split(';')[0].trim();
  if (ct !== 'application/timestamp-reply') throw new Error('Unexpected Content-Type: ' + ct);
  return new Uint8Array(await res.arrayBuffer());
}

async function stampOts(hashBytes) {
  const calResponses = [];
  for (const cal of OTS_CALENDARS) {
    try {
      const res = await fetch(cal + '/digest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: hashBytes,
        signal: AbortSignal.timeout(15_000),
      });
      if (res.ok) {
        const bytes = new Uint8Array(await res.arrayBuffer());
        if (bytes.length > 0) calResponses.push(bytes);
      }
    } catch { /* calendar unavailable; skip */ }
    if (calResponses.length >= 2) break;
  }
  if (calResponses.length === 0) throw new Error('No OTS calendars responded');
  return buildOtsPending(hashBytes, calResponses);
}

function derToBinding(der, logOrigin, hashHex) {
  const { tstInfo, signed } = parseTstDer(der);
  const meta = extractTstMeta(tstInfo, signed);
  return {
    type: 'rfc3161-tst',
    anchored_hash: 'sha256:' + hashHex,
    log_origin: logOrigin,
    proof: bytesToBase64(der),
    ...meta,
  };
}

// ---------------------------------------------------------------------------
// OTS pending-proof parser (for upgrade_ots_proof)
// ---------------------------------------------------------------------------

function otsReadVarint(buf, pos) {
  let v = 0, shift = 0;
  while (pos < buf.length) {
    const b = buf[pos++];
    v |= (b & 0x7f) << shift;
    if (!(b & 0x80)) return { value: v, nextPos: pos };
    shift += 7;
  }
  throw new Error('OTS varint: buffer underflow');
}

// Parse an OTS pending proof; collect {url, commitmentHex} per pending branch.
// Handles both the standard format (version byte = 0x01, emitted since
// ANCHOR-WORKER-OTS-FORMAT-FIX-1) and the legacy pre-fix format (no version),
// so proofs issued before the fix keep parsing.
async function parseOtsPending(proofBytes) {
  const buf = proofBytes instanceof Uint8Array ? proofBytes : new Uint8Array(proofBytes);
  for (let i = 0; i < OTS_MAGIC.length; i++) {
    if (buf[i] !== OTS_MAGIC[i]) throw new Error('invalid OTS magic');
  }
  let p = OTS_MAGIC.length;
  if (buf[p] === 0x01) p++; // skip version byte (standard format)
  if (buf[p] !== 0x08) throw new Error('expected SHA-256 hash op (0x08) at position ' + p);
  p++; // consume hash op
  const fileHashBytes = buf.slice(p, p + 32); p += 32;
  const fileHashHex = bytesHex(fileHashBytes);

  const pendingBranches = [];
  const completedBranches = [];

  async function walk(startPos, startMsg) {
    let pos = startPos;
    let cur = new Uint8Array(startMsg);
    while (pos < buf.length) {
      const tag = buf[pos++];
      if (tag === 0xff) {
        pos = await walk(pos, cur);
        continue;
      }
      if (tag === 0x00) {
        const atHex = bytesHex(buf.slice(pos, pos + 8)); pos += 8;
        const { value: payLen, nextPos } = otsReadVarint(buf, pos); pos = nextPos;
        const payload = buf.slice(pos, pos + payLen); pos += payLen;
        if (atHex === OTS_PENDING_HEX) {
          const url = new TextDecoder().decode(payload).trim();
          pendingBranches.push({ url, commitmentHex: bytesHex(cur) });
        } else if (atHex === OTS_BTC_HEX) {
          completedBranches.push({ commitmentHex: bytesHex(cur) });
        }
        return pos; // branch ends at attestation
      }
      if (tag === 0xf0) { // append
        const { value: n, nextPos } = otsReadVarint(buf, pos); pos = nextPos;
        const data = buf.slice(pos, pos + n); pos += n;
        const next = new Uint8Array(cur.length + data.length);
        next.set(cur); next.set(data, cur.length);
        cur = next;
      } else if (tag === 0xf1) { // prepend
        const { value: n, nextPos } = otsReadVarint(buf, pos); pos = nextPos;
        const data = buf.slice(pos, pos + n); pos += n;
        const next = new Uint8Array(data.length + cur.length);
        next.set(data); next.set(cur, data.length);
        cur = next;
      } else if (tag === 0x08) { // sha256
        cur = new Uint8Array(await crypto.subtle.digest('SHA-256', cur));
      } else {
        throw new Error('unsupported OTS op 0x' + tag.toString(16));
      }
    }
    return pos;
  }

  await walk(p, fileHashBytes);
  return { fileHashHex, pendingBranches, completedBranches };
}

// ---------------------------------------------------------------------------
// Cert notAfter helper (for renewal advisory)
// ---------------------------------------------------------------------------

function earliestNotAfter(certChainB64) {
  if (!Array.isArray(certChainB64) || certChainB64.length === 0) return null;
  let earliest = null;
  for (const b64 of certChainB64) {
    try {
      const der = base64ToBytes(b64);
      const cert = new pkijs.Certificate({ schema: asn1js.fromBER(new Uint8Array(der).buffer).result });
      const notAfter = cert.notAfter.value; // Date
      if (!(notAfter instanceof Date) || isNaN(notAfter.getTime())) continue;
      if (!earliest || notAfter < earliest) earliest = notAfter;
    } catch { /* skip unparseable cert */ }
  }
  return earliest;
}

function buildRenewalAdvisory(binding) {
  const notAfter = earliestNotAfter(binding.signer_cert_chain_b64);
  if (!notAfter) return null;
  const now = new Date();
  const twoYrMs = 2 * 365.25 * 24 * 3600 * 1000;
  const advice = (notAfter.getTime() - now.getTime()) < twoYrMs
    ? 'Earliest certificate in signer chain expires ' + notAfter.toISOString().slice(0, 10) +
      '. Re-anchor this hash before that date to maintain long-term verifiability.'
    : null;
  return {
    earliest_chain_expiry: notAfter.toISOString(),
    algorithm_status: 'sha256-ok',
    advice,
  };
}

// ---------------------------------------------------------------------------
// Core TSA stamping (shared by anchor_hash and anchor_batch)
// ---------------------------------------------------------------------------

async function stampWithAuthorities(rawHash, authorities) {
  const hashBytes = hexToBytes(rawHash);
  const anchor_bindings = [];
  const failures = [];
  let sectigoUsed = false;

  for (const id of authorities) {
    try {
      let binding;
      if (id === 'sigstore') {
        const der = await stampSigstore(hashBytes);
        binding = derToBinding(der, AUTHORITY_URLS.sigstore, rawHash);
      } else if (id === 'opentimestamps') {
        const otsBytes = await stampOts(hashBytes);
        binding = {
          type: 'opentimestamps',
          anchored_hash: 'sha256:' + rawHash,
          log_origin: 'bitcoin',
          proof: bytesToBase64(otsBytes),
        };
      } else {
        if (id === 'sectigo' && sectigoUsed) {
          await new Promise((r) => setTimeout(r, 15_000));
        }
        if (id === 'sectigo') sectigoUsed = true;
        const der = await stampRfc3161Direct(id, hashBytes);
        binding = derToBinding(der, AUTHORITY_URLS[id], rawHash);
      }
      anchor_bindings.push(binding);
    } catch (e) {
      failures.push({ authority: id, reason: e.message || String(e) });
    }
  }
  return { anchor_bindings, failures };
}

// ---------------------------------------------------------------------------
// MCP tool: anchor_hash
// ---------------------------------------------------------------------------

async function toolAnchorHash(args, callerIp, env) {
  const rawHash = (args.hash || '').replace(/^sha256:/, '').toLowerCase().trim();
  if (!/^[0-9a-f]{64}$/.test(rawHash)) {
    return { error: 'hash must be a 64-hex SHA-256 digest, optionally prefixed with sha256:' };
  }
  const authorities = Array.isArray(args.authorities) ? args.authorities : [];
  if (authorities.length === 0) {
    return { error: 'authorities must be a non-empty array' };
  }
  const unknown = authorities.filter((a) => !AUTHORITY_META.some((m) => m.id === a));
  if (unknown.length > 0) {
    return { error: 'unknown authorities: ' + unknown.join(', ') };
  }
  if (env.RELAY_LIMITER) {
    const { success } = await env.RELAY_LIMITER.limit({ key: callerIp });
    if (!success) {
      return { error: 'Rate limit: 4 anchor requests per minute per IP. Wait and retry.' };
    }
  }
  return stampWithAuthorities(rawHash, authorities);
}

// ---------------------------------------------------------------------------
// MCP tool: verify_anchor_binding
// ---------------------------------------------------------------------------

async function toolVerifyAnchorBinding(args, _test = null) {
  let bindings = [];

  if (args.binding && typeof args.binding === 'object') {
    bindings = [args.binding];
  } else if (Array.isArray(args.anchors?.anchor_bindings)) {
    bindings = args.anchors.anchor_bindings;
  } else if (Array.isArray(args.artifact?.anchor_bindings)) {
    bindings = args.artifact.anchor_bindings;
  } else {
    return { error: 'Provide binding, anchors.anchor_bindings, or artifact.anchor_bindings' };
  }

  if (bindings.length === 0) {
    return { error: 'No bindings to verify' };
  }

  // Optional: artifact hash to check merkle_inclusion.leaf against.
  const artifactHashHex = typeof args.artifact_hash === 'string'
    ? args.artifact_hash.replace(/^sha256:/, '').toLowerCase()
    : undefined;

  const results = [];
  for (const b of bindings) {
    if (b.type === 'rfc3161-tst') {
      // TST verification (unchanged path — anchored_hash is what the TST stamps,
      // whether it is a bare hash or a Merkle root).
      let tstResult;
      const reasons = [];
      try {
        tstResult = await verifyTstBinding(b);
        if (!tstResult.ok) reasons.push(tstResult.error || 'verification failed');
      } catch (e) {
        tstResult = { ok: false, error: e.message || String(e) };
        reasons.push(tstResult.error);
      }

      // Merkle inclusion verification (§20.1 additive check).
      let merkleResult = null;
      if (b.merkle_inclusion && typeof b.merkle_inclusion === 'object') {
        const anchoredHashHex = (b.anchored_hash || '').replace(/^sha256:/, '');
        try {
          const mv = await verifyMerkleInclusion(b.merkle_inclusion, { anchoredHashHex, artifactHashHex });
          merkleResult = {
            verified: true,
            leaf: b.merkle_inclusion.leaf,
            root: mv.rootHex,
            tree_size: b.merkle_inclusion.tree_size,
          };
        } catch (e) {
          merkleResult = { verified: false, error: e.message || String(e) };
          reasons.push('merkle_inclusion: ' + (e.message || String(e)));
        }
      }

      // Renewal advisory (additive, informational).
      let renewal = null;
      if (tstResult.ok) {
        try { renewal = buildRenewalAdvisory(b); } catch { /* advisory is best-effort */ }
      }

      const entry = {
        type: 'rfc3161-tst',
        valid: tstResult.ok && (merkleResult === null || merkleResult.verified),
        tsa: b.log_origin || '',
        gen_time: tstResult.genTime ?? null,
        policy_oid: tstResult.policy ?? null,
        serial: tstResult.serial ?? null,
        reasons,
      };
      if (merkleResult !== null) entry.merkle_inclusion = merkleResult;
      if (renewal !== null) entry.renewal = renewal;
      results.push(entry);

    } else if (b.type === 'opentimestamps') {
      results.push({
        type: 'opentimestamps',
        valid: false,
        tsa: 'bitcoin',
        gen_time: null,
        policy_oid: null,
        serial: null,
        reasons: ['pending: OTS proof requires Bitcoin confirmation (several hours)'],
      });

    } else if (b.type === 'c2sp-tlog-proof-v1') {
      // The suite's OWN Sigsum bindings. Until ANCH-QUORUM-LIFECYCLE-1 this tool
      // answered "unsupported binding type" for a proof that /verify.html
      // verifies offline in the browser, so one artifact got two different
      // answers depending on which door it came through. Same module, same
      // pinned keys, same quorum rule as the page: verifySigsumBinding is
      // network-free, so the Worker can call it directly.
      let r = null;
      let verifyError = null;
      try {
        r = await verifySigsumBinding(b);
      } catch (e) {
        verifyError = e.message || String(e);
      }
      if (verifyError !== null) {
        results.push({
          type: b.type, valid: false, verdict: 'invalid', tsa: b.log_origin || '',
          gen_time: null, policy_oid: null, serial: null,
          reasons: ['verification error: ' + verifyError],
        });
      } else {
        const reasons = [];
        if (r.verdict === 'log-only') {
          reasons.push('log-only: inclusion proof and log signature verify, but 0 of '
            + r.quorumThreshold + ' ' + r.quorumPolicy + ' witnesses cosigned this checkpoint');
        } else if (r.verdict === 'below-quorum') {
          reasons.push('below quorum: ' + r.quorumWitnessesOk + ' of ' + r.quorumThreshold
            + ' ' + r.quorumPolicy + ' witnesses cosigned this checkpoint');
        } else if (r.verdict === 'invalid') {
          if (!r.checksumOk) reasons.push('leaf checksum does not commit to anchored_hash');
          if (!r.leafSigOk) reasons.push('leaf signature invalid');
          if (!r.inclusionOk) reasons.push('inclusion proof invalid');
          if (!r.logSigOk) reasons.push('log checkpoint signature invalid');
        }
        results.push({
          type: b.type,
          valid: r.ok,
          verdict: r.verdict,
          tsa: b.log_origin || '',
          gen_time: null,
          policy_oid: null,
          serial: null,
          log_url: b.log_url || null,
          tree_size: b.tree_head?.size ?? null,
          leaf_index: b.inclusion_proof?.leaf_index ?? null,
          witness_cosignatures_valid: r.witnessesOk,
          witness_quorum: {
            policy: r.quorumPolicy,
            threshold: r.quorumThreshold,
            cosigned: r.quorumWitnessesOk,
            met: r.quorumMet,
          },
          reasons,
        });
      }

    } else if (b.type === 'c2sp-tlog-pending-v1') {
      // Pending is not invalid: the leaf is submitted and the binding carries
      // everything needed to complete it later. This tool never completes one —
      // it is a verifier, and the upgrade is a GET against the log that belongs
      // to the surface holding the binding.
      results.push({
        type: b.type,
        valid: false,
        verdict: 'pending',
        tsa: b.log_origin || '',
        gen_time: null,
        policy_oid: null,
        serial: null,
        log_url: b.log_url || null,
        leaf_hash: b.leaf_hash || null,
        submitted_at: b.submitted_at || null,
        reasons: ['pending: leaf submitted, inclusion not yet observed. Re-check inclusion at the log, then verify the upgraded binding.'],
      });

    } else if (b.type === 'solana-memo') {
      // OCG §20.4 verification-only leg. Unlike every other type this CANNOT be
      // verified offline: the caller names the RPC (solana_rpc), the Worker only
      // reads. Without solana_rpc the entry is invalid with a reason, never an
      // error — the binding type is known, the endpoint is simply missing.
      // Ledger-ordering evidence only: not an RFC 3161 token, not eIDAS.
      const rpc = typeof args.solana_rpc === 'string' ? args.solana_rpc.trim() : '';
      const allowlist = Array.isArray(args.signer_allowlist)
        ? args.signer_allowlist
        : typeof args.signer_allowlist === 'string' && args.signer_allowlist.trim() !== ''
          ? args.signer_allowlist.split(/[,\s]+/).filter(Boolean)
          : null;
      let r = null;
      if (!rpc) {
        r = {
          ok: false, verdict: 'invalid',
          reasons: ['solana-memo requires solana_rpc: a Solana JSON-RPC endpoint chosen by the verifier (this type has no offline verification)'],
          caveats: [],
        };
      } else {
        try {
          r = await verifySolanaMemoBinding(b, {
            rpcUrl: rpc,
            signerAllowlist: allowlist,
            artifactHashHex,
            fetchImpl: _test?.fetchImpl || undefined, // gates inject a mock; runtime uses global fetch
            workerSide: !_test?.fetchImpl,            // SSRF posture applies to real endpoints only
          });
        } catch (e) {
          r = { ok: false, verdict: 'error', reasons: ['verification error: ' + (e.message || String(e))], caveats: [] };
        }
      }
      results.push({
        type: 'solana-memo',
        valid: r.ok,
        verdict: r.verdict,
        tsa: b.cluster || '',
        gen_time: Number.isInteger(r.blockTime) ? new Date(r.blockTime * 1000).toISOString() : null,
        policy_oid: null,
        serial: null,
        cluster: b.cluster || null,
        slot: r.slot ?? null,
        signature: b.signature || null,
        signer: b.signer || null,
        signer_pinned: r.signerPinned === true,
        memo_matched: r.memoMatched === true,
        rpc: r.rpc || null,
        reasons: r.reasons || [],
        caveats: r.caveats || [],
      });

    } else if (b.type === 'evm-eas-timestamp') {
      // Verification-only EVM EAS leg, same discipline as solana-memo: the
      // caller names the RPC (evm_rpc), the Worker only reads — eth_chainId,
      // then eth_call getTimestamp(bytes32) at finalized against the
      // per-chain allowlisted EAS contract. Without evm_rpc the entry is
      // invalid with a reason, never an error. Ledger-ordering evidence only:
      // no signer exists on an EAS stamp, first writer wins.
      const rpc = typeof args.evm_rpc === 'string' ? args.evm_rpc.trim() : '';
      let r = null;
      if (!rpc) {
        r = {
          ok: false, verdict: 'invalid',
          reasons: ['evm-eas-timestamp requires evm_rpc: an Ethereum JSON-RPC endpoint chosen by the verifier (this type has no offline verification)'],
          caveats: [],
        };
      } else {
        try {
          r = await verifyEvmEasBinding(b, {
            rpcUrl: rpc,
            artifactHashHex,
            fetchImpl: _test?.fetchImpl || undefined, // gates inject a mock; runtime uses global fetch
            workerSide: !_test?.fetchImpl,            // SSRF posture applies to real endpoints only
          });
        } catch (e) {
          r = { ok: false, verdict: 'error', reasons: ['verification error: ' + (e.message || String(e))], caveats: [] };
        }
      }
      results.push({
        type: 'evm-eas-timestamp',
        valid: r.ok,
        verdict: r.verdict,
        tsa: evmChainName(b.chain_id) || '',
        gen_time: Number.isInteger(r.timestamp) ? new Date(r.timestamp * 1000).toISOString() : null,
        policy_oid: null,
        serial: null,
        chain_id: b.chain_id ?? null,
        contract: (typeof b.contract === 'string' ? b.contract.toLowerCase() : null),
        timestamp_on_chain: Number.isInteger(r.timestamp) ? r.timestamp : null,
        timestamp_claimed: Number.isInteger(b.timestamp) ? b.timestamp : null,
        tx_hash: b.tx_hash || null,
        block_number: b.block_number ?? null,
        independence_class: 'single-chain-ledger',
        rpc: r.rpc || null,
        reasons: r.reasons || [],
        caveats: r.caveats || [],
      });

    } else {
      results.push({
        type: b.type || 'unknown',
        valid: false,
        tsa: b.log_origin || '',
        gen_time: null,
        policy_oid: null,
        serial: null,
        reasons: ['unsupported binding type: ' + (b.type || 'unknown')],
      });
    }
  }

  return { results };
}

// ---------------------------------------------------------------------------
// MCP tool: anchor_batch
// ---------------------------------------------------------------------------

async function toolAnchorBatch(args, callerIp, env) {
  const rawHashes = Array.isArray(args.hashes) ? args.hashes : [];
  if (rawHashes.length < 2 || rawHashes.length > 1024) {
    return { error: 'hashes must be an array of 2..1024 items' };
  }
  const stripped = [];
  for (const h of rawHashes) {
    const raw = String(h).replace(/^sha256:/, '').toLowerCase().trim();
    if (!/^[0-9a-f]{64}$/.test(raw)) {
      return { error: 'each hash must be a 64-hex SHA-256 digest, optionally prefixed with sha256:. Bad value: ' + h };
    }
    stripped.push(raw);
  }

  const authorities = Array.isArray(args.authorities) ? args.authorities : ['sigstore'];
  if (authorities.length === 0) {
    return { error: 'authorities must be a non-empty array' };
  }
  const unknown = authorities.filter((a) => !AUTHORITY_META.some((m) => m.id === a));
  if (unknown.length > 0) {
    return { error: 'unknown authorities: ' + unknown.join(', ') };
  }

  // One rate-limit token for the whole batch (one TSA call per batch is the point).
  if (env.RELAY_LIMITER) {
    const { success } = await env.RELAY_LIMITER.limit({ key: callerIp });
    if (!success) {
      return { error: 'Rate limit: 4 anchor requests per minute per IP. Wait and retry.' };
    }
  }

  // Build RFC 6962 Merkle tree over the input digests.
  const rawDigests = stripped.map(hexToBytes);
  let batch;
  try {
    batch = await buildMerkleBatch(rawDigests);
  } catch (e) {
    return { error: 'Merkle tree build failed: ' + (e.message || String(e)) };
  }

  // Anchor the ROOT (one TSA call for the entire batch).
  const { anchor_bindings, failures } = await stampWithAuthorities(batch.rootHex, authorities);

  return {
    root: 'sha256:' + batch.rootHex,
    anchor_bindings,
    entries: batch.entries.map((e, i) => ({
      hash: 'sha256:' + stripped[i],
      merkle_inclusion: e,
    })),
    failures,
  };
}

// ---------------------------------------------------------------------------
// OTS calendar URL allowlist (upgrade_ots_proof SSRF guard)
// ---------------------------------------------------------------------------
//
// The calendar `url` upgraded below is decoded straight out of caller-supplied
// OTS proof bytes (parseOtsPending, above) — untrusted end to end. An
// unauthenticated GET to an attacker-chosen URL is a reachability oracle
// (cloud metadata endpoints, internal services), so every field is treated as
// hostile: a URL that fails to parse, uses a non-https scheme, resolves to a
// private/link-local/loopback literal, or names a host outside the pinned OTS
// calendar allowlist is rejected before any fetch is attempted — never passed
// through.

function isPrivateOrLoopbackHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === 'localhost') return true;
  const v4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const a = Number(v4[1]), b = Number(v4[2]);
    return a === 10 ||                         // 10.0.0.0/8
      (a === 172 && b >= 16 && b <= 31) ||      // 172.16.0.0/12
      (a === 192 && b === 168) ||               // 192.168.0.0/16
      (a === 169 && b === 254) ||               // 169.254.0.0/16 (link-local + cloud metadata)
      a === 127 ||                              // 127.0.0.0/8
      a === 0;                                  // 0.0.0.0/8
  }
  // IPv6 literals — URL exposes hostname unbracketed, e.g. "::1", "fe80::1".
  if (h === '::1' || h === '::') return true;
  if (h.startsWith('fe8') || h.startsWith('fe9') || h.startsWith('fea') || h.startsWith('feb')) return true; // fe80::/10
  if (h.startsWith('fc') || h.startsWith('fd')) return true; // fc00::/7
  return false;
}

function isAllowedOtsCalendarUrl(urlString) {
  let u;
  try {
    u = new URL(urlString);
  } catch {
    return false; // malformed URL -> reject, never a passthrough
  }
  if (u.protocol !== 'https:') return false;
  const host = u.hostname.toLowerCase();
  if (isPrivateOrLoopbackHost(host)) return false; // belt and braces, even if it somehow matched below
  const exactMember = OTS_CALENDARS.some((cal) => {
    try { return new URL(cal).hostname.toLowerCase() === host; } catch { return false; }
  });
  if (exactMember) return true;
  return OTS_CALENDAR_SUFFIXES.some((suffix) => host.endsWith(suffix));
}

// ---------------------------------------------------------------------------
// MCP tool: upgrade_ots_proof
// ---------------------------------------------------------------------------

// OTS-CONFIRM-BITCOIN-TAG-1: a calendar response "confirms" only when its
// bytes parse, under the relay's existing OTS parser (parseOtsPending — its
// logic is untouched), to an attestation carrying the Bitcoin block-header
// tag 0588960d73d71901. Calendars answer GET /timestamp/<commitment> with a
// serialized timestamp SUBTREE, which has no detached-file header, so the
// subtree is wrapped in the minimal header the parser expects (magic +
// version byte + SHA-256 op + the proof's own file hash) before parsing.
// Unparseable bytes, pending-only subtrees, empty bodies and bare HTTP 200s
// all parse to no Bitcoin attestation → false (the proof stays pending). The
// parser yields no block height, so none is surfaced.
async function calendarBytesCarryBitcoinAttestation(bytes, fileHashHex) {
  try {
    const header = new Uint8Array(OTS_MAGIC.length + 2 + 32);
    header.set(OTS_MAGIC, 0);
    header[OTS_MAGIC.length] = 0x01; // standard version byte
    header[OTS_MAGIC.length + 1] = 0x08; // SHA-256 hash op
    header.set(hexToBytes(fileHashHex), OTS_MAGIC.length + 2);
    const wrapped = new Uint8Array(header.length + bytes.length);
    wrapped.set(header);
    wrapped.set(bytes, header.length);
    const parsed = await parseOtsPending(wrapped);
    return parsed.completedBranches.length > 0;
  } catch {
    return false; // unparseable response bytes are never a confirmation
  }
}

async function toolUpgradeOtsProof(args, callerIp, env) {
  let proofB64;
  if (typeof args.proof === 'string') {
    proofB64 = args.proof;
  } else if (args.binding?.type === 'opentimestamps' && typeof args.binding?.proof === 'string') {
    proofB64 = args.binding.proof;
  } else {
    return { error: 'Provide proof (base64 OTS proof bytes) or binding (opentimestamps type with proof field)' };
  }

  let proofBytes;
  try {
    proofBytes = base64ToBytes(proofB64);
  } catch {
    return { error: 'proof is not valid base64' };
  }

  let parsed;
  try {
    parsed = await parseOtsPending(proofBytes);
  } catch (e) {
    return { error: 'Cannot parse OTS proof: ' + (e.message || String(e)) };
  }

  const { fileHashHex, pendingBranches, completedBranches } = parsed;
  const calendarUrls = pendingBranches.map((b) => b.url);

  if (completedBranches.length > 0) {
    // Already a Bitcoin attestation in the proof (completed before this call).
    return {
      status: 'completed',
      calendar_urls: calendarUrls,
      proof_upgraded: false,
      note: 'proof already contains a Bitcoin attestation; returned bytes are the original proof, unchanged',
      binding: {
        type: 'opentimestamps',
        anchored_hash: 'sha256:' + fileHashHex,
        log_origin: 'bitcoin',
        proof: proofB64,
      },
    };
  }

  if (pendingBranches.length === 0) {
    return { error: 'No pending branches found in OTS proof' };
  }

  // Same per-IP budget as the other outbound-fetching tools (anchor_hash,
  // anchor_batch, /relay/*) — this path had none, making it an unlimited
  // reachability oracle even after the allowlist below.
  if (env?.RELAY_LIMITER) {
    const { success } = await env.RELAY_LIMITER.limit({ key: callerIp });
    if (!success) {
      return { error: 'Rate limit: 4 requests per minute per IP. Wait and retry.' };
    }
  }

  // Try to confirm each branch by querying its calendar. Only branches whose
  // URL is on the pinned OTS calendar allowlist are ever fetched — anything
  // else is skipped with no network call (SSRF guard, see isAllowedOtsCalendarUrl).
  //
  // OTS-CONFIRM-BITCOIN-TAG-1: a response confirms only when its bytes parse,
  // under the relay's own OTS parser, to an attestation carrying the Bitcoin
  // block-header tag 0588960d73d71901. A bare HTTP 200, an empty body, a stub,
  // or a pending-only subtree is never confirmation — the tool keeps looking
  // and otherwise reports pending.
  let firstConfirmed = null;
  let anyAllowed = false;
  for (const { url, commitmentHex } of pendingBranches) {
    if (!isAllowedOtsCalendarUrl(url)) continue;
    anyAllowed = true;
    let bytes = null;
    try {
      const res = await fetch(url + '/timestamp/' + commitmentHex, {
        method: 'GET',
        signal: AbortSignal.timeout(15_000),
      });
      if (res.ok) {
        const body = await res.arrayBuffer();
        if (body.byteLength > 0) bytes = new Uint8Array(body);
      }
    } catch { /* calendar timeout/unavailable — try next */ }
    if (!bytes) continue;
    if (await calendarBytesCarryBitcoinAttestation(bytes, fileHashHex)) {
      firstConfirmed = { url };
      break;
    }
  }

  if (!anyAllowed) {
    return { error: 'No calendar URL in this proof is on the pinned OTS calendar allowlist.' };
  }

  if (!firstConfirmed) {
    return { status: 'pending', calendar_urls: calendarUrls, proof_upgraded: false };
  }

  // Confirmation oracle, NOT an upgrade (ANCHOR-WORKER-OTS-FORMAT-FIX-1, choice
  // (b), tightened by OTS-CONFIRM-BITCOIN-TAG-1): "confirmed" means the
  // calendar's returned bytes parsed to a Bitcoin block-header attestation —
  // the anchored hash is anchored in a Bitcoin block header. The proof bytes
  // below are the ORIGINAL pending bytes, unchanged — merging the calendar's
  // returned timestamp subtree needs a full OTS client (`ots upgrade` or the
  // OpenTimestamps library), which callers must run themselves.
  return {
    status: 'completed',
    calendar_urls: calendarUrls,
    confirmed_by_calendar: firstConfirmed.url,
    proof_upgraded: false,
    note: 'the calendar response parsed to a Bitcoin attestation (block-header tag 0588960d73d71901), so this hash is anchored in a Bitcoin block header; the returned proof is the original pending proof, unchanged — run a full OpenTimestamps client (e.g. `ots upgrade`) to merge the attestation into the file',
    binding: {
      type: 'opentimestamps',
      anchored_hash: 'sha256:' + fileHashHex,
      log_origin: 'bitcoin',
      proof: proofB64,
    },
  };
}

// ---------------------------------------------------------------------------
// MCP tool: list_anchor_authorities
// ---------------------------------------------------------------------------

async function toolListAnchorAuthorities(env) {
  let health = {};
  try {
    const r = await env.ASSETS.fetch(
      new Request('https://anchor.ainumbers.co/status/tsa-health.json'),
    );
    if (r.ok) health = await r.json();
  } catch { /* health file unavailable; default to null */ }

  return AUTHORITY_META.map((m) => ({
    id: m.id,
    name: m.name,
    kind: m.kind,
    cost: m.cost,
    notes: m.notes,
    healthy: health[m.id]?.status === 'ok'
      ? true
      : health[m.id]?.status === 'degraded' ? false : null,
  }));
}

// ---------------------------------------------------------------------------
// MCP tool: create_signature_envelope
// ---------------------------------------------------------------------------

async function toolCreateSignatureEnvelope(args, callerIp, env) {
  const rawDigest = (args.doc_digest || '').replace(/^sha256:/, '').toLowerCase().trim();
  if (!/^[0-9a-f]{64}$/.test(rawDigest)) {
    return { error: 'doc_digest must be a 64-hex SHA-256 digest, optionally prefixed with sha256:' };
  }
  const docDigest = 'sha256:' + rawDigest;
  const parties = Array.isArray(args.parties) ? args.parties : [];
  const message = typeof args.message === 'string' ? args.message : '';

  const envelope = createEnvelope({ docDigest, parties, message });

  const requestEvent = {
    event_type: 'request_created',
    envelope_id: envelope.envelope_id,
    doc_digest: envelope.doc_digest,
    created_at: envelope.created_at,
  };
  const eventHex = await hashEvent(requestEvent);

  const anchorResult = await toolAnchorHash(
    { hash: eventHex, authorities: ['sigstore'] },
    callerIp,
    env,
  );

  const sign_url =
    'https://anchor.ainumbers.co/sign/sign.html#h=' + rawDigest + '&e=' + envelope.envelope_id;

  return {
    envelope_id: envelope.envelope_id,
    sign_url,
    request_binding: {
      ...requestEvent,
      event_hash: 'sha256:' + eventHex,
      anchor_bindings: anchorResult.anchor_bindings ?? [],
      anchor_failures: anchorResult.failures ?? [],
    },
  };
}

// ---------------------------------------------------------------------------
// MCP tool: verify_signature_envelope
// ---------------------------------------------------------------------------

async function toolVerifySignatureEnvelope(args) {
  const rawDigest = (args.doc_digest || '').replace(/^sha256:/, '').toLowerCase().trim();
  if (!/^[0-9a-f]{64}$/.test(rawDigest)) {
    return { error: 'doc_digest must be a 64-hex SHA-256 digest, optionally prefixed with sha256:' };
  }
  const docDigest = 'sha256:' + rawDigest;

  if (!Array.isArray(args.signatures) || args.signatures.length === 0) {
    return { error: 'signatures must be a non-empty array' };
  }

  const per_signature = [];
  let overallValid = true;

  for (const sig of args.signatures) {
    if (!sig.assertion || !sig.credential_pubkey) {
      per_signature.push({
        valid: false,
        signer: sig.signer ?? null,
        role: sig.role ?? null,
        reason: 'Missing assertion or credential_pubkey',
      });
      overallValid = false;
      continue;
    }

    // Extract and verify the signing message embedded in the assertion challenge.
    let signingMessage;
    try {
      const cdjBytes = apBase64ToBytes(sig.assertion.clientDataJSON);
      const cd = JSON.parse(new TextDecoder().decode(cdjBytes));
      const challengeBytes = apBase64ToBytes(cd.challenge);
      signingMessage = new TextDecoder().decode(challengeBytes);
      const msgObj = JSON.parse(signingMessage);
      const claimedDigest = msgObj.doc_digest || '';
      if (claimedDigest !== docDigest && claimedDigest !== rawDigest) {
        per_signature.push({
          valid: false,
          signer: sig.signer ?? null,
          role: sig.role ?? null,
          reason: 'doc_digest in signing message does not match: expected ' + docDigest + ', got ' + claimedDigest,
        });
        overallValid = false;
        continue;
      }
    } catch (e) {
      per_signature.push({
        valid: false,
        signer: sig.signer ?? null,
        role: sig.role ?? null,
        reason: 'Cannot extract signing message from assertion: ' + (e.message || String(e)),
      });
      overallValid = false;
      continue;
    }

    // Verify the WebAuthn assertion (reuses AM-2 verifyAssertion; verify parity).
    const result = await verifyAssertion(
      sig.assertion,
      sig.credential_pubkey,
      signingMessage,
      null, // origin check skipped for agent-side verification
    );

    per_signature.push({
      valid: result.ok,
      signer: sig.signer ?? null,
      role: sig.role ?? null,
      evidence_strength: result.evidenceStrength ?? null,
      BE: result.BE ?? null,
      BS: result.BS ?? null,
      counter: result.counter ?? null,
      alg: result.alg ?? null,
      reason: result.reason ?? null,
    });
    if (!result.ok) overallValid = false;
  }

  // Verify anchor bindings (event timestamps); reuses toolVerifyAnchorBinding (verify parity).
  const per_event_time = [];
  if (Array.isArray(args.anchor_bindings) && args.anchor_bindings.length > 0) {
    const vr = await toolVerifyAnchorBinding({ anchors: { anchor_bindings: args.anchor_bindings } });
    per_event_time.push(...(vr.results ?? []));
  }

  // JAdES B-T export for the first valid signature (reuses AM-2 buildJadesBT).
  let jades_bt = null;
  if (args.export_format === 'jades' || args.export_format === 'all') {
    const validIdx = per_signature.findIndex((s) => s.valid);
    const tstBinding = (args.anchor_bindings || []).find((b) => b.type === 'rfc3161-tst' && b.proof);
    if (validIdx !== -1 && tstBinding) {
      try {
        const validSig = args.signatures[validIdx];
        const sigResult = per_signature[validIdx];
        const cdjBytes = apBase64ToBytes(validSig.assertion.clientDataJSON);
        const cd = JSON.parse(new TextDecoder().decode(cdjBytes));
        const smBytes = apBase64ToBytes(cd.challenge);
        const signingMsg = new TextDecoder().decode(smBytes);
        const msgObj = JSON.parse(signingMsg);

        jades_bt = await buildJadesBT({
          assertion: validSig.assertion,
          spkiPublicKey: validSig.credential_pubkey,
          signingMessage: signingMsg,
          docDigest,
          signedAt: msgObj.signed_at ?? new Date().toISOString(),
          anchorBindings: args.anchor_bindings,
          evidenceStrength: sigResult.evidence_strength ?? 'device_bound',
          BE: sigResult.BE ?? false,
          BS: sigResult.BS ?? false,
          counter: sigResult.counter ?? 0,
        });
      } catch (e) {
        jades_bt = { error: 'JAdES build failed: ' + (e.message || String(e)) };
      }
    }
  }

  const output = { valid: overallValid, per_signature, per_event_time };
  if (jades_bt !== null) output.jades_bt = jades_bt;
  return output;
}

// ---------------------------------------------------------------------------
// MCP tool: verify_escalation_closure  (OCG SPEC.md §22.8.4)
// ---------------------------------------------------------------------------
// Verifies that an OPEN escalation record (§22.8.3) has been CLOSED by a valid,
// countersigned closure artifact. Canonicalization note: the escalation-record hash is
// recomputed with the SAME canonicalization as the compute worker's kernels/_hash.mjs.
// Since worker PR #427 run_chain orders array-index member names per RFC 8785 (JCS,
// via the vendored jcsStringify — one implementation, never a second copy), so the
// PRIMARY hash is `jcsStringify(preimage)`; records produced by the older JavaScript
// enumeration order get a legacy-order retry, reported as the distinct verdict
// 'valid-legacy-order' with valid: false (fail-closed for existing callers). The signed
// subset is EXACTLY { mandate_hash?, decision, halted_steps } — opened_at (wall-clock)
// is excluded.

// pre-2026-09-30 JavaScript enumeration order; used only for the legacy-order retry.
function legacyCanonEsc(v) {
  return Array.isArray(v)
    ? v.map(legacyCanonEsc)
    : (v && typeof v === 'object')
      ? Object.keys(v).sort().reduce((o, k) => (o[k] = legacyCanonEsc(v[k]), o), {})
      : v;
}
async function sha256HexOfStr(s) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return bytesHex(new Uint8Array(buf));
}
// Both orderings of the escalation-record preimage, each SHA-256 hex:
//   rfc8785 — jcsStringify(preimage)   (RFC 8785 / JCS, current)
//   legacy  — JSON.stringify(legacyCanonEsc(preimage))  (pre-2026-09-30 order)
async function escalationRecordHashes(preimage) {
  return {
    rfc8785: await sha256HexOfStr(jcsStringify(preimage)),
    legacy: await sha256HexOfStr(JSON.stringify(legacyCanonEsc(preimage))),
  };
}

async function toolVerifyEscalationClosure(args) {
  const rec = args.escalation_record;
  const closure = args.closure;
  if (!rec || typeof rec !== 'object') return { error: 'escalation_record (the open record) is required' };
  if (!closure || typeof closure !== 'object') return { error: 'closure is required' };
  if (!rec.decision || !Array.isArray(rec.halted_steps)) {
    return { error: 'escalation_record must carry decision and halted_steps (§22.8.3)' };
  }

  const checks = [];

  // 1) Recompute the escalation-record hash over the DETERMINISTIC subset only,
  //    under both orderings, and pick which one the closure was made over.
  const preimage = {};
  if (rec.mandate_hash != null) preimage.mandate_hash = rec.mandate_hash; // conditional-presence (§22.5/§22.8.3)
  preimage.decision = rec.decision;
  preimage.halted_steps = rec.halted_steps;
  const { rfc8785, legacy } = await escalationRecordHashes(preimage);
  const normHex = (s) => (s || '').replace(/^sha256:/, '').toLowerCase().trim();
  const closureHash = normHex(closure.record_hash);
  const recRecordHash = rec.record_hash == null ? null : normHex(rec.record_hash);
  const matchesClosureAndRec = (h) => h === closureHash && (recRecordHash == null || h === recRecordHash);
  let matchedHash;
  let canonicalization;
  if (matchesClosureAndRec(rfc8785)) { matchedHash = rfc8785; canonicalization = 'rfc8785'; }
  else if (matchesClosureAndRec(legacy)) { matchedHash = legacy; canonicalization = 'legacy-pre-2026-09-30'; }
  else { matchedHash = rfc8785; canonicalization = 'none'; }

  const recHashOk = matchedHash === closureHash
    && (recRecordHash == null || matchedHash === recRecordHash);
  checks.push({
    name: 'record_hash_recompute',
    ok: recHashOk,
    detail: recHashOk
      ? (canonicalization === 'legacy-pre-2026-09-30'
        ? 'matches the pre-2026-09-30 canonicalization (JavaScript enumeration order)'
        : matchedHash)
      : `recomputed rfc8785 ${rfc8785} / legacy ${legacy} != closure ${closureHash}`,
  });

  // 2) The closure envelope must bind THIS record hash (its signed doc_digest == record_hash).
  const env = closure.envelope || {};
  const envDigest = normHex(env.doc_digest);
  const bindOk = !!envDigest && envDigest === matchedHash;
  checks.push({
    name: 'envelope_binds_record_hash',
    ok: bindOk,
    detail: bindOk ? `sha256:${matchedHash}` : `envelope doc_digest ${envDigest || '(missing)'} != record_hash ${matchedHash}`,
  });

  // 3) The passkey signature must verify (reuse verify_signature_envelope — verify parity).
  //    The downloaded artifact uses snake_case; map to the verifier's shape.
  const a = env.assertion || {};
  const sigInput = {
    doc_digest: matchedHash,
    signatures: [{
      assertion: {
        authenticatorData: a.authenticatorData || a.authenticator_data,
        clientDataJSON: a.clientDataJSON || a.client_data_json,
        signature: a.signature,
      },
      credential_pubkey: env.credential_pubkey || env.spki_public_key,
      role: env.role,
    }],
    anchor_bindings: (env.signed_event_anchor && env.signed_event_anchor.anchor_bindings)
      || closure.anchor_bindings || env.anchor_bindings || [],
  };
  let sigRes;
  try {
    sigRes = await toolVerifySignatureEnvelope(sigInput);
  } catch (e) {
    sigRes = { valid: false, per_signature: [{ valid: false, reason: e.message || String(e) }], per_event_time: [] };
  }
  const sigOk = sigRes.valid === true;
  checks.push({ name: 'signature_valid', ok: sigOk, detail: sigRes.per_signature });

  // 4) The approver decision must be an accepted value (§22.8.4).
  const decOk = closure.decision === 'approve' || closure.decision === 'reject';
  checks.push({ name: 'decision_valid', ok: decOk, detail: closure.decision ?? null });

  const allChecksOk = recHashOk && bindOk && sigOk && decOk;
  // verdict: 'valid' only when every check passes AND the record hash matched under
  // RFC 8785 directly. A legacy-only match is 'valid-legacy-order' with valid: false
  // (fail-closed for existing callers); anything else is 'invalid'.
  const verdict = !allChecksOk
    ? 'invalid'
    : (canonicalization === 'rfc8785'
      ? 'valid'
      : (canonicalization === 'legacy-pre-2026-09-30' ? 'valid-legacy-order' : 'invalid'));
  const valid = verdict === 'valid';
  return {
    valid,
    complete: valid,
    verdict,
    canonicalization,
    decision: decOk ? closure.decision : null,
    record_hash: matchedHash,
    record_hash_rfc8785: rfc8785,
    per_event_time: sigRes.per_event_time || [],
    checks,
  };
}

// ---------------------------------------------------------------------------
// MCP tool schemas (JSON Schema for tools/list)
// ---------------------------------------------------------------------------

const MCP_TOOLS = [
  {
    name: 'anchor_batch',
    description:
      'Stamp a batch of SHA-256 hashes at one or more timestamp authorities using a single TSA call. Builds an RFC 6962 Merkle tree over the input hashes, anchors the tree root, and returns per-leaf inclusion proofs shaped as §20.1 merkle_inclusion. One batch consumes one rate-limit slot (4 per minute per IP). Callers attach the returned anchor_bindings plus each entry\'s merkle_inclusion to their artifact to prove it was included in the batch.',
    inputSchema: {
      type: 'object',
      properties: {
        hashes: {
          type: 'array',
          items: {
            type: 'string',
            description: 'SHA-256 digest as 64 hex characters or with a sha256: prefix.',
          },
          description: 'Array of 2..1024 SHA-256 hashes to batch-anchor.',
          minItems: 2,
          maxItems: 1024,
        },
        authorities: {
          type: 'array',
          items: {
            type: 'string',
            enum: ['sigstore', 'digicert', 'sectigo', 'freetsa', 'github', 'opentimestamps'],
          },
          description: 'One or more authority ids. Defaults to [sigstore] if omitted.',
          minItems: 1,
        },
      },
      required: ['hashes'],
      additionalProperties: false,
    },
  },
  {
    name: 'upgrade_ots_proof',
    description:
      'Confirmation check only: query the OpenTimestamps calendar server(s) referenced in a pending OTS proof and report whether any of their responses parses to a Bitcoin attestation (the OpenTimestamps Bitcoin block-header tag 0588960d73d71901), meaning the anchored hash is anchored in a Bitcoin block header. This tool does NOT modify the proof and does NOT merge a Bitcoin attestation into it — the returned proof is the original pending bytes, unchanged. To obtain a merged, upgraded .ots file, run a full OpenTimestamps client (e.g. `ots upgrade` or the OpenTimestamps library) against the proof. Returns status "completed" only when a calendar response parses to a Bitcoin block-header attestation; anything else — a bare HTTP 200, an empty or unparseable response, a pending-only response — reports "pending". Calendar timeouts are handled gracefully.',
    inputSchema: {
      type: 'object',
      properties: {
        proof: {
          type: 'string',
          description: 'Base64-encoded OTS proof bytes (pending or completed). Mutually exclusive with binding.',
        },
        binding: {
          type: 'object',
          description: 'An opentimestamps binding with a proof field. Mutually exclusive with proof.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'list_anchor_authorities',
    description:
      'Return the six supported timestamp authorities with live health status. Each entry includes id, name, kind (rfc3161 or opentimestamps), cost, notes, and a healthy flag from the most recent smoke test.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'anchor_hash',
    description:
      'Stamp a SHA-256 hash at one or more timestamp authorities and return OCG v0.7 section 20 anchor_bindings. The hash is 64 hex characters, optionally prefixed with sha256:. The Worker calls authorities directly with no CORS constraint. Nothing is stored. Rate-limited at 4 requests per minute per IP. Sectigo requires 15-second pacing; requests are spaced automatically.',
    inputSchema: {
      type: 'object',
      properties: {
        hash: {
          type: 'string',
          description: 'SHA-256 digest as 64 hex characters or with a sha256: prefix.',
        },
        authorities: {
          type: 'array',
          items: {
            type: 'string',
            enum: ['sigstore', 'digicert', 'sectigo', 'freetsa', 'github', 'opentimestamps'],
          },
          description: 'One or more authority ids from list_anchor_authorities.',
          minItems: 1,
        },
      },
      required: ['hash', 'authorities'],
      additionalProperties: false,
    },
  },
  {
    name: 'verify_anchor_binding',
    description:
      'Verify one or more anchor bindings against pinned TSA roots. Accepts a single binding, an anchors object with anchor_bindings array, or a full OCG artifact. Returns results with valid, tsa, gen_time, policy_oid, serial, and reasons for each binding. When a binding carries a merkle_inclusion object (§20.1 batch anchoring), additionally reconstructs the Merkle root from the leaf and path and confirms it equals the anchored_hash. Adds a renewal advisory with earliest certificate expiry and re-anchor advice. OpenTimestamps bindings return pending status until Bitcoin confirms. Sigsum c2sp-tlog-proof-v1 bindings are verified offline against the pinned log and witness keys and carry a four-valued verdict: ok, below-quorum, log-only (structurally sound but no witness in the sigsum-generic-2025-1 quorum cosigned the checkpoint), or invalid, with a witness_quorum object giving the policy, threshold, cosigned count and whether quorum was met. A c2sp-tlog-pending-v1 binding returns verdict pending rather than an error. A solana-memo binding (OCG §20.4, verification-only) carries verdict ok or invalid and verifies via the solana_rpc endpoint the CALLER chooses: the Worker reads getTransaction at finalized commitment and confirms the memo data equals the anchored hash (or §20.1 Merkle root), the slot matches, and the recorded signer signed the transaction; it is ledger-ordering evidence like a Bitcoin OTS commitment, never an RFC 3161 token, and needs solana_rpc because the type has no offline verification. An evm-eas-timestamp binding (verification-only) verifies via the evm_rpc endpoint the CALLER chooses: the Worker reads eth_chainId (it must equal the binding chain id), then eth_call getTimestamp(bytes32) at the finalized block tag against the EAS contract allowlisted for that chain, and confirms the stored uint64 first-writer time is nonzero and no later than the binding timestamp. Only the allowlisted contracts per chain_id (Ethereum mainnet, Optimism, Base mainnet, Base Sepolia, pinned from the claims registry) are ever called; any other contract or chain is invalid before any request is sent. The binding carries independence_class single-chain-ledger: it is one chain ledger ordering, records no signer (EAS stores only a time against a hash), first writer wins, and it is never an RFC 3161 token and never evidence of who wrote the hash.',
    inputSchema: {
      type: 'object',
      properties: {
        binding: {
          type: 'object',
          description: 'A single rfc3161-tst, opentimestamps, c2sp-tlog-proof-v1, c2sp-tlog-pending-v1, solana-memo or evm-eas-timestamp binding.',
        },
        anchors: {
          type: 'object',
          description: 'Object with anchor_bindings array (anchors.json format).',
        },
        artifact: {
          type: 'object',
          description: 'Full OCG artifact with anchor_bindings array at the top level.',
        },
        artifact_hash: {
          type: 'string',
          description: 'Optional. The artifact\'s own SHA-256 hash (sha256:-prefixed or 64 hex). When provided and the binding has merkle_inclusion, the verifier confirms merkle_inclusion.leaf equals this value.',
        },
        solana_rpc: {
          type: 'string',
          description: 'Solana JSON-RPC endpoint (https, public hostname) chosen by the verifier. REQUIRED for solana-memo bindings (OCG §20.4): the Worker performs a read-only getTransaction at finalized commitment against it and stores nothing. Without it a solana-memo binding verifies as invalid with a missing-RPC reason.',
        },
        evm_rpc: {
          type: 'string',
          description: 'Ethereum JSON-RPC endpoint (https, public hostname) chosen by the verifier. REQUIRED for evm-eas-timestamp bindings: the Worker performs read-only eth_chainId and eth_call getTimestamp(bytes32) at the finalized block tag against the EAS contract allowlisted for the binding chain_id, and stores nothing. Without it an evm-eas-timestamp binding verifies as invalid with a missing-RPC reason. The endpoint receives the queried hash.',
        },
        signer_allowlist: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional published allowlist of base58 anchor signer pubkeys for solana-memo bindings. When provided, a binding whose signer is not on the list fails. Without it a solana-memo binding can still verify and carries an explicit unpinned-signer caveat (anyone can write the same memo).',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'create_signature_envelope',
    description:
      'Create a signature envelope for a document hash. The sender supplies the SHA-256 digest of the document, the intended signing parties, and an optional message. The tool anchors the request event at Sigstore and returns an envelope identifier, a deep-link URL the sender delivers to the signer, and a timestamped request binding. The document never leaves the sender device. Nothing is stored.',
    inputSchema: {
      type: 'object',
      properties: {
        doc_digest: {
          type: 'string',
          description: 'SHA-256 digest of the document as 64 hex characters, optionally prefixed with sha256:.',
        },
        parties: {
          type: 'array',
          items: { type: 'string' },
          description: 'Names or identifiers of the intended signing parties.',
        },
        message: {
          type: 'string',
          description: 'Optional message or context for the signing request.',
        },
      },
      required: ['doc_digest'],
      additionalProperties: false,
    },
  },
  {
    name: 'verify_signature_envelope',
    description:
      'Verify one or more passkey signatures on a document hash together with their event timestamps. Each signature entry carries the WebAuthn assertion, the signer credential public key as base64-encoded SPKI bytes, and optional signer metadata. The tool checks the ECDSA signature against the credential public key, confirms the challenge in clientDataJSON encodes the correct document hash and envelope context, and grades evidence strength as device_bound or synced from the authenticator flags. Anchor bindings are verified against pinned TSA roots using the same logic as verify_anchor_binding. Set export_format to jades to receive a JAdES B-T receipt for the first valid signature.',
    inputSchema: {
      type: 'object',
      properties: {
        doc_digest: {
          type: 'string',
          description: 'SHA-256 digest of the document as 64 hex characters, optionally prefixed with sha256:.',
        },
        signatures: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              assertion: {
                type: 'object',
                description: 'WebAuthn GetAssertion response with authenticatorData, clientDataJSON, and signature fields (all base64).',
                properties: {
                  authenticatorData: { type: 'string' },
                  clientDataJSON: { type: 'string' },
                  signature: { type: 'string' },
                },
                required: ['authenticatorData', 'clientDataJSON', 'signature'],
              },
              credential_pubkey: {
                type: 'string',
                description: 'Credential public key as base64-encoded SPKI bytes from the WebAuthn registration.',
              },
              signer: { type: 'string', description: 'Signer name or identifier.' },
              role: { type: 'string', description: 'Signer role, such as sender or recipient.' },
            },
            required: ['assertion', 'credential_pubkey'],
          },
          description: 'One or more signature entries to verify.',
          minItems: 1,
        },
        anchor_bindings: {
          type: 'array',
          description: 'Optional anchor bindings from the request or signing events, verified for event timestamps. A solana-memo or evm-eas-timestamp binding here returns invalid with a missing-RPC reason (this tool has no solana_rpc or evm_rpc input); verify it through verify_anchor_binding, where the verifier names the RPC.',
        },
        export_format: {
          type: 'string',
          enum: ['none', 'jades', 'all'],
          description: 'Set to jades or all to include a JAdES B-T receipt for the first valid signature in the response.',
        },
      },
      required: ['doc_digest', 'signatures'],
      additionalProperties: false,
    },
  },
  {
    name: 'verify_escalation_closure',
    description:
      'Verify that an OpenChainGraph escalation record (SPEC.md §22.8) has been closed by a valid countersigned closure. An escalate gate halts a chain run and opens an escalation record; it closes only when an approver passkey-signs the record hash through Anchorproof. This tool recomputes the escalation-record hash from its deterministic subset (mandate_hash if present, the triggering decision, and the halted steps; the wall-clock opened_at is excluded), confirms the closure envelope binds that exact hash, verifies the passkey signature and its anchor timestamps with the same logic as verify_signature_envelope, and confirms the approver decision is approve or reject. Returns valid true only when every check passes. Mutating the record, the halted steps, or the mandate binding makes the recomputed hash diverge and the closure invalid.',
    inputSchema: {
      type: 'object',
      properties: {
        escalation_record: {
          type: 'object',
          description: 'The open escalation record (§22.8.3). Must carry decision (the triggering gate decision object) and halted_steps (array of step ids); mandate_hash if the run was mandate-bound. opened_at is ignored.',
          properties: {
            mandate_hash: { type: 'string' },
            decision: { type: 'object' },
            halted_steps: { type: 'array', items: { type: 'string' } },
            record_hash: { type: 'string' },
          },
          required: ['decision', 'halted_steps'],
        },
        closure: {
          type: 'object',
          description: 'The closure artifact (§22.8.4): the record_hash that was signed, the approver decision, and the Anchorproof signature envelope binding that hash.',
          properties: {
            record_hash: { type: 'string', description: 'The escalation-record hash the envelope signs, 64 hex, optionally sha256: prefixed.' },
            decision: { type: 'string', enum: ['approve', 'reject'], description: 'Approver decision.' },
            envelope: { type: 'object', description: 'The Anchorproof signature artifact (doc_digest, assertion, credential public key, signed_event_anchor).' },
            anchor_bindings: { type: 'array', description: 'Optional anchor bindings if not carried inside envelope.signed_event_anchor.' },
          },
          required: ['record_hash', 'decision', 'envelope'],
        },
      },
      required: ['escalation_record', 'closure'],
      additionalProperties: false,
    },
  },
];

// ---------------------------------------------------------------------------
// MCP request handler
// ---------------------------------------------------------------------------

async function handleMcp(request, env) {
  const baseCors = getMcpCors(request);
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: baseCors });
  }
  // Protocol-level sessions and the GET stream endpoint are REMOVED (SEP-2567). GET and
  // DELETE on /mcp are 405. An inbound Mcp-Session-Id is ignored and never echoed, and
  // Last-Event-ID is ignored (streams are not resumable) — both are already true here by
  // construction: this worker reads neither header and mints no session id anywhere, and
  // the CORS blocks above expose no headers at all, so there is nothing to advertise away.
  if (request.method !== 'POST') {
    return textResponse(405, 'POST only.', { ...baseCors, Allow: 'POST, OPTIONS' });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return mcpError(null, -32700, 'Parse error: body must be JSON', baseCors);
  }

  const { jsonrpc, id, method, params } = body;
  if (jsonrpc !== '2.0') {
    return mcpError(id ?? null, -32600, 'Invalid Request: jsonrpc must be "2.0"', baseCors);
  }

  // Version selection. A client may name its version three ways, and the two groups mean
  // DIFFERENT things — conflating them is the ANCHOR-MCP-NEGOTIATE-1 defect:
  //
  //   • ASSERTION path — the MCP-Protocol-Version header or
  //     _meta['io.modelcontextprotocol/protocolVersion']. Per `ver` §Protocol Version
  //     Header the version there is ALREADY NEGOTIATED, so naming one we do not implement
  //     is a client error: -32022 + HTTP 400 with data.supported. Unchanged.
  //   • NEGOTIATION path — params.protocolVersion on `initialize`. Lifecycle §Initialization
  //     makes initialize a PROPOSAL, not an assertion: "If the server supports the requested
  //     protocol version, it MUST respond with the same version. Otherwise, the server MUST
  //     respond with another protocol version it supports" — and the CLIENT decides whether
  //     to disconnect. A 400 here strands every client whose opening offer we do not happen
  //     to implement (measured: 2025-03-26 initialize got 400 + -32022 pre-fix) even though
  //     the whole point of the handshake is to find common ground. So an off-list
  //     initialize offer negotiates to MCP_PROTOCOL_VERSION and returns 200.
  //
  // Asserting nothing at all is still fine — an unversioned legacy client gets our default.
  // ⚠ A version we ECHO is always one we implement: negotiation only ever answers with
  // MCP_PROTOCOL_VERSION or a member of MCP_SUPPORTED_VERSIONS, never the client's offer.
  const assertedVersion = assertedProtocolVersion(request, body);
  const initializeOfferedVersion =
    method === 'initialize' ? params?.protocolVersion : undefined;

  // ERA SELECTION (§T0.3 Q4). Modern iff the client EXPLICITLY asserted the modern
  // revision — never by the server default falling through to it. `initialize` is the
  // legacy opening handshake and stays legacy-era regardless of what it asks for, so a
  // legacy client is never held to modern per-request rules.
  const modernEra = method !== 'initialize' && assertedVersion === MCP_PROTOCOL_VERSION;

  // ASSERTION path only. The initialize offer deliberately does NOT reach this.
  if (assertedVersion && !MCP_SUPPORTED_VERSIONS.includes(assertedVersion)) {
    return mcpError(
      id ?? null,
      -32022,
      'Unsupported protocol version: ' + assertedVersion,
      { ...baseCors, 'MCP-Protocol-Version': MCP_PROTOCOL_VERSION },
      400,
      { supported: MCP_SUPPORTED_VERSIONS, requested: assertedVersion },
    );
  }

  // Supported offer/assertion is echoed; an off-list initialize offer negotiates to ours.
  const requestedVersion = assertedVersion || initializeOfferedVersion || undefined;
  const negotiatedVersion =
    requestedVersion && MCP_SUPPORTED_VERSIONS.includes(requestedVersion)
      ? requestedVersion
      : MCP_PROTOCOL_VERSION;
  const cors = { ...baseCors, 'MCP-Protocol-Version': negotiatedVersion };

  // SEP-2243: the routing headers MUST agree with the body, and on a modern-era request
  // they MUST also be present. Either failure is -32020 + HTTP 400 — the final text uses
  // one code for missing, mismatched and invalid-character alike (§T0.3 Q1).
  const headerMismatch = validateMcpHeaders(request, body, modernEra);
  if (headerMismatch) {
    const detail = headerMismatch.reason === 'missing'
      ? `${headerMismatch.header} header is missing (REQUIRED for ${MCP_PROTOCOL_VERSION} requests)`
      : headerMismatch.bodyValue === null
        ? `${headerMismatch.header} header value '${headerMismatch.headerValue}' has an ${headerMismatch.reason}`
        : `${headerMismatch.header} header value '${headerMismatch.headerValue}' ${headerMismatch.reason} value '${headerMismatch.bodyValue}'`;
    return mcpError(id ?? null, -32020, `Header mismatch: ${detail}`, cors, 400);
  }

  // Per-request protocol fields. Required on every modern-era request; a missing one is
  // -32602 + HTTP 400. Legacy-era requests carry no _meta by definition and are exempt.
  if (modernEra) {
    const missingMeta = missingRequiredMeta(body);
    if (missingMeta.length > 0) {
      return mcpError(
        id ?? null,
        -32602,
        'Invalid params: request _meta is missing required field(s): ' + missingMeta.join(', '),
        cors,
        400,
        { missingFields: missingMeta },
      );
    }
  }

  // -32021 MissingRequiredClientCapability. Anchor requires no client capability for any
  // method today, so REQUIRED_CLIENT_CAPABILITIES is empty and this never fires. The
  // check is wired rather than omitted so that adding a capability-gated handler is a
  // one-line change and cannot forget the gate. ⛔ Not given a synthetic trigger.
  const REQUIRED_CLIENT_CAPABILITIES = [];
  if (modernEra) {
    const lacking = missingClientCapabilities(body, REQUIRED_CLIENT_CAPABILITIES);
    if (lacking.length > 0) {
      return mcpError(
        id ?? null,
        -32021,
        'Missing required client capability: ' + lacking.join(', '),
        cors,
        400,
        { requiredCapabilities: lacking },
      );
    }
  }

  if (method === 'initialize') {
    return mcpResult(id, {
      protocolVersion: negotiatedVersion,
      capabilities: MCP_CAPABILITIES,
      serverInfo: MCP_SERVER_INFO,
    }, cors);
  }

  // server/discover — "Servers MUST implement it" (spec 2026-07-28, server/discover).
  if (method === 'server/discover') {
    return mcpResult(id, {
      supportedVersions: MCP_SUPPORTED_VERSIONS,
      capabilities: MCP_CAPABILITIES,
      instructions:
        'Anchor Suite: timestamp and sign any SHA-256 hash at public timestamp authorities, ' +
        'bind anchors into OpenChainGraph section 20 anchor_bindings, and create or verify ' +
        'signature envelopes and escalation closures. No account, nothing stored.',
      _meta: { 'io.modelcontextprotocol/serverInfo': MCP_SERVER_INFO },
      ttlMs: 3_600_000,
      cacheScope: 'shared',
    }, cors);
  }

  if (method === 'notifications/initialized') {
    return new Response(null, { status: 204, headers: cors });
  }

  if (method === 'tools/list') {
    return mcpResult(id, { tools: MCP_TOOLS }, cors);
  }

  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments ?? {};
    const callerIp = request.headers.get('CF-Connecting-IP') || 'unknown';

    let toolResult;
    if (name === 'list_anchor_authorities') {
      toolResult = { result: await toolListAnchorAuthorities(env) };
    } else if (name === 'anchor_hash') {
      toolResult = await toolAnchorHash(args, callerIp, env);
    } else if (name === 'anchor_batch') {
      toolResult = await toolAnchorBatch(args, callerIp, env);
    } else if (name === 'verify_anchor_binding') {
      toolResult = await toolVerifyAnchorBinding(args);
    } else if (name === 'upgrade_ots_proof') {
      toolResult = await toolUpgradeOtsProof(args, callerIp, env);
    } else if (name === 'create_signature_envelope') {
      toolResult = await toolCreateSignatureEnvelope(args, callerIp, env);
    } else if (name === 'verify_signature_envelope') {
      toolResult = await toolVerifySignatureEnvelope(args);
    } else if (name === 'verify_escalation_closure') {
      toolResult = await toolVerifyEscalationClosure(args);
    } else {
      // Unknown TOOL name is -32602 (MCP-728 T2) -- distinct from -32601 "Method
      // not found" below, which is for an unrecognized JSON-RPC method itself.
      return mcpError(id, -32602, 'Unknown tool: ' + name, cors);
    }

    if (toolResult.error) {
      return mcpResult(id, {
        content: [{ type: 'text', text: JSON.stringify({ error: toolResult.error }) }],
        isError: true,
      }, cors);
    }

    const payload = toolResult.result !== undefined ? toolResult.result : toolResult;
    return mcpResult(id, {
      content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    }, cors);
  }

  // Unknown RPC method: "If the server does not implement the requested RPC method, it
  // MUST respond with 404 Not Found and a JSON-RPC error with code -32601" (spec
  // 2026-07-28, http §Protocol Version Header). The 404 is a MODERN-era status change —
  // a legacy client still gets its 200, since 2025-06-18 carried no such requirement and
  // a legacy stack may treat a 404 as "endpoint gone" rather than "method unknown".
  return mcpError(id ?? null, -32601, 'Method not found: ' + method, cors, modernEra ? 404 : 200);
}

// ---------------------------------------------------------------------------
// Relay handler
// ---------------------------------------------------------------------------

async function handleRelay(request, env) {
  const url = new URL(request.url);
  const key = url.pathname.slice('/relay/'.length);
  const upstream = RELAY_UPSTREAMS[key];

  if (!upstream) {
    return textResponse(
      404,
      'Unknown relay path. Valid: /relay/digicert, /relay/sectigo, /relay/freetsa.',
      RELAY_CORS,
    );
  }

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: RELAY_CORS });
  }
  if (request.method !== 'POST') {
    return textResponse(405, 'POST only.', RELAY_CORS);
  }

  const contentType = (request.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase();
  if (contentType !== 'application/timestamp-query') {
    return textResponse(415, 'Content-Type must be application/timestamp-query.', RELAY_CORS);
  }

  const body = await request.arrayBuffer();
  if (body.byteLength === 0) {
    return textResponse(400, 'Empty body. Send a DER-encoded RFC 3161 TimeStampReq.', RELAY_CORS);
  }
  if (body.byteLength > MAX_BODY_BYTES) {
    return textResponse(413, 'Body too large. TimeStampReq must be 2 KB or less.', RELAY_CORS);
  }

  if (env.RELAY_LIMITER) {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    const { success } = await env.RELAY_LIMITER.limit({ key: ip });
    if (!success) {
      const res = textResponse(429, 'Rate limit: 4 timestamps per minute per IP. Wait and retry.', RELAY_CORS);
      res.headers.set('Retry-After', '15');
      return res;
    }
  }

  let upstreamRes;
  try {
    upstreamRes = await fetch(upstream, {
      method: 'POST',
      headers: { 'Content-Type': 'application/timestamp-query' },
      body,
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    return textResponse(504, 'Timestamp authority did not answer within 25 seconds.', RELAY_CORS);
  }

  if (!upstreamRes.ok) {
    return textResponse(
      upstreamRes.status,
      'Timestamp authority returned HTTP ' + upstreamRes.status + '.',
      RELAY_CORS,
    );
  }

  const reply = await upstreamRes.arrayBuffer();
  return new Response(reply, {
    status: 200,
    headers: {
      'Content-Type': 'application/timestamp-reply',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...RELAY_CORS,
    },
  });
}

// ---------------------------------------------------------------------------
// Sigsum relay handler — GET session, GET get-tree-head /
// get-inclusion-proof/<size>/<hash>, POST add-leaf. ASCII text pass-through,
// no DER. On add-leaf the Worker mints a domain-bound Sigsum-Token header when
// the SIGSUM_TOKEN_PRIVATE_KEY_JWK secret is configured (see
// mintSigsumTokenHeader above) AND the request carries a valid first-party
// session artifact (see sealSigsumSession above). Without either, it submits
// tokenless into the shared bucket, exactly the pre-token behavior (see
// public/lib/sigsum.mjs for the rate-limit caveat that implies) — a tokenless
// submission is still forwarded and still lands in the log. The client never
// holds the token: it is replayable, so browser exposure would hand
// ainumbers.co's rate-limit budget to anyone (fix plan,
// research/2026-08-20-mcp-scan-and-sigsum-429.md §2).
// ---------------------------------------------------------------------------

// Daily add-leaf budget tracker. In-memory, per-isolate — a new isolate (cold
// start, different edge PoP) resets to zero, so this is a HINT, not the fact.
// It exists only to turn seasalp's raw 429 into a friendlier note; it must
// NEVER pre-block a submission the isolate merely predicts is over budget
// (SO #34c: our counter is a hint, seasalp's answer is the fact) — see the
// call site below, which always attempts upstream regardless of this count.
const SIGSUM_DAILY_BUDGET = 288;
const SIGSUM_BUDGET_WINDOW_MS = 24 * 60 * 60 * 1000;
let sigsumBudgetWindow = { start: 0, count: 0 };

function recordSigsumSubmission() {
  const now = Date.now();
  if (now - sigsumBudgetWindow.start > SIGSUM_BUDGET_WINDOW_MS) {
    sigsumBudgetWindow = { start: now, count: 0 };
  }
  sigsumBudgetWindow.count++;
  return sigsumBudgetWindow.count;
}

async function handleSigsumRelay(request, env) {
  const url = new URL(request.url);
  const subPath = url.pathname.slice('/relay/sigsum/'.length);

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: { ...RELAY_CORS, 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS' } });
  }

  if (env.RELAY_LIMITER) {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    const { success } = await env.RELAY_LIMITER.limit({ key: ip });
    if (!success) {
      const res = textResponse(429, 'Rate limit: 4 relay calls per minute per IP. Wait and retry.', RELAY_CORS);
      res.headers.set('Retry-After', '15');
      return res;
    }
  }

  // Mint a first-party session artifact for the page's own submissions. Open
  // by design (no accounts exist here); the value is the choke point, not the
  // check — see the session block above. Costs one of the caller's 4/min relay
  // calls, then serves every add-leaf for the artifact's TTL.
  if (request.method === 'GET' && subPath === 'session') {
    const session = await sealSigsumSession(env, request);
    return Response.json(
      { session, ttl_ms: session ? SIGSUM_SESSION_TTL_MS : 0, header: SIGSUM_SESSION_HEADER },
      {
        headers: {
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          ...RELAY_CORS,
        },
      },
    );
  }

  if (request.method === 'GET' && (subPath === 'get-tree-head' || subPath.startsWith('get-inclusion-proof/'))) {
    let upstreamRes;
    try {
      upstreamRes = await fetch(`${SIGSUM_LOG_URL}/${subPath}`, { signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS) });
    } catch {
      return textResponse(504, 'Sigsum log did not answer within 25 seconds.', RELAY_CORS);
    }
    const text = await upstreamRes.text();
    return new Response(text, {
      status: upstreamRes.status,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...RELAY_CORS },
    });
  }

  if (request.method === 'POST' && subPath === 'add-leaf') {
    const body = await request.text();
    if (body.length === 0) return textResponse(400, 'Empty body. Send message=/signature=/public_key= ASCII lines.', RELAY_CORS);
    if (body.length > MAX_BODY_BYTES) return textResponse(413, 'Body too large.', RELAY_CORS);

    const headers = { 'Content-Type': 'text/plain; charset=utf-8' };
    // The domain-bound token rides ONLY on a first-party request. Anything
    // else is forwarded tokenless: a real submission into the log's shared
    // pool, never a rejection — anonymous anchoring keeps working, it just
    // stops spending ainumbers.co's 288/24h.
    const session = await openSigsumSession(env, request, request.headers.get(SIGSUM_SESSION_HEADER));
    const tokenHeader = session.ok ? await mintSigsumTokenHeader(env) : null;
    if (tokenHeader) headers['Sigsum-Token'] = tokenHeader;
    // Diagnosability WITHOUT a public oracle. This state used to ride out on an
    // X-Sigsum-Token-State response header, which told any caller exactly when
    // their leaves were spending our domain budget (audit finding A3, the
    // drain-confirmation feedback loop). It is logged now, never returned.
    // "mint-failed" still names the silent-degrade blind spot that cost a
    // debugging round on 2026-08-20.
    const tokenState = tokenHeader
      ? 'minted'
      : (!env.SIGSUM_TOKEN_PRIVATE_KEY_JWK ? 'absent' : (session.ok ? 'mint-failed' : 'withheld'));
    console.log(JSON.stringify({
      event: 'sigsum_add_leaf',
      token_state: tokenState,
      session: session.ok ? 'valid' : session.reason,
    }));

    // Count the attempt, but NEVER use it to skip the fetch below — a
    // predicted over-budget state is not grounds to refuse the try.
    const windowCount = recordSigsumSubmission();

    let upstreamRes;
    try {
      upstreamRes = await fetch(`${SIGSUM_LOG_URL}/add-leaf`, {
        method: 'POST',
        headers,
        body,
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      });
    } catch {
      return textResponse(504, 'Sigsum log did not answer within 25 seconds.', RELAY_CORS);
    }
    const text = await upstreamRes.text();

    if (upstreamRes.status === 429) {
      const budgetNote = windowCount > SIGSUM_DAILY_BUDGET
        ? `This isolate counted ${windowCount} add-leaf submissions in its current window (budget ${SIGSUM_DAILY_BUDGET}/24h), consistent with the budget being spent.`
        : `This isolate counted only ${windowCount} add-leaf submissions in its current window (budget ${SIGSUM_DAILY_BUDGET}/24h); the shared upstream budget was likely spent by other isolates or other callers.`;
      // Say which pool actually ran out. A tokenless submission never touches
      // ainumbers.co's budget, so reporting ours as spent would be false.
      const spentLine = tokenHeader
        ? `ainumbers.co's daily Sigsum budget (${SIGSUM_DAILY_BUDGET} entries) is spent — resets within 24h.`
        : `The Sigsum log declined this submission (HTTP 429). Submissions made without a first-party session share an upstream pool with every other anonymous caller; ainumbers.co's own ${SIGSUM_DAILY_BUDGET}-entries/24h budget is not what ran out here.`;
      return new Response(
        `${spentLine} Detail: upstream said "${text.trim()}"\n`,
        {
          status: 429,
          headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            'Cache-Control': 'no-store',
            'X-Sigsum-Budget-Note': budgetNote,
            ...RELAY_CORS,
          },
        },
      );
    }

    return new Response(text, {
      status: upstreamRes.status,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...RELAY_CORS },
    });
  }

  return textResponse(404, 'Unknown Sigsum relay path. Valid: GET session, GET get-tree-head, GET get-inclusion-proof/<size>/<hash>, POST add-leaf.', RELAY_CORS);
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

// Named exports for offline gates (not used by the Worker runtime).
export { toolVerifyEscalationClosure, toolVerifySignatureEnvelope, toolUpgradeOtsProof, toolVerifyAnchorBinding, buildOtsPending, parseOtsPending };

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Well-known MCP server card (SEP-1649 / SEP-2127) — static discovery descriptor for agents
    // and MCP clients that fetch /.well-known/mcp/server-card.json before connecting.
    if (url.pathname === '/.well-known/mcp/server-card.json') {
      return Response.json({
        schema_version: 'mcp-server-card-v1',
        name: 'anchor-suite',
        title: 'AINumbers Anchor Suite',
        description: 'Live MCP endpoint for independent evidence anchoring: timestamp and sign any SHA-256 hash at public timestamp authorities, bind anchors into OCG v0.7 section 20 anchor_bindings, and create or verify JAdES/eddsa-jcs-2022 signature envelopes. No account, nothing stored. Tools: anchor_hash, anchor_batch, list_anchor_authorities, upgrade_ots_proof, verify_anchor_binding, create_signature_envelope, verify_signature_envelope, verify_escalation_closure.',
        version: '1.0.0',
        publisher: { name: 'Post Oak Labs', url: 'https://postoaklabs.com' },
        license: 'CC-BY-4.0',
        endpoints: [
          { url: 'https://anchor.ainumbers.co/mcp', transport: 'streamable-http', protocol_version: MCP_PROTOCOL_VERSION, supported_protocol_versions: MCP_SUPPORTED_VERSIONS, authentication: 'none' },
        ],
        capabilities: { tools: {}, resources: {}, prompts: {} },
        documentation: 'https://anchor.ainumbers.co',
        standard: 'https://ainumbers.co/chaingraph/openchain-graph-spec.html',
      }, { headers: { 'Cache-Control': 'public, max-age=3600' } });
    }

    if (url.pathname === '/mcp') return handleMcp(request, env);
    if (url.pathname.startsWith('/relay/sigsum/')) return handleSigsumRelay(request, env);
    if (url.pathname.startsWith('/relay/')) return handleRelay(request, env);

    return env.ASSETS.fetch(request);
  },
};
