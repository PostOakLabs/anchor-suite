// evm.mjs — `evm-eas-timestamp` binding verifier (verification-only leg).
//
// An evm-eas-timestamp binding is LEDGER-ORDERING evidence: the anchored hash
// (or, under §20.1 merkle_inclusion, the Merkle root) was passed to the Ethereum
// Attestation Service `timestamp(bytes32)` function on an EVM chain, and the
// contract stores the time of the FIRST stamp of that hash. It proves "this
// hash was stamped no later than time T on chain C" — nothing more. There is no
// signer (EAS records no caller), no signed time, and NO offline verification:
// checking it requires an Ethereum JSON-RPC endpoint, chosen by whoever
// verifies (this module never bundles or prefers one, beyond what the caller
// passes). It is NOT an RFC 3161 token, NOT eIDAS, and it is never evidence
// of who wrote the hash or why.
//
// The verification-only discipline (same as the solana-memo leg, OCG §20.4):
// this module holds no key, mints nothing, signs nothing, submits nothing.
// It only READS: eth_chainId, then eth_call getTimestamp(bytes32) at the
// "finalized" block tag — never a transaction, never eth_sendRawTransaction,
// never a state-changing call. Stage 2 (writing anchors) is out of scope by
// design.
//
// Contract allowlist: the EAS contract to call is pinned PER CHAIN from
// docs/anchor-claims-registry.json (claims base-eas-address, op-eas-address,
// plus the pinned-but-unregistered Ethereum mainnet deployment in that file's
// not_registered block). A contract that is not the allowlisted address for the
// binding's chain is invalid before any RPC traffic is sent. scripts/
// gate-eas-timestamp.mjs cross-checks this table against the registry file, so
// the two cannot drift silently.
//
// Zero dependencies beyond WebCrypto-free string work + the shared merkle.mjs
// (§20.1 inclusion check reuses the same RFC 6962 implementation as every other
// binding — no second Merkle tree). `fetch` + `JSON.stringify` only, as
// solana.mjs does. Runs in the Worker and in the browser.

import { verifyMerkleInclusion } from './merkle.mjs';

// The OP-Stack EAS predeploy address, deployed at the same address on Base
// mainnet, Base Sepolia and Optimism (registry claims base-eas-address and
// op-eas-address). Ethereum mainnet has no predeploy; the L1 deployment below
// is the address pinned in the registry's not_registered block (eas-contracts
// deployments/mainnet/EAS.json at e6e9702), deliberately NOT a registered
// claim because no public docs section asserts it.
export const EAS_OPSTACK_PREDEPLOY = '0x4200000000000000000000000000000000000021';
export const EAS_ETHEREUM_MAINNET = '0xa1207f3bba224e2c9c3c6d5af63d0eb1582ce587';

// chain_id (EIP-155) -> allowlisted EAS contract, lowercase. Anything not in
// this table is not a chain this verifier knows; an address that does not
// equal the allowlisted one is invalid. Keys and addresses are cross-checked
// against docs/anchor-claims-registry.json by scripts/gate-eas-timestamp.mjs.
export const EVM_EAS_CONTRACTS = {
  1: EAS_ETHEREUM_MAINNET,      // Ethereum mainnet (registry not_registered pin)
  10: EAS_OPSTACK_PREDEPLOY,    // Optimism (registry claim op-eas-address)
  8453: EAS_OPSTACK_PREDEPLOY,  // Base mainnet (registry claim base-eas-address)
  84532: EAS_OPSTACK_PREDEPLOY, // Base Sepolia (registry claim base-eas-address)
};

export function evmChainName(chainId) {
  return {
    1: 'Ethereum mainnet',
    10: 'Optimism',
    8453: 'Base mainnet',
    84532: 'Base Sepolia',
  }[chainId] || null;
}

// getTimestamp(bytes32) selector — IEAS.sol L364 (registry claim eas-selectors).
export const EAS_GETTIMESTAMP_SELECTOR = '0xd45c4435';

const SHA256_REF = /^sha256:[0-9a-f]{64}$/;
const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const TX_HASH = /^0x[0-9a-fA-F]{64}$/;
// The class this leg declares. It is a single chain's ledger; the verifier
// never derives or prints an independence claim for it.
export const EVM_INDEPENDENCE_CLASS = 'single-chain-ledger';

const DEFAULT_TIMEOUT_MS = 15000;

// ---------------------------------------------------------------------------
// Shape validation (mirrors the binding shape the verify page and MCP tool accept)
// ---------------------------------------------------------------------------

export function validateEvmEasBindingShape(b) {
  const errs = [];
  if (!b || typeof b !== 'object') return ['binding is not an object'];
  if (b.type !== 'evm-eas-timestamp') errs.push('type must be "evm-eas-timestamp"');
  if (!Number.isInteger(b.chain_id) || b.chain_id <= 0) {
    errs.push('chain_id must be a positive integer (EIP-155 chain id)');
  }
  if (typeof b.contract !== 'string' || !EVM_ADDRESS.test(b.contract)) {
    errs.push('contract must be a 20-byte hex EVM address (0x + 40 hex chars)');
  }
  if (typeof b.anchored_hash !== 'string' || !SHA256_REF.test(b.anchored_hash)) {
    errs.push('anchored_hash must be "sha256:<64 lowercase hex>"');
  }
  if (!Number.isInteger(b.timestamp) || b.timestamp < 0) {
    errs.push('timestamp must be a non-negative integer (unix seconds, the EAS-stored time)');
  }
  if (b.tx_hash !== undefined && b.tx_hash !== null && (typeof b.tx_hash !== 'string' || !TX_HASH.test(b.tx_hash))) {
    errs.push('tx_hash, when present, must be a 32-byte hex transaction hash (0x + 64 hex chars)');
  }
  if (b.block_number !== undefined && b.block_number !== null &&
      (!Number.isInteger(b.block_number) || b.block_number < 0)) {
    errs.push('block_number, when present, must be a non-negative integer');
  }
  if (b.independence_class !== undefined && b.independence_class !== EVM_INDEPENDENCE_CLASS) {
    errs.push('independence_class, when present, must be "' + EVM_INDEPENDENCE_CLASS + '" (a single chain ledger; this verifier derives no independence claim)');
  }
  return errs;
}

// ---------------------------------------------------------------------------
// RPC endpoint handling — the endpoint is ALWAYS the verifier's choice.
// Same SSRF posture as solana.mjs: workerSide requires https + a public
// hostname + no embedded credentials; the browser may point at a local dev RPC.
// ---------------------------------------------------------------------------

function isIpLiteralOrLocal(host) {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith('[') ||
    host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local');
}

export function normalizeEvmRpcUrl(raw, { workerSide = false } = {}) {
  let u;
  try { u = new URL(raw); } catch { throw new Error('RPC endpoint is not a valid URL'); }
  if (workerSide) {
    if (u.protocol !== 'https:') throw new Error('RPC endpoint must be https:// when verified through the Worker');
    if (isIpLiteralOrLocal(u.hostname)) throw new Error('RPC endpoint must be a public https hostname, not an IP literal or localhost');
  } else if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new Error('RPC endpoint must be http(s)://');
  }
  if (u.username || u.password) throw new Error('RPC endpoint must not embed credentials');
  return u.toString();
}

// ---------------------------------------------------------------------------
// The verifier
// ---------------------------------------------------------------------------

function jsonRpcBody(method, params) {
  return JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
}

// ABI-decode a uint64 return word: exactly 32 bytes, upper 24 bytes zero.
// Returns { ok, value } or { ok: false, why }.
function decodeUint64Word(result) {
  if (typeof result !== 'string' || !/^0x[0-9a-fA-F]*$/.test(result)) {
    return { ok: false, why: 'getTimestamp returned a non-hex result' };
  }
  const hex = result.slice(2);
  if (hex.length === 0) return { ok: false, why: 'reverted' };
  if (hex.length !== 64) return { ok: false, why: 'getTimestamp returned ' + (hex.length / 2) + ' bytes, want a 32-byte uint64 word' };
  if (hex.slice(0, 48) !== '0'.repeat(48)) {
    return { ok: false, why: 'getTimestamp returned a word with non-zero upper bytes (not a uint64)' };
  }
  const value = BigInt('0x' + hex.slice(48));
  if (value > BigInt('18446744073709551615')) {
    return { ok: false, why: 'getTimestamp returned a value above the uint64 range' };
  }
  return { ok: true, value };
}

export async function verifyEvmEasBinding(binding, opts = {}) {
  const shapeErrs = validateEvmEasBindingShape(binding);
  if (shapeErrs.length) return { ok: false, verdict: 'invalid', reasons: shapeErrs, caveats: [] };

  const {
    rpcUrl,
    artifactHashHex,
    fetchImpl = null,
    workerSide = false,
    timeoutMs = DEFAULT_TIMEOUT_MS,
  } = opts;

  // Contract allowlist FIRST: an unknown contract or an unknown chain is
  // invalid before any byte leaves this process — the verifier never calls a
  // contract the registry does not pin for the binding's chain.
  const allowlisted = EVM_EAS_CONTRACTS[binding.chain_id];
  if (!allowlisted) {
    return {
      ok: false, verdict: 'invalid',
      reasons: ['chain_id ' + binding.chain_id + ' is not a chain this verifier knows (allowlisted: ' + Object.keys(EVM_EAS_CONTRACTS).join(', ') + ')'],
      caveats: [],
    };
  }
  if (binding.contract.toLowerCase() !== allowlisted) {
    return {
      ok: false, verdict: 'invalid',
      reasons: ['contract ' + binding.contract + ' is not the allowlisted EAS contract for chain_id ' + binding.chain_id + ' (expected ' + allowlisted + ', per docs/anchor-claims-registry.json)'],
      caveats: [],
    };
  }

  if (!rpcUrl || typeof rpcUrl !== 'string') {
    return {
      ok: false, verdict: 'invalid',
      reasons: ['evm-eas-timestamp verification requires an RPC endpoint chosen by the verifier (none provided)'],
      caveats: [],
    };
  }

  let endpoint;
  try {
    endpoint = normalizeEvmRpcUrl(rpcUrl, { workerSide });
  } catch (e) {
    return { ok: false, verdict: 'invalid', reasons: [e.message], caveats: [] };
  }

  const doFetch = fetchImpl || (typeof fetch === 'function' ? fetch : null);
  if (!doFetch) return { ok: false, verdict: 'error', reasons: ['no fetch implementation available'], caveats: [] };

  async function rpcCall(method, params) {
    const res = await doFetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: jsonRpcBody(method, params),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) throw Object.assign(new Error('RPC HTTP ' + res.status), { rpcHttp: true });
    const body = await res.json();
    if (body?.error) {
      throw Object.assign(new Error('RPC error: ' + (body.error.message || JSON.stringify(body.error))), { rpcError: true });
    }
    return body?.result;
  }

  let chainIdHex;
  try {
    chainIdHex = await rpcCall('eth_chainId', []);
  } catch (e) {
    return { ok: false, verdict: 'error', reasons: ['eth_chainId failed: ' + (e.message || String(e))], caveats: [] };
  }
  const chainId = Number.parseInt(chainIdHex, 16);
  if (!Number.isInteger(chainId) || chainId !== binding.chain_id) {
    return {
      ok: false, verdict: 'invalid',
      reasons: ['chain id mismatch: binding says chain_id ' + binding.chain_id + ', the RPC answered ' + (Number.isInteger(chainId) ? chainId : JSON.stringify(chainIdHex))],
      caveats: [],
    };
  }

  // getTimestamp(bytes32) at "finalized" — never a softer block tag. The hash
  // passed is the anchored hash's 32 bytes: EAS timestamp(bytes32) commits the
  // digest itself (genesis fixtures pin exactly this calldata shape).
  const callData = EAS_GETTIMESTAMP_SELECTOR + binding.anchored_hash.replace(/^sha256:/, '');
  let word;
  try {
    // A hardened RPC that does not serve "finalized" must surface as an error,
    // never as a silent downgrade to a softer tag: the tag below is a literal.
    word = await rpcCall('eth_call', [{ to: allowlisted, data: callData }, 'finalized']);
  } catch (e) {
    return { ok: false, verdict: 'error', reasons: ['eth_call getTimestamp at finalized failed: ' + (e.message || String(e))], caveats: [] };
  }
  const decoded = decodeUint64Word(word);
  if (!decoded.ok) {
    if (decoded.why === 'reverted') {
      return {
        ok: false, verdict: 'invalid',
        reasons: ['getTimestamp(bytes32) reverted at finalized — the allowlisted contract has no stored time for this hash on chain_id ' + binding.chain_id],
        caveats: [],
      };
    }
    return { ok: false, verdict: 'error', reasons: ['unexpected getTimestamp return shape: ' + decoded.why], caveats: [] };
  }
  const onChainTs = Number(decoded.value);

  const reasons = [];
  const caveats = [];

  // The stored time IS the claim: first stamp of this hash, on this chain.
  if (onChainTs === 0) {
    reasons.push('not timestamped: getTimestamp(bytes32) returned 0 at finalized — no EAS timestamp exists for this hash on chain_id ' + binding.chain_id);
  } else if (onChainTs > binding.timestamp) {
    reasons.push('timestamp mismatch: binding claims ' + binding.timestamp + ', the contract stores ' + onChainTs + ' (the on-chain first-writer time is authoritative; a binding cannot claim a later time than the chain stores)');
  } else if (onChainTs < binding.timestamp) {
    caveats.push('binding timestamp ' + binding.timestamp + ' is later than the stored first-writer time ' + onChainTs + '; the chain time is the authoritative "no later than" bound');
  }

  // §20.1 inclusion, when present: leaf == artifact hash, reconstructed root == anchored_hash.
  if (binding.merkle_inclusion && typeof binding.merkle_inclusion === 'object') {
    try {
      await verifyMerkleInclusion(binding.merkle_inclusion, {
        anchoredHashHex: binding.anchored_hash.replace(/^sha256:/, ''),
        artifactHashHex,
      });
    } catch (e) {
      reasons.push('merkle_inclusion: ' + (e.message || String(e)));
    }
  }

  // Carried metadata this read path does not re-read — said out loud, never silent.
  if (binding.tx_hash || binding.block_number != null) {
    caveats.push('tx_hash and block_number are binding metadata; this verifier checks only getTimestamp(bytes32) at finalized and does not re-read the transaction');
  }

  caveats.push('no signer exists: EAS timestamp(bytes32) records no caller, so nothing ties the stamp to a key, a person or the party that issued the receipt');
  caveats.push('first writer wins: the contract stores the earliest stamp of this hash and never overwrites; anyone could have written this hash');
  caveats.push('RPC and sequencer operators are trusted for this read; the endpoint receives the queried hash');
  caveats.push('ledger ordering only: not an RFC 3161 token, no eIDAS status, no qualified-timestamp effect, and never evidence of who wrote the hash');
  caveats.push('chain identity is enforced by eth_chainId, not by the RPC hostname; a public RPC serving a reorged or censored view cannot be ruled out client-side');
  caveats.push('independence_class ' + EVM_INDEPENDENCE_CLASS + ': one chain ledger ordering; bindings on the same chain share one trust root and never add a second one');

  const ok = reasons.length === 0;
  return {
    ok,
    verdict: ok ? 'ok' : 'invalid',
    chainId: binding.chain_id,
    chain: evmChainName(binding.chain_id),
    contract: binding.contract.toLowerCase(),
    anchoredHash: binding.anchored_hash,
    timestamp: onChainTs,
    bindingTimestamp: binding.timestamp,
    timestampMatched: onChainTs === binding.timestamp,
    blockTag: 'finalized',
    independenceClass: EVM_INDEPENDENCE_CLASS,
    rpc: (() => { try { return new URL(endpoint).hostname; } catch { return ''; } })(),
    reasons,
    caveats,
  };
}
