// gate-eas-timestamp.mjs — offline gate for the verification-only
// evm-eas-timestamp leg (ANCHOR-EAS-VERIFY-LEG-1).
//
// Three halves:
//
// 0. REGISTRY PARITY — the per-chain contract allowlist in public/lib/evm.mjs
//    must equal what docs/anchor-claims-registry.json pins: every claim that
//    carries an address and a chain name must map into the allowlist, the
//    Ethereum mainnet address must be the registry's not_registered pin (it is
//    deliberately NOT a registered claim), and any NEW address-bearing claim
//    the registry gains must fail this gate until the allowlist is updated on
//    purpose. The allowlist and the registry cannot drift silently.
//
// 1. GOLDEN PARITY — existing receipts verify IDENTICALLY. Same fixture and
//    same discipline as gate-solana-memo: tests/fixtures/
//    golden-anchor-bindings.fixture.json is regenerated only by running the
//    current worker over the same inputs (--update-golden), and this gate
//    requires byte-equal results, including the two appended evm entries (an
//    evm-eas-timestamp without evm_rpc must stay invalid with the missing-RPC
//    reason, and near-miss spellings must keep hitting the unsupported-type
//    fallback — never silently accepted by the new branch).
//
// 2. VERIFIER — every path of public/lib/evm.mjs against a MOCKED RPC built
//    from the RECORDED genesis responses in tests/fixtures/
//    eas-genesis-timestamps.fixture.json (deterministic; this gate never
//    touches the network, same discipline as every other gate). Proves: the
//    happy path verifies both recorded genesis reads (Base Sepolia, Base
//    mainnet) with eth_chainId equality and getTimestamp(bytes32) at the
//    LITERAL "finalized" tag; a wrong hash reads not-timestamped; a chain id
//    mismatch, an unknown chain, and an unknown (non-allowlisted) contract are
//    invalid BEFORE any request is sent; a binding claiming a later time than
//    the chain stores is invalid while a later binding time than the chain
//    time is ok with a caveat; RPC failures surface as verdict error (a
//    hardened RPC refusing "finalized" never silently downgrades the tag); the
//    Worker-side SSRF posture rejects non-https / IP-literal / credential
//    endpoints; the §20.1 merkle leg reuses the same merkle.mjs as every other
//    binding; and the ok verdict never prints an independence claim.
//
// No key, no secret and no write path exists anywhere in this leg — the
// verification-only discipline is the point, and part 2's source self-scan
// keeps it that way.

import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) globalThis.crypto = webcrypto;

import { toolVerifyAnchorBinding } from '../src/worker.mjs';
import {
  verifyEvmEasBinding, validateEvmEasBindingShape,
  EVM_EAS_CONTRACTS, EAS_GETTIMESTAMP_SELECTOR, EVM_INDEPENDENCE_CLASS,
} from '../public/lib/evm.mjs';
import { leafHash, mth, auditPath } from '../public/lib/merkle.mjs';

const GENESIS = JSON.parse(readFileSync(new URL('../tests/fixtures/eas-genesis-timestamps.fixture.json', import.meta.url), 'utf8'));
const REGISTRY = JSON.parse(readFileSync(new URL('../docs/anchor-claims-registry.json', import.meta.url), 'utf8'));

let failed = 0;
function check(label, cond, detail = '') {
  if (cond) console.log('gate-eas-timestamp: ' + label + '... ok');
  else { failed++; console.error('gate-eas-timestamp: ' + label + '... FAIL' + (detail ? ' — ' + detail : '')); }
}

function hexToU8(hex) {
  const h = String(hex).replace(/^sha256:/, '');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function u8Hex(u8) { return Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join(''); }
function word(tw) { return '0x' + tw.toString(16).padStart(64, '0'); }

// ---------------------------------------------------------------------------
// Part 0: allowlist ↔ claims-registry parity
// ---------------------------------------------------------------------------

const NAME_TO_CHAIN_ID = {
  'Ethereum mainnet': 1,
  'Optimism': 10,
  'Base mainnet': 8453,
  'Base Sepolia': 84532,
};

{
  const claimsWithAddress = REGISTRY.claims.filter((c) => typeof c.address === 'string');
  check('registry: address-bearing claims exist to cross-check', claimsWithAddress.length >= 2,
    JSON.stringify(claimsWithAddress.map((c) => c.id)));

  const covered = new Set();
  for (const c of claimsWithAddress) {
    for (const chainName of (c.chain || [])) {
      const id = NAME_TO_CHAIN_ID[chainName];
      if (id === undefined) {
        check(`registry claim ${c.id}: chain "${chainName}" maps to an allowlisted chain_id`, false,
          'add the chain to NAME_TO_CHAIN_ID and the address to EVM_EAS_CONTRACTS deliberately');
        continue;
      }
      covered.add(id);
      check(`registry claim ${c.id}: allowlisted contract for chain_id ${id} (${chainName}) equals the registered address`,
        EVM_EAS_CONTRACTS[id] === c.address.toLowerCase(),
        `allowlist has ${EVM_EAS_CONTRACTS[id]}, registry pins ${c.address.toLowerCase()}`);
    }
  }

  // The Ethereum L1 address is pinned ONLY in not_registered (deliberately not
  // a registered claim). The allowlist entry must equal that pin, and the pin
  // must still be present — if the registry drops it, this gate goes red and
  // the allowlist entry must be re-decided, not silently kept.
  const notRegText = JSON.stringify(REGISTRY.not_registered || []).toLowerCase();
  const l1 = EVM_EAS_CONTRACTS[1];
  check('registry: Ethereum mainnet pin still present in not_registered',
    typeof l1 === 'string' && notRegText.includes(l1),
    'allowlist[1]=' + l1 + ' not found in the registry not_registered block');
  covered.add(1);

  const extras = Object.keys(EVM_EAS_CONTRACTS).map(Number).filter((id) => !covered.has(id));
  check('allowlist has no chain the registry does not cover', extras.length === 0,
    'uncovered chain_ids: ' + extras.join(', '));
}

// ---------------------------------------------------------------------------
// Fixtures + mocked RPC for part 2
// ---------------------------------------------------------------------------

// A mocked JSON-RPC endpoint serving eth_chainId and, for the recorded
// calldata only, the recorded getTimestamp word. Every request is captured so
// the gate can assert exactly what the verifier sent. A calldata that does not
// match ANY recorded case reads back zero (an honest RPC: nothing is stored
// for a hash nobody stamped).
function genesisRpc(case_, { chainIdHex, extraResults = {} } = {}) {
  const calls = [];
  const recorded = {};
  for (const c of (case_ ? [case_] : GENESIS.cases)) {
    const req = c.eth_call_getTimestamp.request;
    recorded[req.params[0].data.toLowerCase()] = c.eth_call_getTimestamp.response.result;
  }
  for (const [data, result] of Object.entries(extraResults)) {
    recorded[data.toLowerCase()] = result;
  }
  const impl = async (endpoint, init) => {
    const body = JSON.parse(init.body);
    calls.push(body);
    if (body.method === 'eth_chainId') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: chainIdHex || ('0x' + (case_ ? case_.chain_id : 0).toString(16)) }), { status: 200 });
    }
    if (body.method === 'eth_call') {
      const data = String(body.params?.[0]?.data || '').toLowerCase();
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: recorded[data] || '0x' + '0'.repeat(64) }), { status: 200 });
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, error: { message: 'unexpected method ' + body.method } }), { status: 200 });
  };
  impl.calls = calls;
  return impl;
}

function genesisBinding(case_, over = {}) {
  return {
    type: 'evm-eas-timestamp',
    chain_id: case_.chain_id,
    contract: case_.contract,
    anchored_hash: 'sha256:' + case_.data.slice(2),
    timestamp: case_.expected_timestamp,
    tx_hash: case_.tx,
    block_number: parseInt(case_.timestamped_log.blockNumber, 16),
    independence_class: EVM_INDEPENDENCE_CLASS,
    ...over,
  };
}

const RPC = 'https://sepolia.base.org';
const SEPOLIA = GENESIS.cases[0];
const MAINNET = GENESIS.cases[1];

// ---------------------------------------------------------------------------
// Part 1: golden parity — existing receipts unchanged
// ---------------------------------------------------------------------------

const golden = JSON.parse(readFileSync(new URL('../tests/fixtures/golden-anchor-bindings.fixture.json', import.meta.url), 'utf8'));

{
  const out = await toolVerifyAnchorBinding({ anchors: { anchor_bindings: golden.inputs } });
  const same = JSON.stringify(out.results) === JSON.stringify(golden.expectedResults);
  if (!same && process.argv.includes('--update-golden')) {
    // Regeneration path: only ever updates expectedResults from the SAME inputs.
    // If the inputs themselves need to change, the fixture must be regenerated
    // from a genuine old-vs-new comparison, never hand-edited.
    golden.expectedResults = out.results;
    writeFileSync(new URL('../tests/fixtures/golden-anchor-bindings.fixture.json', import.meta.url),
      JSON.stringify(golden, null, 2) + '\n');
    console.log('gate-eas-timestamp: golden fixture updated (same inputs, new expectedResults)');
    process.exit(0);
  }
  check('golden parity: all ' + golden.inputs.length + ' fixture inputs produce byte-identical results', same,
    'got ' + JSON.stringify(out.results?.map((r) => [r.type, r.valid, r.verdict])));
  const easIdx = golden.inputs.findIndex((b) => b.type === 'evm-eas-timestamp');
  check('golden parity: fixture carries the evm entry',
    easIdx > -1 && out.results?.[easIdx]?.type === 'evm-eas-timestamp' &&
    out.results?.[easIdx]?.valid === false && out.results?.[easIdx]?.verdict === 'invalid' &&
    out.results?.[easIdx]?.reasons?.[0]?.includes('evm_rpc'),
    JSON.stringify(out.results?.[easIdx]));
}

for (const spelling of ['evm-eas-timestamp-v9', 'eas-timestamp', 'evm_eas_timestamp']) {
  const out = await toolVerifyAnchorBinding({
    anchors: { anchor_bindings: [{ type: spelling, anchored_hash: 'sha256:' + 'ab'.repeat(32) }] },
  });
  check('unknown near-miss spelling ' + spelling + ' still hits the fallback',
    out.results?.[0]?.reasons?.[0] === 'unsupported binding type: ' + spelling);
}

// ---------------------------------------------------------------------------
// Part 2a: the shared verifier directly, over the recorded genesis responses
// ---------------------------------------------------------------------------

for (const case_ of GENESIS.cases) {
  const rpc = genesisRpc(case_);
  const r = await verifyEvmEasBinding(genesisBinding(case_), { rpcUrl: case_.rpc_url, fetchImpl: rpc });
  check(`happy path ${case_.name}: valid, on-chain time read back, finalized tag`,
    r.ok === true && r.verdict === 'ok' && r.timestamp === case_.expected_timestamp &&
    r.timestampMatched === true && r.blockTag === 'finalized' && r.chain === case_.network,
    JSON.stringify(r.reasons));
  check(`happy path ${case_.name}: exactly eth_chainId + one finalized eth_call were sent`,
    rpc.calls.length === 2 &&
    rpc.calls[0].method === 'eth_chainId' &&
    rpc.calls[1].method === 'eth_call' &&
    rpc.calls[1].params[1] === 'finalized' &&
    rpc.calls[1].params[0].to.toLowerCase() === case_.contract.toLowerCase() &&
    rpc.calls[1].params[0].data.toLowerCase() === EAS_GETTIMESTAMP_SELECTOR + case_.data.slice(2).toLowerCase(),
    JSON.stringify(rpc.calls.map((c) => c.method)));
  check(`happy path ${case_.name}: ok verdict carries no independence claim`,
    !JSON.stringify(r).includes('independent'),
    JSON.stringify(r.caveats));
}

{
  // Wrong hash: the recorded word answers only the recorded calldata; anything
  // else reads zero => "not timestamped", never a pass.
  const rpc = genesisRpc(SEPOLIA);
  const r = await verifyEvmEasBinding(genesisBinding(SEPOLIA, { anchored_hash: 'sha256:' + '7e'.repeat(32) }), { rpcUrl: RPC, fetchImpl: rpc });
  check('negative: wrong hash reads not-timestamped, invalid',
    r.ok === false && r.verdict === 'invalid' && r.reasons.some((x) => x.includes('not timestamped')), JSON.stringify(r.reasons));
}

{
  // Wrong chain id: the RPC answers a DIFFERENT chain than the binding claims.
  const rpc = genesisRpc(MAINNET, { chainIdHex: '0x' + SEPOLIA.chain_id.toString(16) });
  const r = await verifyEvmEasBinding(genesisBinding(MAINNET), { rpcUrl: RPC, fetchImpl: rpc });
  check('negative: eth_chainId != binding chain_id is invalid',
    r.ok === false && r.verdict === 'invalid' && r.reasons.some((x) => x.includes('chain id mismatch')), JSON.stringify(r.reasons));
}

{
  // Unknown chain: invalid before ANY request is sent.
  let touched = false;
  const rpc = async () => { touched = true; throw new Error('network must not be touched'); };
  const r = await verifyEvmEasBinding(genesisBinding(SEPOLIA, { chain_id: 137 }), { rpcUrl: RPC, fetchImpl: rpc });
  check('negative: unknown chain_id is invalid before any request',
    r.ok === false && r.verdict === 'invalid' && r.reasons.some((x) => x.includes('not a chain this verifier knows')) && touched === false);
}

{
  // Unknown contract: invalid before ANY request is sent, even on a known chain.
  let touched = false;
  const rpc = async () => { touched = true; throw new Error('network must not be touched'); };
  const r = await verifyEvmEasBinding(genesisBinding(SEPOLIA, { contract: '0x0000000000000000000000000000000000000021' }), { rpcUrl: RPC, fetchImpl: rpc });
  check('negative: unknown contract is invalid before any request',
    r.ok === false && r.verdict === 'invalid' && r.reasons.some((x) => x.includes('not the allowlisted EAS contract')) && touched === false);
}

{
  // Safe-tag-only RPC: the verifier sends the literal "finalized"; an endpoint
  // that refuses it must surface as verdict error — never a silent downgrade.
  const calls = [];
  const rpc = async (endpoint, init) => {
    const body = JSON.parse(init.body);
    calls.push(body);
    if (body.method === 'eth_chainId') return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x' + SEPOLIA.chain_id.toString(16) }), { status: 200 });
    const tag = body.params?.[1];
    return new Response(JSON.stringify({
      jsonrpc: '2.0', id: 1,
      error: { message: tag === 'finalized' ? 'finalized not served by this endpoint' : 'unexpected tag ' + tag },
    }), { status: 200 });
  };
  const r = await verifyEvmEasBinding(genesisBinding(SEPOLIA), { rpcUrl: RPC, fetchImpl: rpc });
  check('negative: safe/latest tag never sent — the request carries only finalized, refusal surfaces as error',
    r.ok === false && r.verdict === 'error' &&
    calls.every((c) => c.method !== 'eth_call' || c.params[1] === 'finalized') &&
    r.reasons[0].includes('finalized not served'),
    JSON.stringify(calls.map((c) => [c.method, c.params?.[1]])) + ' / ' + JSON.stringify(r.reasons));
}

{
  // Binding claims an EARLIER time than the chain stores: impossible, invalid.
  const rpc = genesisRpc(SEPOLIA);
  const r = await verifyEvmEasBinding(genesisBinding(SEPOLIA, { timestamp: SEPOLIA.expected_timestamp - 1 }), { rpcUrl: RPC, fetchImpl: rpc });
  check('negative: binding time earlier than the on-chain first-writer time is invalid',
    r.ok === false && r.verdict === 'invalid' && r.reasons.some((x) => x.includes('timestamp mismatch')), JSON.stringify(r.reasons));
}

{
  // Binding claims a LATER time (e.g. a human-recorded receipt time): the
  // chain bound is authoritative, so this verifies with an explicit caveat.
  const rpc = genesisRpc(SEPOLIA);
  const r = await verifyEvmEasBinding(genesisBinding(SEPOLIA, { timestamp: SEPOLIA.expected_timestamp + 5 }), { rpcUrl: RPC, fetchImpl: rpc });
  check('binding time later than the chain time is ok with the bound caveat',
    r.ok === true && r.verdict === 'ok' && r.caveats.some((c) => c.includes('later than the stored first-writer time')), JSON.stringify(r.caveats));
}

{
  // A hardened RPC that answers eth_call with a malformed word must read as an
  // error, never as "not timestamped".
  const rpc = async (endpoint, init) => {
    const body = JSON.parse(init.body);
    if (body.method === 'eth_chainId') return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x' + SEPOLIA.chain_id.toString(16) }), { status: 200 });
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x' + 'ff'.repeat(32) }), { status: 200 });
  };
  const r = await verifyEvmEasBinding(genesisBinding(SEPOLIA), { rpcUrl: RPC, fetchImpl: rpc });
  check('malformed return word (upper bytes set) is verdict error',
    r.ok === false && r.verdict === 'error' && r.reasons[0].includes('unexpected getTimestamp return shape'), JSON.stringify(r.reasons));
}

{
  // HTTP and JSON-RPC failures surface as verdict error.
  const r500 = await verifyEvmEasBinding(genesisBinding(SEPOLIA), {
    rpcUrl: RPC, fetchImpl: async () => new Response('boom', { status: 500 }),
  });
  check('RPC HTTP 500 is verdict error', r500.ok === false && r500.verdict === 'error' && r500.reasons[0].includes('RPC HTTP 500'));
  const rErr = await verifyEvmEasBinding(genesisBinding(SEPOLIA), {
    rpcUrl: RPC,
    fetchImpl: async () => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, error: { message: 'rate limited' } }), { status: 200 }),
  });
  check('RPC JSON error is verdict error', rErr.ok === false && rErr.verdict === 'error' && rErr.reasons[0].includes('rate limited'));
}

{
  const r = await verifyEvmEasBinding(genesisBinding(SEPOLIA), {});
  check('no RPC provided: invalid with the missing-RPC reason',
    r.ok === false && r.verdict === 'invalid' && r.reasons.some((x) => x.includes('requires an RPC endpoint')));
}

{
  const bad = validateEvmEasBindingShape({ type: 'evm-eas-timestamp', chain_id: 'base', contract: '0x1234', anchored_hash: 'nope', timestamp: -1, independence_class: 'multi-authority' });
  check('shape validation rejects bad chain_id, contract, hash, timestamp and a foreign independence_class', bad.length >= 5, JSON.stringify(bad));
}

// Worker-side endpoint posture (workerSide: true is what the MCP tool passes on
// its real runtime path; browser callers may use a local dev RPC).
{
  const r1 = await verifyEvmEasBinding(genesisBinding(SEPOLIA), { rpcUrl: 'http://127.0.0.1:8545', workerSide: true });
  const r2 = await verifyEvmEasBinding(genesisBinding(SEPOLIA), { rpcUrl: 'https://198.51.100.7/rpc', workerSide: true });
  const r3 = await verifyEvmEasBinding(genesisBinding(SEPOLIA), { rpcUrl: 'https://user:pass@sepolia.base.org', workerSide: true });
  check('workerSide posture: localhost http rejected',
    !r1.ok && (r1.reasons[0].includes('https') || r1.reasons[0].includes('IP literal')), r1.reasons.join('; '));
  check('workerSide posture: IP literal https rejected', !r2.ok && r2.reasons[0].includes('IP literal'), r2.reasons.join('; '));
  check('workerSide posture: embedded credentials rejected', !r3.ok && r3.reasons[0].includes('credentials'), r3.reasons.join('; '));
}

// ---------------------------------------------------------------------------
// Part 2b: §20.1 merkle leg — same merkle.mjs as every other binding
// ---------------------------------------------------------------------------

{
  const leafHex = 'aa'.repeat(32);
  const siblingHex = 'bb'.repeat(32);
  const leafHashes = [await leafHash(hexToU8(leafHex)), await leafHash(hexToU8(siblingHex))];
  const rootHex = u8Hex(await mth(leafHashes));
  const path = (await auditPath(0, leafHashes)).map((h) => 'sha256:' + u8Hex(h));
  const rootRef = 'sha256:' + rootHex;

  // The EAS contract commits the ROOT (that is what was stamped); the binding
  // carries the §20.1 inclusion object reconstructing it from leaf + path.
  const case_ = SEPOLIA;
  const rootCallData = EAS_GETTIMESTAMP_SELECTOR + rootHex;
  const rootWord = case_.eth_call_getTimestamp.response.result;
  const rpc = genesisRpc(case_, { extraResults: { [rootCallData]: rootWord } });
  const b = genesisBinding(case_, { anchored_hash: rootRef, merkle_inclusion: { leaf: 'sha256:' + leafHex, index: 0, path, tree_size: 2, algorithm: 'rfc6962' } });
  const r = await verifyEvmEasBinding(b, { rpcUrl: case_.rpc_url, artifactHashHex: leafHex, fetchImpl: rpc });
  check('merkle leg: chain commits the root, inclusion reconstructs it, verifies',
    r.ok === true, JSON.stringify(r.reasons));

  const rWrongLeaf = await verifyEvmEasBinding(b, {
    rpcUrl: case_.rpc_url, artifactHashHex: 'cc'.repeat(32), fetchImpl: genesisRpc(case_, { extraResults: { [rootCallData]: rootWord } }),
  });
  check('merkle leg: leaf != artifact hash fails', rWrongLeaf.ok === false && rWrongLeaf.reasons.some((x) => x.includes('merkle_inclusion')));

  const rWrongCommit = await verifyEvmEasBinding(b, {
    rpcUrl: case_.rpc_url, artifactHashHex: leafHex, fetchImpl: genesisRpc(case_), // chain stores the LEAF hash, not the root
  });
  check('merkle leg: chain not committing the root fails',
    rWrongCommit.ok === false && rWrongCommit.reasons.some((x) => x.includes('not timestamped')));
}

// ---------------------------------------------------------------------------
// Part 2c: through the MCP tool (entry shape + missing-RPC path + mocked RPC)
// ---------------------------------------------------------------------------

{
  const out = await toolVerifyAnchorBinding({ binding: genesisBinding(SEPOLIA) });
  const e = out.results?.[0];
  check('tool entry without evm_rpc: invalid, clear reason, never an error',
    e?.type === 'evm-eas-timestamp' && e?.valid === false && e?.verdict === 'invalid' &&
    e?.reasons?.some((x) => x.includes('evm_rpc')) && e?.caveats !== undefined,
    JSON.stringify(e?.reasons));
}

{
  const out = await toolVerifyAnchorBinding(
    { binding: genesisBinding(SEPOLIA), evm_rpc: SEPOLIA.rpc_url, artifact_hash: SEPOLIA.data },
    { fetchImpl: genesisRpc(SEPOLIA) },
  );
  const e = out.results?.[0];
  check('tool entry with mocked RPC: valid, gen_time from the on-chain time, chain named, single-chain-ledger',
    e?.valid === true && e?.verdict === 'ok' &&
    e?.gen_time === new Date(SEPOLIA.expected_timestamp * 1000).toISOString() &&
    e?.tsa === 'Base Sepolia' && e?.chain_id === SEPOLIA.chain_id &&
    e?.independence_class === 'single-chain-ledger' &&
    e?.timestamp_on_chain === SEPOLIA.expected_timestamp,
    JSON.stringify(e));
}

// ---------------------------------------------------------------------------
// Part 2d: verification-only discipline — no send path, no key material
// ---------------------------------------------------------------------------

{
  const src = readFileSync(new URL('../public/lib/evm.mjs', import.meta.url), 'utf8');
  const scanned = src.length > 5000; // the decision input was actually consulted
  check('source self-scan ran over a non-trivial file', scanned, 'evm.mjs length ' + src.length);
  // Scan CODE, not prose: the header's denial ("never eth_sendRawTransaction")
  // is the discipline stated, not a call site — comments are stripped first.
  const code = src.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/^\s*\/\/.*$/gm, ' ');
  check('evm.mjs code carries no send/sign/key path',
    !/eth_send|sendTransaction|signTransaction|eth_sign|private[_\s]?key|mnemonic|wallet/i.test(code));
  check('evm.mjs reads only eth_chainId and eth_call',
    src.includes("rpcCall('eth_chainId'") && src.includes("rpcCall('eth_call'") &&
    !/method:\s*'(?!eth_chainId|eth_call)'/.test(src));
}

if (failed) {
  console.error('\ngate-eas-timestamp: ' + failed + ' check(s) failed');
  process.exit(1);
}
console.log('\ngate-eas-timestamp: all checks green (registry parity + golden parity + verifier)');
