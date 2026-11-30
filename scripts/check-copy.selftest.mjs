// check-copy.selftest.mjs — ANCHOR-COPY-GATE-1. Runs check-copy.mjs against
// throwaway fixture trees (--root) and asserts the exit code: the passing
// fixture exits 0, every failing fixture exits nonzero with its expected line.

import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { spawnSync } from 'child_process';

const GATE = join(dirname(fileURLToPath(import.meta.url)), 'check-copy.mjs');

const GOOD_SECTION = `<h2>Anchor on your own chain</h2>
<p>Record the receipt hash on Base yourself; your wallet signs and pays. The page names the chain (Base) and checks the finalized level.
This is ledger ordering, first writer wins, and the verifier picks the RPC. The chosen RPC operator sees the queried hash.
This is not legal advice and it is not a qualified timestamp. On Base and Optimism the sequencer orders your transaction before it is posted to Ethereum, and a withdrawal-style challenge window applies.</p>`;

const L2_CAVEAT = ' On Base and Optimism the sequencer orders your transaction before it is posted to Ethereum, and a withdrawal-style challenge window applies.';

const CASES = [
  { name: 'passing: full caveat set, negated banned phrase', pass: true, html: GOOD_SECTION },
  { name: 'passing: Base record stated as not independent', pass: true, html: GOOD_SECTION + '<p>A Base record is not independent of the Coinbase sequencer.</p>' },
  { name: 'passing: page with no anchor scope is ignored', pass: true, html: '<p>This receipt is certified by nobody and tamper-proof marketing words stay out of scope.</p>' },
  { name: 'failing: tamper-proof', pass: false, expect: 'tamper-proof', html: GOOD_SECTION + '<p>A tamper-proof record on Base.</p>' },
  { name: 'failing: gasless', pass: false, expect: 'gasless', html: GOOD_SECTION + '<p>Gasless anchoring on Base.</p>' },
  { name: 'failing: we anchor it for you', pass: false, expect: 'we anchor it for you', html: GOOD_SECTION + '<p>We anchor it for you on Base.</p>' },
  { name: 'failing: Base independent of sequencer', pass: false, expect: 'Base independent', html: GOOD_SECTION + '<p>The Base leg is an independent witness.</p>' },
  { name: 'failing: implied signer', pass: false, expect: 'implied signer', html: GOOD_SECTION + '<p>The EAS timestamp identifies the committer.</p>' },
  { name: 'failing: missing not-legal-advice', pass: false, expect: '"not legal advice"', html: GOOD_SECTION.replace('This is not legal advice and it', 'It') },
  { name: 'failing: missing RPC operator caveat', pass: false, expect: 'RPC operator sees', html: GOOD_SECTION.replace('The chosen RPC operator sees the queried hash.', '') },
  { name: 'failing: missing finalized level', pass: false, expect: 'finalized level', html: GOOD_SECTION.replace('checks the finalized level', 'checks the block') },
  // FINALIZED-TAG-IN-CODE-1 RED control (Tim 2026-11-29 "Amend the gate",
  // muse MUSE-124-VERIFIED-1129): pins where the "names the finalized level"
  // required statement may live — prose-only passes before and after, absent
  // fails before and after, code-only/pre-only fails today (RED) and passes
  // once check-copy.mjs accepts the tag inside <code>/<pre>.
  { name: 'RED control: finalized in prose only passes (today and after)', pass: true, html: GOOD_SECTION },
  { name: 'RED control: finalized in neither prose nor code fails (today and after)', pass: false, expect: 'finalized level', html: GOOD_SECTION.replace('checks the finalized level', 'checks the most settled level') },
  { name: 'RED today / GREEN after FINALIZED-TAG-IN-CODE-1: finalized only inside <code>', pass: true, html: GOOD_SECTION.replace('checks the finalized level', 'checks the most settled block tag (the <code>finalized</code> tag)') },
  { name: 'RED today / GREEN after FINALIZED-TAG-IN-CODE-1: finalized only inside <pre>', pass: true, html: GOOD_SECTION.replace('checks the finalized level', 'checks the most settled block tag') + '<pre>--block finalized</pre>' },
  // ANCHOR-64-GATE-SCOPE-1129 negatives (Tim 2026-11-29 "Cure the scoping",
  // RULINGS MUSE-125-VERIFIED-1129 Part D): the own-chain prose is free of
  // "finalized" and the word appears only outside a <code>/<pre> body of the
  // own-chain section, so the required statement must still be missing.
  { name: 'negative: finalized only in an attribute fails', pass: false, expect: 'finalized level', html: GOOD_SECTION.replace('checks the finalized level', 'checks the <span data-cite="finalized-read">most settled block tag</span>') },
  { name: 'negative: finalized only in an HTML comment fails', pass: false, expect: 'finalized level', html: GOOD_SECTION.replace('checks the finalized level', 'checks the most settled block tag') + '<!-- finalized -->' },
  { name: 'negative: finalized only in a <script> body fails', pass: false, expect: 'finalized level', html: GOOD_SECTION.replace('checks the finalized level', 'checks the most settled block tag') + '<script>const tag = "finalized";</script>' },
  { name: 'negative: finalized only in <code> in another section fails', pass: false, expect: 'finalized level', html: GOOD_SECTION.replace('checks the finalized level', 'checks the most settled block tag') + '<h2>Binding format</h2><p>Read the <code>finalized</code> tag.</p>' },
  // ANCHOR-NEUTRALITY-EDIT-1 (patchlist section 5a): Base or Optimism named in an
  // own-chain section requires the L2 sequencer and challenge-window caveat. Red
  // control: the caveat absent while an L2 is named fails with the new label.
  // Condition negative: a section naming only Ethereum needs no L2 caveat.
  { name: 'failing: L2 named, sequencer and challenge-window caveat missing', pass: false, expect: 'L2 sequencer and challenge-window caveat', html: GOOD_SECTION.replace(L2_CAVEAT, '') },
  { name: 'passing: Ethereum-only own-chain section needs no L2 caveat', pass: true, html: GOOD_SECTION.replace(L2_CAVEAT, '').replace('on Base yourself', 'on Ethereum yourself').replace('(Base)', '(Ethereum)') },
  // ANCHOR-COPY-DENY-FINALITY-1 (Tim's ANCHOR-COPY-DENY-FINALITY-1129, muse
  // vet MUSE-128-VERIFIED-1129): prose deny patterns for the finality noun and
  // accept/accepts/accepted/acceptance. "finalized" never matches (it is
  // REQUIRED prose); <code>/<pre> bodies and tag attributes stay exempt;
  // negation skips; out-of-scope files are not deny-checked.
  { name: 'failing: "settlement finality" in scope', pass: false, expect: 'finality claim', html: GOOD_SECTION + '<p>The settlement finality of the anchored record is guaranteed.</p>' },
  { name: 'passing: "no finality claim" is negation-skipped', pass: true, html: GOOD_SECTION + '<p>This page makes no finality claim about the anchored record.</p>' },
  { name: 'failing: "the verifier accepted the proof"', pass: false, expect: 'accept/acceptance claim', html: GOOD_SECTION + '<p>The verifier accepted the proof after the anchor landed.</p>' },
  { name: 'passing: <input accept=".pdf"> attribute stays exempt', pass: true, html: GOOD_SECTION + '<p>Attach the document you want to stamp.</p><input type="file" accept=".pdf">' },
  { name: 'passing: <code>finalized</code> and prose "finalized" never trip the finality deny', pass: true, html: GOOD_SECTION + '<p>The block counts as finalized once you check the <code>finalized</code> tag.</p>' },
  { name: 'passing: out-of-scope "accepts a PDF" is not deny-checked', pass: true, html: '<p>This converter accepts a PDF and returns Markdown.</p>' },
];

let bad = 0;
for (const c of CASES) {
  const root = mkdtempSync(join(tmpdir(), 'copy-selftest-'));
  try {
    mkdirSync(join(root, 'public'));
    writeFileSync(join(root, 'public', 'page.html'), `<html><body>${c.html}</body></html>`);
    const r = spawnSync(process.execPath, [GATE, '--root', root], { encoding: 'utf8' });
    const out = (r.stdout || '') + (r.stderr || '');
    const ok = c.pass ? r.status === 0 : r.status !== 0 && out.includes(c.expect);
    console.log(`${ok ? '✓' : '✗'} ${c.name}`);
    if (!ok) { bad++; console.log('  exit ' + r.status + ': ' + out.slice(0, 400)); }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
if (bad) { console.error(`${bad} selftest case(s) failed`); process.exit(1); }
console.log(`check-copy selftest: ${CASES.length} cases ok`);
