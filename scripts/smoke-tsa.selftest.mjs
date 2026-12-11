// smoke-tsa.selftest.mjs — offline self-test for the smoke-tsa classification
// and the degraded-age escalation. No network. Run: node scripts/smoke-tsa.selftest.mjs

import assert from 'node:assert/strict';
import { classifyRelayFailure, mergeHealth, findEscalations } from './smoke-tsa.mjs';

const DAY = 24 * 60 * 60 * 1000;
const NOW = Date.parse('2026-12-20T06:00:00Z');
const UPSTREAM_BODY = (n) => `Timestamp authority returned HTTP ${n}.`;

let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`✓ ${name}`); };

// (a) a CA degraded past the cap fails the scheduled job with a named message
t('(a) degraded past the 7-day cap escalates with a named message', () => {
  const health = { freetsa: { status: 'degraded', since: '2026-12-07', detail: 'upstream failure via relay: HTTP 500' }, digicert: { status: 'ok' } };
  const out = findEscalations(health, NOW, 7);
  assert.equal(out.length, 1);
  assert.match(out[0], /^freetsa: degraded since 2026-12-07 \(13 days, cap 7\)/);
  assert.match(out[0], /HTTP 500/);
});

t('(a) exactly at the cap does not escalate; one day over does', () => {
  const at = { x: { status: 'degraded', since: '2026-12-13' } };   // 7 days before 12-20
  const over = { x: { status: 'degraded', since: '2026-12-12' } }; // 8 days
  assert.deepEqual(findEscalations(at, NOW, 7), []);
  assert.equal(findEscalations(over, NOW, 7).length, 1);
});

// (b) under the cap stays a visible diagnostic
t('(b) degraded under the cap stays a diagnostic with detail and since', () => {
  const prev = { freetsa: { status: 'degraded', since: '2026-12-18' } };
  const results = { freetsa: { status: 'degraded', detail: 'upstream failure via relay: HTTP 503' } };
  const h = mergeHealth(prev, results, NOW);
  assert.deepEqual(h.freetsa, { status: 'degraded', detail: 'upstream failure via relay: HTTP 503', since: '2026-12-18' });
  assert.deepEqual(findEscalations(h, NOW, 7), []);
});

t('since is set on first degradation, dropped on recovery, history of other providers kept', () => {
  const prev = { sigstore: { status: 'ok' }, freetsa: { status: 'degraded', since: '2026-12-07' } };
  const h1 = mergeHealth(prev, { sectigo: { status: 'degraded', detail: 'x' } }, NOW);
  assert.equal(h1.sectigo.since, '2026-12-20');
  assert.deepEqual(h1.freetsa, prev.freetsa); // absent from this run: untouched
  assert.deepEqual(h1.sigstore, prev.sigstore);
  const h2 = mergeHealth(prev, { freetsa: { status: 'ok', detail: 'genTime ...' } }, NOW);
  assert.deepEqual(h2.freetsa, { status: 'ok' });
});

t('a blocking result is recorded degraded with its detail', () => {
  const h = mergeHealth({}, { freetsa: { status: 'degraded', blocking: 'relay rejected our request: HTTP 415' } }, NOW);
  assert.equal(h.freetsa.status, 'degraded');
  assert.equal(h.freetsa.detail, 'relay rejected our request: HTTP 415');
});

// (c) a 200 with the wrong content-type is own-code, not degraded-ok
t('(c) 200 with wrong content-type is own-code (blocking)', () => {
  for (const contentType of ['text/html', 'application/json', '']) {
    const c = classifyRelayFailure({ status: 200, contentType, bodyText: '<html>' });
    assert.equal(c.klass, 'own-code');
    assert.match(c.detail, /expected application\/timestamp-reply/);
  }
});

// (d) upstream 400/404/429 passthrough is upstream-class
t('(d) upstream 400/404/429 passthrough is upstream-class', () => {
  for (const status of [400, 404, 429]) {
    const c = classifyRelayFailure({ status, contentType: 'text/plain', bodyText: UPSTREAM_BODY(status) });
    assert.equal(c.klass, 'upstream', `HTTP ${status} passthrough`);
  }
});

t('(d) the relay\'s own 400/404/405/413/415/429 stay own-code', () => {
  for (const status of [400, 404, 405, 413, 415, 429]) {
    const c = classifyRelayFailure({ status, contentType: 'text/plain', bodyText: 'Not found.' });
    assert.equal(c.klass, 'own-code', `HTTP ${status} own rejection`);
  }
});

t('upstream-class: 403/500/502/503 and the relay 504', () => {
  for (const status of [403, 500, 502, 503, 504]) {
    assert.equal(classifyRelayFailure({ status, contentType: 'text/plain', bodyText: UPSTREAM_BODY(status) }).klass, 'upstream');
  }
  assert.equal(classifyRelayFailure({ status: 504, contentType: 'text/plain', bodyText: 'Timestamp authority did not answer within 25 seconds.' }).klass, 'upstream');
});

console.log(`\nsmoke-tsa selftest: ${n} cases passed`);
