// github-tsa-certificates.test.mjs: two real GitHub timestamp tokens, one signed
// before GitHub's certificate change (2026-11-18) and one after (2026-12-16).
// Both must verify against the pinned chain; a copy of each with one byte
// changed must be rejected. Self-contained; run with: node tests/github-tsa-certificates.test.mjs

import { verifyTstBinding, parseTstDer } from '../public/js/tst.js';

const TOKENS = {
  before: 'MIIC0DADAgEAMIICxwYJKoZIhvcNAQcCoIICuDCCArQCAQMxDTALBglghkgBZQMEAgIwgbsGCyqGSIb3DQEJEAEEoIGrBIGoMIGlAgEBBgkrBgEEAYO/MAIwMTANBglghkgBZQMEAgEFAAQg5X85klz8TpiUemhkFagqfORse6CYOxnVuy1ogujFh0oCFCIJEdJhyGU82+K+6e7h2ZjWmiFwGA8yMDI2MTExODAwMTgzNlowAwIBAaA2pDQwMjEVMBMGA1UEChMMR2l0SHViLCBJbmMuMRkwFwYDVQQDExBUU0EgVGltZXN0YW1waW5noAAxggHeMIIB2gIBATBKMDIxFTATBgNVBAoTDEdpdEh1YiwgSW5jLjEZMBcGA1UEAxMQVFNBIGludGVybWVkaWF0ZQIUFzPb1un+DvofqFPzAXiB5slHM1IwCwYJYIZIAWUDBAICoIIBBTAaBgkqhkiG9w0BCQMxDQYLKoZIhvcNAQkQAQQwHAYJKoZIhvcNAQkFMQ8XDTI2MTExODAwMTgzNlowPwYJKoZIhvcNAQkEMTIEME9mLMOwQxYbDjQuUsB0QRMhhOSQTr78aqoASsYqGOc6570rOJJlRCD+cCSdhnJ2sTCBhwYLKoZIhvcNAQkQAi8xeDB2MHQwcgQgRBbIrnMUamOhN8LlW+jecOPJrzBzvzmLqrqo2wgXztcwTjA2pDQwMjEVMBMGA1UEChMMR2l0SHViLCBJbmMuMRkwFwYDVQQDExBUU0EgaW50ZXJtZWRpYXRlAhQXM9vW6f4O+h+oU/MBeIHmyUczUjAKBggqhkjOPQQDAwRnMGUCMGR48CAL0IJbWo7k2S5CkX57Lbf+ve/MQarElDH2k8G8U//ZB1Gqob2p7ag+T+OL3QIxAPLmrDGb6tzOOqvIOvnGcSMXHL9VdaNb8HYDfFfWu60LLlb9vckKj9pCgv1qLacm9A==',
  after: 'MIIC0jADAgEAMIICyQYJKoZIhvcNAQcCoIICujCCArYCAQMxDTALBglghkgBZQMEAgIwgbwGCyqGSIb3DQEJEAEEoIGsBIGpMIGmAgEBBgkrBgEEAYO/MAIwMTANBglghkgBZQMEAgEFAAQgeyD/fC7s5BwAgRYbUPxOD3S+wYRAbjIqwTaIjAQMZDUCFQCNM5qBQVKNUoj7zofkP7TKNZiQpBgPMjAyNjEyMTYyMTQ1MzhaMAMCAQGgNqQ0MDIxFTATBgNVBAoTDEdpdEh1YiwgSW5jLjEZMBcGA1UEAxMQVFNBIFRpbWVzdGFtcGluZ6AAMYIB3zCCAdsCAQEwSjAyMRUwEwYDVQQKEwxHaXRIdWIsIEluYy4xGTAXBgNVBAMTEFRTQSBpbnRlcm1lZGlhdGUCFGX6aRDb/mFMjXnfZuVCyEiKEX05MAsGCWCGSAFlAwQCAqCCAQUwGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNjEyMTYyMTQ1MzhaMD8GCSqGSIb3DQEJBDEyBDDNjJUlna1fItwWtsw1E9h6RqVhTVThIQx3RxP8LdY2F2TQCFGZXdJkLb6KqNbR3iMwgYcGCyqGSIb3DQEJEAIvMXgwdjB0MHIEIBaSSW4JnyJeLdaP2kRXQT2OxKoBD04rl2B4B8KlF7pLME4wNqQ0MDIxFTATBgNVBAoTDEdpdEh1YiwgSW5jLjEZMBcGA1UEAxMQVFNBIGludGVybWVkaWF0ZQIUZfppENv+YUyNed9m5ULISIoRfTkwCgYIKoZIzj0EAwMEaDBmAjEA3iM9b6VNCL+9iUef6YnqcASnFUdab89SEQ3PHwC+Pm4dLze5FLsGvzfRdYpaIlILAjEAixbcHtKDVKqxQ1C+c4Vi+Hk9+gZUL8D0tvTY76wRbxiW4X9ANDi/FzUSOKhBFARb',
};

const ORIGIN = 'https://timestamp.githubapp.com/api/v1/timestamp';
let failed = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? ' (' + detail + ')' : ''}`);
  if (!ok) failed++;
};

for (const [name, b64] of Object.entries(TOKENS)) {
  const der = Buffer.from(b64, 'base64');
  const { tstInfo } = parseTstDer(new Uint8Array(der));
  const hash = Buffer.from(tstInfo.messageImprint.hashedMessage.valueBlock.valueHexView).toString('hex');
  const bind = (d) => ({ log_origin: ORIGIN, anchored_hash: 'sha256:' + hash, proof: Buffer.from(d).toString('base64') });

  const good = await verifyTstBinding(bind(der));
  check(`${name} token verifies`, good.ok, good.error);

  const bad = Buffer.from(der);
  bad[bad.length - 5] ^= 0x01;
  const rejected = await verifyTstBinding(bind(bad));
  check(`${name} token with one altered byte is rejected`, !rejected.ok);
}

if (failed) { console.log(`${failed} failed`); process.exit(1); }
console.log('all passed');
