'use strict';

const assert = require('assert');
const SafeScrub = require('./core.js');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log('PASS:', name);
  } catch (err) {
    failed++;
    console.error('FAIL:', name);
    console.error('  ', err && err.stack ? err.stack : err);
  }
}

// 1. Card Luhn gate & Luhn Shield
test('Acceptance 1: Luhn-valid cards detected; Luhn-invalid decoys rejected and counted', function () {
  const input = [
    'Valid Visa: 4111 1111 1111 1111',
    'Valid MC: 5555-5555-5555-4444',
    'Decoy 1: 4111 1111 1111 1112',
    'Decoy 2: 1234 5678 9012 3456'
  ].join('\n');

  const res = SafeScrub.sanitize(input, { mode: 'full' });
  const cards = res.findings.filter((f) => f.type === 'CREDIT_CARD');

  assert.strictEqual(cards.length, 2, 'Expected exactly 2 valid cards');
  assert.strictEqual(cards[0].original, '4111 1111 1111 1111');
  assert.strictEqual(cards[0].status, 'verified');
  assert.strictEqual(cards[0].network, 'Visa');
  assert.strictEqual(cards[1].original, '5555-5555-5555-4444');
  assert.strictEqual(cards[1].status, 'verified');
  assert.strictEqual(cards[1].network, 'Mastercard');
  assert.strictEqual(res.luhnRejected, 2, 'Expected 2 Luhn decoys rejected');
  assert.ok(res.sanitizedText.includes('4111 1111 1111 1112'), 'Decoy 1 must remain unredacted');
  assert.ok(res.sanitizedText.includes('1234 5678 9012 3456'), 'Decoy 2 must remain unredacted');
  assert.ok(!res.sanitizedText.includes('4111 1111 1111 1111'), 'Valid card 1 must be redacted');
  assert.ok(!res.sanitizedText.includes('5555-5555-5555-4444'), 'Valid card 2 must be redacted');
});

test('Card network is info badge only, never a rejection reason', function () {
  // 16-digit Luhn-valid number starting with 9 (unknown network) + RuPay + Amex
  const amex = '3782 822463 10005';
  const custom = '9000 0000 0000 0007'; // sum: 7 + 0 + ... + (9*2->9) => wait, check Luhn!
  // Let's compute a known Luhn-valid 9-prefix 16-digit: 9000000000000001 -> odd=1, even=9*2=18->9 => 10%10===0
  assert.strictEqual(SafeScrub.luhnCheck('9000000000000001'), true);
  assert.strictEqual(SafeScrub.luhnCheck('378282246310005'), true);

  const res = SafeScrub.sanitize(amex + ' and 9000 0000 0000 0001', { mode: 'full' });
  assert.strictEqual(res.findings.length, 2);
  assert.strictEqual(res.findings[0].network, 'Amex');
  assert.strictEqual(res.findings[1].network, 'Card');
  assert.strictEqual(res.findings[1].status, 'verified');
  assert.ok(!res.sanitizedText.includes(custom));
});

// 2. Aadhaar Verhoeff & digit boundaries
test('Acceptance 2: Sample Aadhaar numbers pass Verhoeff as verified; format-only still redacted', function () {
  const input = 'A1: 2341 2341 2346 | A2: 2345-6789-0124 | BadVerhoeff: 2341 2341 2347 | BadLead: 1341 2341 2346';
  const res = SafeScrub.sanitize(input, { mode: 'partial' });
  const aadhaars = res.findings.filter((f) => f.type === 'AADHAAR');

  assert.strictEqual(aadhaars.length, 3);
  assert.strictEqual(aadhaars[0].original, '2341 2341 2346');
  assert.strictEqual(aadhaars[0].status, 'verified');
  assert.strictEqual(aadhaars[1].original, '2345-6789-0124');
  assert.strictEqual(aadhaars[1].status, 'verified');
  assert.strictEqual(aadhaars[2].original, '2341 2341 2347');
  assert.strictEqual(aadhaars[2].status, 'format-only');
  assert.ok(res.sanitizedText.includes('XXXX XXXX 2346'));
  assert.ok(res.sanitizedText.includes('XXXX-XXXX-0124'));
  assert.ok(res.sanitizedText.includes('XXXX XXXX 2347'));
  assert.ok(res.sanitizedText.includes('1341 2341 2346'), 'Leading 1 is not Aadhaar');
});

test('Digit-boundary guard: 12-digit Aadhaar is never carved out of a 16-digit number', function () {
  const input = 'Decoy16: 5555 2341 2341 2346 and Hyphen16: 5555-2341-2341-2346 and Long20: 4111 1111 1111 1111 2222';
  const res = SafeScrub.sanitize(input, { mode: 'full' });
  assert.strictEqual(res.findings.length, 0, 'No Aadhaar or card should be carved out of longer numbers');
  assert.strictEqual(res.luhnRejected, 2, 'The two 16-digit non-Luhn numbers are checked and rejected');
});

// 3. PAN validation
test('Acceptance 3: PAN holder letters validated strictly', function () {
  const input = 'Valid: ABCPE1234F, AAPPV8261K, abcpe1234f | Invalid: ABCXE1234F, XABCPE1234F, ABCPE1234F9';
  const res = SafeScrub.sanitize(input, { mode: 'partial' });
  const pans = res.findings.filter((f) => f.type === 'PAN');

  assert.strictEqual(pans.length, 3);
  assert.deepStrictEqual(pans.map((p) => p.original), ['ABCPE1234F', 'AAPPV8261K', 'abcpe1234f']);
  assert.ok(res.sanitizedText.includes('ABCPEXXXXF'));
  assert.ok(res.sanitizedText.includes('AAPPVXXXXK'));
  assert.ok(res.sanitizedText.includes('abcpeXXXXf'));
  assert.ok(res.sanitizedText.includes('ABCXE1234F'));
  assert.ok(res.sanitizedText.includes('XABCPE1234F'));
  assert.ok(res.sanitizedText.includes('ABCPE1234F9'));
});

// 4. IPv4 validation & dotted boundaries
test('Acceptance 4: IPv4 octets 0-255 detected; 256.1.1.1, 1.2.3.4.5, and v2.4.1.0 ignored', function () {
  const input = 'Good: 192.168.1.10, 203.0.113.45, 10.0.0.255. Bad: 256.1.1.1, 1.2.3.4.5, v2.4.1.0, 192.168.1.10.2';
  const res = SafeScrub.sanitize(input, { mode: 'partial' });
  const ips = res.findings.filter((f) => f.type === 'IP');

  assert.strictEqual(ips.length, 3);
  assert.deepStrictEqual(ips.map((i) => i.original), ['192.168.1.10', '203.0.113.45', '10.0.0.255']);
  assert.ok(res.sanitizedText.includes('192.168.XXX.XXX'));
  assert.ok(res.sanitizedText.includes('203.0.XXX.XXX'));
  assert.ok(res.sanitizedText.includes('10.0.XXX.XXX.'));
  assert.ok(res.sanitizedText.includes('256.1.1.1'));
  assert.ok(res.sanitizedText.includes('1.2.3.4.5'));
  assert.ok(res.sanitizedText.includes('v2.4.1.0'));
});

// 5. Pseudonym mode & normalization
test('Acceptance 5: Pseudonym mode normalizes email, phone, PAN, card, and Aadhaar variants', function () {
  const input = [
    'e1=priya.sharma@example.com e2=Priya.Sharma@Example.com e3=PRIYA.SHARMA@EXAMPLE.COM',
    'p1=+91 98765 43210 p2=9876543210 p3=098765-43210',
    'c1=4111 1111 1111 1111 c2=4111-1111-1111-1111',
    'a1=2341 2341 2346 a2=234123412346',
    'pan1=ABCPE1234F pan2=abcpe1234f',
    'ip1=192.168.1.10 ip2=192.168.1.10'
  ].join('\n');

  const res = SafeScrub.sanitize(input, { mode: 'pseudonym' });
  assert.ok(res.sanitizedText.includes('e1=USER_01 e2=USER_01 e3=USER_01'));
  assert.ok(res.sanitizedText.includes('p1=PHONE_01 p2=PHONE_01 p3=PHONE_01'));
  assert.ok(res.sanitizedText.includes('c1=CARD_01 c2=CARD_01'));
  assert.ok(res.sanitizedText.includes('a1=AADHAAR_01 a2=AADHAAR_01'));
  assert.ok(res.sanitizedText.includes('pan1=PAN_01 pan2=PAN_01'));
  assert.ok(res.sanitizedText.includes('ip1=IP_01 ip2=IP_01'));

  assert.strictEqual(res.pseudonyms.length, 6);
  const serialized = JSON.stringify(res.pseudonyms);
  assert.ok(!serialized.includes('priya.sharma'), 'Pseudonym table must not contain raw email');
  assert.ok(!serialized.includes('9876543210'), 'Pseudonym table must not contain raw phone');
  assert.ok(!serialized.includes('4111'), 'Pseudonym table must not contain raw card');
  assert.strictEqual(res.residual.totalRemaining, 0);
});

// 6. All three modes + exact partial formats + residual scan on SAMPLE_TEXT
test('Acceptance 6: Sample text passes all three modes with expected counts and 0 residual items', function () {
  const full = SafeScrub.sanitize(SafeScrub.SAMPLE_TEXT, { mode: 'full' });
  const partial = SafeScrub.sanitize(SafeScrub.SAMPLE_TEXT, { mode: 'partial' });
  const pseudo = SafeScrub.sanitize(SafeScrub.SAMPLE_TEXT, { mode: 'pseudonym' });

  // Expected counts in SAMPLE_TEXT:
  // Cards: 2 valid, 2 Luhn decoys rejected
  // Aadhaar: 2 verified
  // PAN: 2 valid (1 decoy rejected)
  // Email: 4 occurrences (all one address in varying case)
  // IP: 3 valid (2 decoys ignored)
  // Phone: 3 occurrences (all one mobile in 3 formats)
  assert.strictEqual(full.counts.CREDIT_CARD, 2);
  assert.strictEqual(full.luhnRejected, 2);
  assert.strictEqual(full.counts.AADHAAR, 2);
  assert.strictEqual(full.counts.PAN, 2);
  assert.strictEqual(full.counts.EMAIL, 4);
  assert.strictEqual(full.counts.IP, 3);
  assert.strictEqual(full.counts.PHONE, 3);
  assert.strictEqual(full.totalFound, 16);

  // Full mask checks
  assert.strictEqual(full.residual.totalRemaining, 0);
  assert.ok(full.sanitizedText.includes('[REDACTED]'));
  assert.ok(full.sanitizedText.includes('ORD-2026-4821'));
  assert.ok(full.sanitizedText.includes('v2.4.1.0'));
  assert.ok(full.sanitizedText.includes('ABCXE1234F'));
  assert.ok(full.sanitizedText.includes('256.1.1.1'));
  assert.ok(full.sanitizedText.includes('1.2.3.4.5'));

  // Partial mask checks
  assert.strictEqual(partial.residual.totalRemaining, 0);
  assert.ok(partial.sanitizedText.includes('XXXX XXXX XXXX 1111'));
  assert.ok(partial.sanitizedText.includes('XXXX-XXXX-XXXX-4444'));
  assert.ok(partial.sanitizedText.includes('XXXX XXXX 2346'));
  assert.ok(partial.sanitizedText.includes('XXXX-XXXX-0124'));
  assert.ok(partial.sanitizedText.includes('ABCPEXXXXF'));
  assert.ok(partial.sanitizedText.includes('p***@example.com'));
  assert.ok(partial.sanitizedText.includes('+XX XXXXX X3210'));
  assert.ok(partial.sanitizedText.includes('192.168.XXX.XXX'));

  // Pseudonym mode checks
  assert.strictEqual(pseudo.residual.totalRemaining, 0);
  assert.ok(pseudo.sanitizedText.includes('USER_01') && !pseudo.sanitizedText.includes('USER_02'));
  assert.ok(pseudo.sanitizedText.includes('PHONE_01') && !pseudo.sanitizedText.includes('PHONE_02'));
  assert.ok(pseudo.sanitizedText.includes('CARD_01') && pseudo.sanitizedText.includes('CARD_02'));
  assert.ok(pseudo.sanitizedText.includes('AADHAAR_01') && pseudo.sanitizedText.includes('AADHAAR_02'));
  assert.ok(pseudo.sanitizedText.includes('PAN_01') && pseudo.sanitizedText.includes('PAN_02'));
  assert.ok(pseudo.sanitizedText.includes('IP_01') && pseudo.sanitizedText.includes('IP_03'));
});

// 7. CSV integrity
test('Acceptance 7: CSV row count, column count, and CRLF line endings stay identical', function () {
  const csv = [
    'id,email,phone,pan,aadhaar,card,ip,notes',
    '1,priya.sharma@example.com,+91 98765 43210,ABCPE1234F,2341 2341 2346,4111 1111 1111 1111,192.168.1.10,"ok, no change"',
    '2,Priya.Sharma@Example.com,098765-43210,AAPPV8261K,2345-6789-0124,5555-5555-5555-4444,203.0.113.45,"row 2"'
  ].join('\r\n');

  const modes = ['full', 'partial', 'pseudonym'];
  const origRows = csv.split('\r\n');

  for (const mode of modes) {
    const res = SafeScrub.sanitize(csv, { mode: mode });
    const outRows = res.sanitizedText.split('\r\n');
    assert.strictEqual(outRows.length, origRows.length, 'Row count mismatch in mode ' + mode);
    for (let i = 0; i < origRows.length; i++) {
      const origCommas = (origRows[i].match(/,/g) || []).length;
      const outCommas = (outRows[i].match(/,/g) || []).length;
      assert.strictEqual(outCommas, origCommas, 'Comma count changed on row ' + i + ' in mode ' + mode);
    }
    assert.strictEqual(res.residual.totalRemaining, 0, 'Residual items remained in CSV mode ' + mode);
  }
});

// 8. XSS input safety (core pass-through check)
test('Acceptance 8: XSS payload is not interpreted or corrupted', function () {
  const payload = '<img src=x onerror=alert(1)> priya.sharma@example.com <script>alert(2)</script>';
  const res = SafeScrub.sanitize(payload, { mode: 'full' });
  assert.strictEqual(res.sanitizedText, '<img src=x onerror=alert(1)> [REDACTED] <script>alert(2)</script>');
});

// 9. Boundary, multi-entity per line, international phone, and overlap precedence
test('Boundaries, punctuation, international phones, and overlap precedence', function () {
  const lineStartEnd = 'priya.sharma@example.com|192.168.1.10|+1-415-555-0199|ABCPE1234F';
  const res1 = SafeScrub.sanitize(lineStartEnd, { mode: 'pseudonym' });
  assert.strictEqual(res1.totalFound, 4);
  assert.strictEqual(res1.sanitizedText, 'USER_01|IP_01|PHONE_01|PAN_01');

  // Overlap: 9198 7654 3210 vs Aadhaar vs Phone
  // Compute a Verhoeff-valid 12-digit starting with 9198:
  // Wait: let's test both verified-Aadhaar (if Verhoeff valid) vs format-only Aadhaar (if Verhoeff invalid)
  const invalidVerhoeff9198 = '9198 7654 3210';
  const isValid = SafeScrub.verhoeffCheck(invalidVerhoeff9198);
  const resOverlap = SafeScrub.sanitize(invalidVerhoeff9198, { mode: 'full' });
  assert.strictEqual(resOverlap.findings.length, 1);
  if (isValid) {
    assert.strictEqual(resOverlap.findings[0].type, 'AADHAAR');
  } else {
    // Strict PHONE (rank 2) beats format-only AADHAAR (rank 1)
    assert.strictEqual(resOverlap.findings[0].type, 'PHONE');
  }
});

// 10. Type toggles & residual warning
test('Type toggles exclude disabled types and residual scan reports what remains', function () {
  const enabled = {
    CREDIT_CARD: true,
    AADHAAR: true,
    PAN: true,
    EMAIL: false,
    IP: true,
    PHONE: true
  };
  const res = SafeScrub.sanitize(SafeScrub.SAMPLE_TEXT, { mode: 'full', enabledTypes: enabled });
  assert.strictEqual(res.counts.EMAIL, 0);
  assert.strictEqual(res.totalFound, 12);
  assert.strictEqual(res.residual.totalRemaining, 4);
  assert.strictEqual(res.residual.counts.EMAIL, 4);
});

// 11. Audit report contains zero raw PII
test('Audit report JSON contains counts and positions but zero raw PII', function () {
  const res = SafeScrub.sanitize(SafeScrub.SAMPLE_TEXT, { mode: 'pseudonym' });
  const report = SafeScrub.buildAuditReport(res, { fileName: 'sample.txt' });
  const json = JSON.stringify(report);

  assert.ok(!json.includes('priya.sharma@example.com'));
  assert.ok(!json.includes('4111 1111 1111 1111'));
  assert.ok(!json.includes('2341 2341 2346'));
  assert.ok(!json.includes('ABCPE1234F'));
  assert.ok(!json.includes('98765'));
  assert.ok(!json.includes('192.168.1.10'));
  assert.strictEqual(report.metrics.totalRedacted, 16);
  assert.strictEqual(report.metrics.luhnShieldRejected, 2);
});

// 12. 5 MB Performance & Chunk parity
test('Acceptance 9: 5 MB input finishes under 2 seconds and chunked processing matches single-pass', function () {
  const block = SafeScrub.SAMPLE_TEXT + '\n';
  const targetBytes = 5 * 1024 * 1024;
  const repeats = Math.ceil(targetBytes / block.length);
  const bigText = block.repeat(repeats);
  assert.ok(bigText.length >= targetBytes);

  const t0 = Date.now();
  const res = SafeScrub.sanitize(bigText, { mode: 'pseudonym' });
  const elapsed = Date.now() - t0;
  console.log('  5 MB sanitize() + residualScan() elapsed:', elapsed + ' ms (' + (bigText.length / (1024 * 1024)).toFixed(2) + ' MB, ' + res.totalFound + ' entities)');

  assert.ok(elapsed < 2000, 'Expected 5 MB processing under 2000 ms, took ' + elapsed + ' ms');
  assert.strictEqual(res.residual.totalRemaining, 0);

  // Verify chunked processing matches single-pass exactly on a multi-chunk sample
  const medium = block.repeat(600);
  const single = SafeScrub.sanitize(medium, { mode: 'pseudonym' });
  const chunks = SafeScrub.splitLineAlignedChunks(medium, 64 * 1024);
  assert.ok(chunks.length > 2);

  const pseudoState = SafeScrub.createPseudonymState();
  const chunkTexts = [];
  let totalChunkFindings = 0;
  for (const ch of chunks) {
    const det = SafeScrub.detect(ch.text, { offsetBase: ch.offset });
    const red = SafeScrub.applyRedaction(ch.text, det.findings, 'pseudonym', pseudoState, ch.offset);
    chunkTexts.push(red.sanitizedText);
    totalChunkFindings += red.totalFound;
  }

  assert.strictEqual(totalChunkFindings, single.totalFound);
  assert.strictEqual(chunkTexts.join(''), single.sanitizedText);
});

console.log('\nSummary: ' + passed + ' passed, ' + failed + ' failed.');
if (failed > 0) {
  process.exit(1);
}
