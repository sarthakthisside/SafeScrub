/**
 * SafeScrub Core — Pure client-side PII detection, checksum validation,
 * overlap resolution, redaction, and residual verification.
 * Zero DOM access; safe for both browser (window.SafeScrub) and Node (module.exports).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.SafeScrub = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const ENTITY_TYPES = Object.freeze([
    'CREDIT_CARD',
    'AADHAAR',
    'PAN',
    'EMAIL',
    'IP',
    'PHONE'
  ]);

  const REDACTION_MODES = Object.freeze(['full', 'partial', 'pseudonym']);

  const TYPE_META = Object.freeze({
    CREDIT_CARD: Object.freeze({
      label: 'Credit Card',
      shortTag: 'CRD',
      priority: 6,
      pseudoPrefix: 'CARD'
    }),
    AADHAAR: Object.freeze({
      label: 'Aadhaar',
      shortTag: 'ADH',
      priority: 5,
      pseudoPrefix: 'AADHAAR'
    }),
    PAN: Object.freeze({
      label: 'PAN',
      shortTag: 'PAN',
      priority: 4,
      pseudoPrefix: 'PAN'
    }),
    EMAIL: Object.freeze({
      label: 'Email',
      shortTag: 'EML',
      priority: 3,
      pseudoPrefix: 'USER'
    }),
    IP: Object.freeze({
      label: 'IPv4',
      shortTag: 'IP4',
      priority: 2,
      pseudoPrefix: 'IP'
    }),
    PHONE: Object.freeze({
      label: 'Phone',
      shortTag: 'PHN',
      priority: 1,
      pseudoPrefix: 'PHONE'
    })
  });

  const EVIDENCE_RANK = Object.freeze({
    verified: 3,
    strict: 2,
    'format-only': 1
  });

  const PAN_HOLDER_TYPES = Object.freeze({
    A: 'Association of Persons',
    B: 'Body of Individuals',
    C: 'Company',
    F: 'Firm',
    G: 'Government',
    H: 'HUF',
    J: 'Artificial Juridical Person',
    L: 'Local Authority',
    P: 'Person',
    T: 'Trust'
  });

  // Verhoeff dihedral group multiplication table (D5)
  const VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
  ];

  // Verhoeff position permutation table
  const VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]
  ];

  // Linear-time patterns without nested quantifiers (ReDoS-safe) and digit-boundary lookarounds
  const PATTERN_CREDIT_CARD = /(?<!\d)(?<!\d[ -])\d(?:[ -]?\d){12,18}(?!\d)(?![ -]\d)/g;
  const PATTERN_AADHAAR = /(?<!\d)(?<!\d[ -])(?:[2-9]\d{3} \d{4} \d{4}|[2-9]\d{3}-\d{4}-\d{4}|[2-9]\d{11})(?!\d)(?![ -]\d)/g;
  const PATTERN_PAN = /(?<![A-Za-z0-9])[A-Za-z]{3}[ABCFGHLJPTabcfghljpt][A-Za-z]\d{4}[A-Za-z](?![A-Za-z0-9])/g;
  const PATTERN_EMAIL = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?![A-Za-z0-9_-])/g;
  const PATTERN_IP = /(?<![A-Za-z0-9])(?<![A-Za-z0-9]\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![A-Za-z0-9]|\.[A-Za-z0-9])/g;
  const PATTERN_PHONE_IN = /(?<!\d)(?<!\d[ -])(?<!\+)(?:(?:\+91|91|0)[ -]?)?[6-9](?:[ -]?\d){9}(?!\d)(?![ -]\d)/g;
  const PATTERN_PHONE_INTL = /(?<![A-Za-z0-9+])(?<!\d[ -])\+[1-9](?:[ -]?\d){6,14}(?!\d)(?![ -]\d)/g;

  const SAMPLE_TEXT = [
    '=== [1/4] AUTH & GATEWAY SERVER LOG (v2.4.1.0) ===',
    '2026-11-27 09:41:12Z INFO auth-gw: session=SESS-90128 user=priya.sharma@example.com ip=192.168.1.10 status=200',
    '2026-11-27 09:42:05Z WARN proxy: upstream=203.0.113.45 invalid_src=256.1.1.1 trace=1.2.3.4.5',
    '2026-11-27 09:43:19Z INFO gateway: order=ORD-2026-4821 callback=+91 98765 43210 build=v2.4.1.0',
    '2026-11-27 09:44:01Z DEBUG health: check=ok latency=14ms schema_rev=2.4.1',
    '',
    '=== [2/4] CANDIDATE RESUME SNIPPET ===',
    'Candidate: Priya Sharma (Fictional Applicant Profile)',
    'Primary Email: Priya.Sharma@Example.com | Mobile: 9876543210',
    'Tax Identifier (PAN): ABCPE1234F | Alternate Ref (non-PAN): ABCXE1234F',
    'National ID (Aadhaar): 2341 2341 2346 | Release Tag: 2026.11.27',
    'Experience: 5 years in cloud security & telemetry pipelines (Commit 948271)',
    '',
    '=== [3/4] CUSTOMER SUPPORT TICKET #TKT-78412 ===',
    'Reported By: PRIYA.SHARMA@example.com | Callback: 098765-43210',
    'Issue: Payment retry failed on Order ORD-2026-88412 dated 2026-11-27.',
    'Primary Card Charged: 4111 1111 1111 1111 (Visa test card)',
    'Backup Card Charged: 5555-5555-5555-4444 (Mastercard test card)',
    'Invalid Card Decoys in Log: 4111 1111 1111 1112 and 1234 5678 9012 3456',
    'Verification Ref: 256.1.1.1 | Firmware: 1.2.3.4.5 | Invoice: INV-552019',
    '',
    '=== [4/4] CLINICAL INTAKE NOTE ===',
    'Record Date: 2026-11-27 | Chart ID: MRN-40928 | Portal Contact: priya.sharma@EXAMPLE.com',
    'Patient Identity Docs: Aadhaar 2345-6789-0124, Secondary PAN AAPPV8261K',
    'Telemetry Workstation IP: 10.0.0.255 | App Build: v2.4.1.0',
    'Billing Follow-up: Repeat invoice INV-552019 cleared without exposing raw card.',
    'Non-PII Note: ORD-2026-4821, ABCXE1234F, 256.1.1.1, and 1.2.3.4.5 must stay intact.'
  ].join('\n');

  function stripNonDigits(str) {
    let out = '';
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i);
      if (ch >= 48 && ch <= 57) {
        out += str[i];
      }
    }
    return out;
  }

  /**
   * Luhn checksum gate for 13-19 digit payment cards.
   */
  function luhnCheck(rawDigits) {
    const digits = stripNonDigits(String(rawDigits || ''));
    if (digits.length < 13 || digits.length > 19) return false;
    let sum = 0;
    let doubleNext = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let digit = digits.charCodeAt(i) - 48;
      if (doubleNext) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
      doubleNext = !doubleNext;
    }
    return sum % 10 === 0;
  }

  /**
   * Verhoeff checksum validator for 12-digit Aadhaar numbers.
   */
  function verhoeffCheck(rawDigits) {
    const digits = stripNonDigits(String(rawDigits || ''));
    if (digits.length !== 12) return false;
    let c = 0;
    for (let i = 0; i < 12; i++) {
      const digit = digits.charCodeAt(11 - i) - 48;
      if (digit < 0 || digit > 9) return false;
      c = VERHOEFF_D[c][VERHOEFF_P[i % 8][digit]];
    }
    return c === 0;
  }

  /**
   * Informational card network identifier (never used to reject a Luhn-valid card).
   */
  function detectCardNetwork(rawDigits) {
    const digits = stripNonDigits(String(rawDigits || ''));
    if (/^(34|37)/.test(digits)) return 'Amex';
    if (/^4/.test(digits)) return 'Visa';
    if (/^(5[1-5]|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)/.test(digits)) return 'Mastercard';
    if (/^(60(?!11)|6521|6522|81|82|508)/.test(digits)) return 'RuPay';
    if (/^(6011|64[4-9]|65)/.test(digits)) return 'Discover';
    if (/^(30[0-5]|36|38|39)/.test(digits)) return 'Diners';
    if (/^(352[89]|35[3-8]\d)/.test(digits)) return 'JCB';
    if (/^62/.test(digits)) return 'UnionPay';
    return 'Card';
  }

  function validateEmail(raw) {
    const at = raw.indexOf('@');
    if (at <= 0 || at !== raw.lastIndexOf('@')) return false;
    const local = raw.slice(0, at);
    const domain = raw.slice(at + 1);
    if (local.length > 64 || domain.length < 3 || domain.length > 253) return false;
    if (local[0] === '.' || local[local.length - 1] === '.' || local.indexOf('..') !== -1) {
      return false;
    }
    const labels = domain.split('.');
    if (labels.length < 2) return false;
    for (let i = 0; i < labels.length; i++) {
      const lbl = labels[i];
      if (!lbl || lbl.length > 63 || lbl[0] === '-' || lbl[lbl.length - 1] === '-') {
        return false;
      }
    }
    const tld = labels[labels.length - 1];
    return /^[A-Za-z]{2,24}$/.test(tld);
  }

  function validateIPv4(raw) {
    const parts = raw.split('.');
    if (parts.length !== 4) return false;
    for (let i = 0; i < 4; i++) {
      const p = parts[i];
      if (!p || p.length > 3) return false;
      const val = Number(p);
      if (!Number.isInteger(val) || val < 0 || val > 255) return false;
    }
    return true;
  }

  function validatePAN(raw) {
    if (raw.length !== 10) return null;
    const holder = raw[3].toUpperCase();
    const holderName = PAN_HOLDER_TYPES[holder];
    if (!holderName) return null;
    return { holder, holderName };
  }

  function normalizeEnabledTypes(enabledTypes) {
    const enabled = Object.create(null);
    if (!enabledTypes) {
      for (let i = 0; i < ENTITY_TYPES.length; i++) {
        enabled[ENTITY_TYPES[i]] = true;
      }
      return enabled;
    }
    if (Array.isArray(enabledTypes)) {
      for (let i = 0; i < enabledTypes.length; i++) {
        enabled[enabledTypes[i]] = true;
      }
      return enabled;
    }
    for (let i = 0; i < ENTITY_TYPES.length; i++) {
      const t = ENTITY_TYPES[i];
      enabled[t] = Boolean(enabledTypes[t]);
    }
    return enabled;
  }

  /**
   * Extract and validate raw candidates for enabled types.
   * Returns { candidates, luhnRejected }.
   */
  function extractValidatedCandidates(text, enabledMap, offsetBase) {
    const base = offsetBase || 0;
    const candidates = [];
    let luhnRejected = 0;
    let m;

    if (enabledMap.CREDIT_CARD) {
      PATTERN_CREDIT_CARD.lastIndex = 0;
      while ((m = PATTERN_CREDIT_CARD.exec(text)) !== null) {
        const raw = m[0];
        const digits = stripNonDigits(raw);
        if (luhnCheck(digits)) {
          const network = detectCardNetwork(digits);
          candidates.push({
            type: 'CREDIT_CARD',
            start: base + m.index,
            end: base + m.index + raw.length,
            original: raw,
            status: 'verified',
            badge: 'Luhn \u2713 \u2022 ' + network,
            network: network
          });
        } else {
          luhnRejected++;
        }
      }
    }

    if (enabledMap.AADHAAR) {
      PATTERN_AADHAAR.lastIndex = 0;
      while ((m = PATTERN_AADHAAR.exec(text)) !== null) {
        const raw = m[0];
        const digits = stripNonDigits(raw);
        const passed = verhoeffCheck(digits);
        candidates.push({
          type: 'AADHAAR',
          start: base + m.index,
          end: base + m.index + raw.length,
          original: raw,
          status: passed ? 'verified' : 'format-only',
          badge: passed ? 'Verhoeff \u2713' : 'Format only'
        });
      }
    }

    if (enabledMap.PAN) {
      PATTERN_PAN.lastIndex = 0;
      while ((m = PATTERN_PAN.exec(text)) !== null) {
        const raw = m[0];
        const info = validatePAN(raw);
        if (info) {
          candidates.push({
            type: 'PAN',
            start: base + m.index,
            end: base + m.index + raw.length,
            original: raw,
            status: 'strict',
            badge: 'Holder: ' + info.holder + ' (' + info.holderName + ')'
          });
        }
      }
    }

    if (enabledMap.EMAIL) {
      PATTERN_EMAIL.lastIndex = 0;
      while ((m = PATTERN_EMAIL.exec(text)) !== null) {
        const raw = m[0];
        if (validateEmail(raw)) {
          candidates.push({
            type: 'EMAIL',
            start: base + m.index,
            end: base + m.index + raw.length,
            original: raw,
            status: 'strict',
            badge: 'Email format \u2713'
          });
        }
      }
    }

    if (enabledMap.IP) {
      PATTERN_IP.lastIndex = 0;
      while ((m = PATTERN_IP.exec(text)) !== null) {
        const raw = m[0];
        if (validateIPv4(raw)) {
          candidates.push({
            type: 'IP',
            start: base + m.index,
            end: base + m.index + raw.length,
            original: raw,
            status: 'strict',
            badge: 'IPv4 0\u2013255 \u2713'
          });
        }
      }
    }

    if (enabledMap.PHONE) {
      PATTERN_PHONE_IN.lastIndex = 0;
      while ((m = PATTERN_PHONE_IN.exec(text)) !== null) {
        const raw = m[0];
        candidates.push({
          type: 'PHONE',
          start: base + m.index,
          end: base + m.index + raw.length,
          original: raw,
          status: 'strict',
          badge: 'IN Mobile \u2713'
        });
      }

      PATTERN_PHONE_INTL.lastIndex = 0;
      while ((m = PATTERN_PHONE_INTL.exec(text)) !== null) {
        const raw = m[0];
        const digits = stripNonDigits(raw);
        if (digits.length >= 7 && digits.length <= 15) {
          candidates.push({
            type: 'PHONE',
            start: base + m.index,
            end: base + m.index + raw.length,
            original: raw,
            status: 'strict',
            badge: 'Intl + Phone \u2713'
          });
        }
      }
    }

    return { candidates: candidates, luhnRejected: luhnRejected };
  }

  /**
   * Resolve overlapping candidates using:
   * 1) stronger evidence (verified > strict > format-only)
   * 2) longer match
   * 3) type priority (CREDIT_CARD > AADHAAR > PAN > EMAIL > IP > PHONE)
   * 4) earlier start position
   * Uses a 128-char spatial bucket index for O(K) amortized overlap checks.
   */
  function resolveOverlaps(candidates) {
    if (candidates.length === 0) return [];

    const ranked = candidates.slice().sort(function (a, b) {
      const evDiff = EVIDENCE_RANK[b.status] - EVIDENCE_RANK[a.status];
      if (evDiff !== 0) return evDiff;
      const lenDiff = (b.end - b.start) - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      const prioDiff = TYPE_META[b.type].priority - TYPE_META[a.type].priority;
      if (prioDiff !== 0) return prioDiff;
      return a.start - b.start;
    });

    const BUCKET_SIZE = 128;
    const buckets = new Map();
    const accepted = [];

    for (let i = 0; i < ranked.length; i++) {
      const cand = ranked[i];
      const bStart = Math.floor(cand.start / BUCKET_SIZE);
      const bEnd = Math.floor((cand.end - 1) / BUCKET_SIZE);
      let overlaps = false;

      for (let b = bStart; b <= bEnd && !overlaps; b++) {
        const list = buckets.get(b);
        if (!list) continue;
        for (let j = 0; j < list.length; j++) {
          const existing = list[j];
          if (cand.start < existing.end && existing.start < cand.end) {
            overlaps = true;
            break;
          }
        }
      }

      if (!overlaps) {
        accepted.push(cand);
        for (let b = bStart; b <= bEnd; b++) {
          let list = buckets.get(b);
          if (!list) {
            list = [];
            buckets.set(b, list);
          }
          list.push(cand);
        }
      }
    }

    accepted.sort(function (a, b) {
      return a.start - b.start;
    });

    return accepted;
  }

  /**
   * Detect entities across text.
   * Returns { findings, luhnRejected }.
   */
  function detect(text, options) {
    const src = typeof text === 'string' ? text : '';
    const opts = options || {};
    const enabledMap = normalizeEnabledTypes(opts.enabledTypes);
    const offsetBase = opts.offsetBase || 0;
    const extracted = extractValidatedCandidates(src, enabledMap, offsetBase);
    const findings = resolveOverlaps(extracted.candidates);
    return {
      findings: findings,
      luhnRejected: extracted.luhnRejected
    };
  }

  function maskKeepLast4Digits(raw) {
    const chars = raw.split('');
    let digitsSeenFromRight = 0;
    for (let i = chars.length - 1; i >= 0; i--) {
      const code = chars[i].charCodeAt(0);
      if (code >= 48 && code <= 57) {
        if (digitsSeenFromRight < 4) {
          digitsSeenFromRight++;
        } else {
          chars[i] = 'X';
        }
      }
    }
    return chars.join('');
  }

  function partialMask(type, original) {
    switch (type) {
      case 'CREDIT_CARD':
      case 'AADHAAR':
      case 'PHONE':
        return maskKeepLast4Digits(original);
      case 'PAN':
        return original.slice(0, 5) + 'XXXX' + original.slice(9);
      case 'EMAIL': {
        const at = original.indexOf('@');
        if (at <= 0) return '[REDACTED]';
        return original[0] + '***@' + original.slice(at + 1);
      }
      case 'IP': {
        const parts = original.split('.');
        if (parts.length !== 4) return '[REDACTED]';
        return parts[0] + '.' + parts[1] + '.XXX.XXX';
      }
      default:
        return '[REDACTED]';
    }
  }

  function normalizeForPseudonym(type, original) {
    switch (type) {
      case 'EMAIL':
        return original.toLowerCase();
      case 'PHONE': {
        const digits = stripNonDigits(original);
        return digits.length > 10 ? digits.slice(-10) : digits;
      }
      case 'CREDIT_CARD':
      case 'AADHAAR':
        return stripNonDigits(original);
      case 'PAN':
        return original.toUpperCase();
      case 'IP':
      default:
        return original;
    }
  }

  function createPseudonymState() {
    const counters = Object.create(null);
    for (let i = 0; i < ENTITY_TYPES.length; i++) {
      counters[ENTITY_TYPES[i]] = 0;
    }
    return {
      counters: counters,
      // Map key: `${type}\0${normalized}` -> { placeholder, type, occurrences }
      byKey: new Map(),
      order: []
    };
  }

  function getPseudonym(state, type, original) {
    const norm = normalizeForPseudonym(type, original);
    const mapKey = type + '\u0000' + norm;
    let entry = state.byKey.get(mapKey);
    if (!entry) {
      state.counters[type] = (state.counters[type] || 0) + 1;
      const numStr = String(state.counters[type]).padStart(2, '0');
      const placeholder = TYPE_META[type].pseudoPrefix + '_' + numStr;
      entry = {
        placeholder: placeholder,
        type: type,
        occurrences: 0
      };
      state.byKey.set(mapKey, entry);
      state.order.push(entry);
    }
    entry.occurrences++;
    return entry.placeholder;
  }

  function getPseudonymSummary(state) {
    const summary = new Array(state.order.length);
    for (let i = 0; i < state.order.length; i++) {
      const item = state.order[i];
      summary[i] = {
        placeholder: item.placeholder,
        type: item.type,
        occurrences: item.occurrences
      };
    }
    return summary;
  }

  function computeReplacement(type, original, mode, pseudoState) {
    let rep;
    if (mode === 'partial') {
      rep = partialMask(type, original);
    } else if (mode === 'pseudonym') {
      rep = getPseudonym(pseudoState, type, original);
    } else {
      rep = '[REDACTED]';
    }
    // Enforce CSV structural safety: never emit commas, quotes, or line breaks
    if (/[,"\r\n]/.test(rep)) {
      rep = rep.replace(/[,"\r\n]/g, '_');
    }
    return rep;
  }

  function createEmptyCounts() {
    const counts = Object.create(null);
    for (let i = 0; i < ENTITY_TYPES.length; i++) {
      counts[ENTITY_TYPES[i]] = 0;
    }
    return counts;
  }

  /**
   * Apply redaction to a text segment given non-overlapping findings relative to `offsetBase`.
   */
  function applyRedaction(text, findings, mode, pseudoState, offsetBase) {
    const base = offsetBase || 0;
    const state = pseudoState || createPseudonymState();
    const parts = [];
    const outputSpans = new Array(findings.length);
    const counts = createEmptyCounts();
    let cursor = 0;
    let outLen = 0;

    for (let i = 0; i < findings.length; i++) {
      const f = findings[i];
      const relStart = f.start - base;
      const relEnd = f.end - base;

      if (relStart > cursor) {
        const plain = text.slice(cursor, relStart);
        parts.push(plain);
        outLen += plain.length;
      }

      const replacement = computeReplacement(f.type, f.original, mode, state);
      const outStart = outLen;
      parts.push(replacement);
      outLen += replacement.length;

      counts[f.type] = (counts[f.type] || 0) + 1;
      outputSpans[i] = {
        type: f.type,
        start: f.start,
        end: f.end,
        outStart: outStart,
        outEnd: outLen,
        original: f.original,
        replacement: replacement,
        status: f.status,
        badge: f.badge,
        network: f.network || null
      };

      cursor = relEnd;
    }

    if (cursor < text.length) {
      const tail = text.slice(cursor);
      parts.push(tail);
    }

    return {
      sanitizedText: parts.join(''),
      items: outputSpans,
      counts: counts,
      totalFound: findings.length,
      pseudonyms: getPseudonymSummary(state)
    };
  }

  /**
   * Residual scan checks the sanitized output with ALL six detectors active.
   */
  function residualScan(sanitizedText) {
    const res = detect(sanitizedText, { enabledTypes: ENTITY_TYPES });
    const counts = createEmptyCounts();
    for (let i = 0; i < res.findings.length; i++) {
      const t = res.findings[i].type;
      counts[t] = (counts[t] || 0) + 1;
    }
    return {
      totalRemaining: res.findings.length,
      counts: counts,
      findings: res.findings
    };
  }

  /**
   * Full synchronous pipeline: detect -> redact -> residualScan -> audit summary.
   */
  function sanitize(text, options) {
    const src = typeof text === 'string' ? text : '';
    const opts = options || {};
    const mode = REDACTION_MODES.indexOf(opts.mode) !== -1 ? opts.mode : 'full';
    const startMs = typeof performance !== 'undefined' && performance.now ? performance.now() : Date.now();

    const det = detect(src, { enabledTypes: opts.enabledTypes });
    const pseudoState = opts.pseudoState || createPseudonymState();
    const redacted = applyRedaction(src, det.findings, mode, pseudoState, 0);
    const residual = opts.skipResidual ? null : residualScan(redacted.sanitizedText);

    const endMs = typeof performance !== 'undefined' && performance.now ? performance.now() : Date.now();

    return {
      mode: mode,
      originalLength: src.length,
      sanitizedLength: redacted.sanitizedText.length,
      sanitizedText: redacted.sanitizedText,
      findings: redacted.items,
      counts: redacted.counts,
      totalFound: redacted.totalFound,
      luhnRejected: det.luhnRejected,
      pseudonyms: redacted.pseudonyms,
      residual: residual,
      processingMs: Math.max(0, Number((endMs - startMs).toFixed(2)))
    };
  }

  /**
   * Build privacy-safe JSON audit report (never includes raw PII strings).
   */
  function buildAuditReport(result, meta) {
    const info = meta || {};
    const safeFindings = new Array(result.findings.length);
    for (let i = 0; i < result.findings.length; i++) {
      const f = result.findings[i];
      safeFindings[i] = {
        index: i + 1,
        type: f.type,
        start: f.start,
        end: f.end,
        length: f.end - f.start,
        status: f.status,
        badge: f.badge,
        network: f.network || undefined,
        replacement: f.replacement
      };
    }

    return {
      tool: 'SafeScrub',
      generatedAt: new Date().toISOString(),
      privacyNotice: 'Generated 100% locally in client memory. Contains zero raw PII values.',
      inputName: info.fileName || 'pasted_text',
      mode: result.mode,
      enabledTypes: Array.isArray(info.enabledTypes) ? info.enabledTypes.slice() : ENTITY_TYPES.slice(),
      metrics: {
        totalRedacted: result.totalFound,
        countsByType: Object.assign({}, result.counts),
        luhnShieldRejected: result.luhnRejected,
        processingMs: result.processingMs,
        charactersBefore: result.originalLength,
        charactersAfter: result.sanitizedLength
      },
      residualScan: result.residual
        ? {
            totalRemaining: result.residual.totalRemaining,
            countsByType: Object.assign({}, result.residual.counts)
          }
        : null,
      pseudonymSummary: result.mode === 'pseudonym' ? result.pseudonyms : [],
      findings: safeFindings
    };
  }

  /**
   * Split text into line-aligned chunks (~maxChars each) so large 5 MB files
   * can be processed incrementally without slicing across any entity.
   */
  function splitLineAlignedChunks(text, maxChars) {
    const limit = maxChars || 512 * 1024;
    if (text.length <= limit) return [{ offset: 0, text: text }];
    const chunks = [];
    let pos = 0;
    while (pos < text.length) {
      if (text.length - pos <= limit) {
        chunks.push({ offset: pos, text: text.slice(pos) });
        break;
      }
      let cut = text.indexOf('\n', pos + limit);
      if (cut === -1) {
        cut = text.length;
      } else {
        cut += 1; // keep '\n' attached to end of chunk
      }
      chunks.push({ offset: pos, text: text.slice(pos, cut) });
      pos = cut;
    }
    return chunks;
  }

  return {
    ENTITY_TYPES: ENTITY_TYPES,
    REDACTION_MODES: REDACTION_MODES,
    TYPE_META: TYPE_META,
    PAN_HOLDER_TYPES: PAN_HOLDER_TYPES,
    SAMPLE_TEXT: SAMPLE_TEXT,
    luhnCheck: luhnCheck,
    verhoeffCheck: verhoeffCheck,
    detectCardNetwork: detectCardNetwork,
    validateEmail: validateEmail,
    validateIPv4: validateIPv4,
    validatePAN: validatePAN,
    detect: detect,
    partialMask: partialMask,
    normalizeForPseudonym: normalizeForPseudonym,
    createPseudonymState: createPseudonymState,
    getPseudonymSummary: getPseudonymSummary,
    applyRedaction: applyRedaction,
    residualScan: residualScan,
    sanitize: sanitize,
    buildAuditReport: buildAuditReport,
    splitLineAlignedChunks: splitLineAlignedChunks
  };
}));
