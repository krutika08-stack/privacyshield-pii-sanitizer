/**
 * PrivacyShield — Client-Side PII Data Sanitizer
 * 100% in-browser detection, validation, highlighting, redaction, and export.
 * Zero network calls, zero persistent storage of user input, zero console PII logging.
 */
(function (root) {
  'use strict';

  const CATEGORIES = {
    email: { label: 'Email', prefix: 'EMAIL', priority: 6 },
    credit_card: { label: 'Credit Card', prefix: 'CARD', priority: 5 },
    ip: { label: 'IP Address', prefix: 'IP', priority: 4 },
    pan: { label: 'PAN', prefix: 'PAN', priority: 3 },
    aadhaar: { label: 'Aadhaar', prefix: 'AADHAAR', priority: 2 },
    phone: { label: 'Phone', prefix: 'PHONE', priority: 1 }
  };

  const SAMPLE_TEXT = [
    '=== PrivacyShield Security Incident & KYC Audit Log ===',
    'Reporter: Kavya Sharma <kavya.sharma@finvault.in>',
    'Primary Contact: +91 98765 43210 | Backup: +91-9820112233',
    'Escalation CC: ops.audit@finvault.in (Notify kavya.sharma@finvault.in on resolution)',
    'Callback Verified: +91 98765 43210',
    '',
    'Network Telemetry:',
    '  Source IPv4: 192.168.42.18',
    '  Gateway IPv6: 2001:0db8:85a3:0000:0000:8a2e:0370:7334',
    '  Link-Local IPv6: fe80::1',
    '',
    'Identity & Payment Records:',
    '  PAN Number: BNZPM2501K',
    '  Aadhaar ID: 5489 2310 7742',
    '  Alt Aadhaar: 6123-4567-8901',
    '  Corporate Card (Valid Luhn): 4532-0151-1283-0366',
    '  Secondary Card (Valid Luhn): 5425 2334 3010 9903',
    '  Internal Batch Ref (Non-Luhn 16-digit): 8412-9034-5518-7741'
  ].join('\n');

  /* ==========================================================================
     Validators & Helpers
     ========================================================================== */

  function isAlphaNum(ch) {
    return ch !== undefined && /[A-Za-z0-9]/.test(ch);
  }

  function isWordBoundaryChar(ch) {
    return ch !== undefined && /[A-Za-z0-9_]/.test(ch);
  }

  function isValidLuhn(digits) {
    if (!/^\d{13,19}$/.test(digits)) return false;
    if (/^0+$/.test(digits)) return false;

    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let digit = digits.charCodeAt(i) - 48;
      if (shouldDouble) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  function isValidEmail(email) {
    const atIndex = email.indexOf('@');
    if (atIndex <= 0 || atIndex !== email.lastIndexOf('@')) return false;

    const local = email.slice(0, atIndex);
    const domain = email.slice(atIndex + 1);

    if (local.length < 1 || local.length > 64) return false;
    if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
    if (domain.length < 3 || domain.length > 253) return false;

    const labels = domain.split('.');
    if (labels.length < 2) return false;

    for (let i = 0; i < labels.length; i++) {
      const label = labels[i];
      if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label)) {
        return false;
      }
    }

    const tld = labels[labels.length - 1];
    return /^[A-Za-z]{2,}$/.test(tld);
  }

  function isValidIPv4(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4) return false;
    for (let i = 0; i < 4; i++) {
      if (!/^(?:0|[1-9]\d{0,2})$/.test(parts[i])) return false;
      if (Number(parts[i]) > 255) return false;
    }
    return true;
  }

  function isValidIPv6(ip) {
    if (!ip || ip.length < 3 || ip.length > 45) return false;
    if (ip.includes(':::')) return false;

    const colonCount = (ip.match(/:/g) || []).length;
    if (colonCount < 2) return false;

    const doubleColonParts = ip.split('::');
    if (doubleColonParts.length > 2) return false;

    const hasCompression = doubleColonParts.length === 2;
    if (!hasCompression && (ip.startsWith(':') || ip.endsWith(':'))) return false;

    const leftGroups = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const rightGroups = hasCompression && doubleColonParts[1] ? doubleColonParts[1].split(':') : [];

    // Reject single leading or trailing colon like :1::2 or 1::2:
    if (hasCompression) {
      if (doubleColonParts[0] === '' && ip.startsWith(':') && !ip.startsWith('::')) return false;
      if (doubleColonParts[1] === '' && ip.endsWith(':') && !ip.endsWith('::')) return false;
      if (leftGroups.some((g) => g === '') || rightGroups.some((g) => g === '')) return false;
    } else if (leftGroups.some((g) => g === '')) {
      return false;
    }

    const combined = leftGroups.concat(rightGroups);
    if (combined.length === 0) return false;

    let hextetCount = 0;
    for (let i = 0; i < combined.length; i++) {
      const group = combined[i];
      if (group.includes('.')) {
        // IPv4-mapped suffix is only valid as the very last group
        if (i !== combined.length - 1) return false;
        if (!isValidIPv4(group)) return false;
        hextetCount += 2;
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return false;
        hextetCount += 1;
      }
    }

    if (hasCompression) {
      return hextetCount >= 1 && hextetCount <= 7;
    }
    return hextetCount === 8;
  }

  /* ==========================================================================
     Category Detectors
     ========================================================================== */

  function detectEmails(text) {
    const results = [];
    const regex = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
    let match;

    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      const start = match.index;
      const end = start + value.length;

      const prev = text[start - 1];
      const next = text[end];

      if (prev !== undefined && /[A-Za-z0-9._%+-]/.test(prev)) continue;
      if (next !== undefined && (/[A-Za-z0-9_-]/.test(next) || (next === '.' && isAlphaNum(text[end + 1])))) {
        continue;
      }
      if (!isValidEmail(value)) continue;

      results.push({
        start,
        end,
        type: 'email',
        value,
        normalizedValue: value.toLowerCase()
      });
    }
    return results;
  }

  function detectCreditCards(text) {
    const results = [];
    // Support grouped 13-19 digit card numbers or contiguous 13-19 digits
    const regex = /(?:\d{4}(?:([ -])\d{4}){3}(?:\1\d{1,3})?(?![A-Za-z0-9._])|\d{4}([ -])\d{6}\2\d{4,5}(?![A-Za-z0-9._])|\d{13,19}(?![A-Za-z0-9._]))/g;
    let match;

    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      const start = match.index;
      const end = start + value.length;

      const prev = text[start - 1];
      const next = text[end];

      if (prev !== undefined && /[A-Za-z0-9._-]/.test(prev)) continue;
      if (next === '-' && isAlphaNum(text[end + 1])) continue;
      if (/\d[ -]$/.test(text.slice(0, start))) continue;

      const digits = value.replace(/[ -]/g, '');
      if (!isValidLuhn(digits)) continue;

      results.push({
        start,
        end,
        type: 'credit_card',
        value,
        normalizedValue: digits
      });
    }
    return results;
  }

  function detectIPs(text) {
    const results = [];

    // 1. IPv6 detection (checked before IPv4; overlap resolver also enforces longest span)
    const ipv6Regex = /(?:[0-9a-fA-F]{1,4}:|::)[0-9a-fA-F:.]*/g;
    let match6;
    while ((match6 = ipv6Regex.exec(text)) !== null) {
      let value = match6[0];
      const start = match6.index;

      // Strip trailing punctuation like '.' or ':' if not part of valid '::'
      while (value.length > 0 && value.endsWith('.') && !isValidIPv6(value)) {
        value = value.slice(0, -1);
      }

      const end = start + value.length;
      const prev = text[start - 1];
      const prev2 = text[start - 2];
      const next = text[end];

      if (prev !== undefined && /[A-Za-z0-9.]/.test(prev)) continue;
      if (prev === ':' && prev2 !== undefined && /[0-9a-fA-F:]/.test(prev2)) continue;
      if (next !== undefined && (/[A-Za-z0-9]/.test(next) || (next === '.' && isAlphaNum(text[end + 1])))) continue;
      if (next === ':' && text[end + 1] !== undefined && /[0-9a-fA-F:]/.test(text[end + 1])) continue;

      if (!isValidIPv6(value)) continue;

      results.push({
        start,
        end,
        type: 'ip',
        subtype: 'ipv6',
        value,
        normalizedValue: value.toLowerCase()
      });
    }

    // 2. IPv4 detection
    const ipv4Regex = /(?:\d{1,3}\.){3}\d{1,3}/g;
    let match4;
    while ((match4 = ipv4Regex.exec(text)) !== null) {
      const value = match4[0];
      const start = match4.index;
      const end = start + value.length;

      const prev = text[start - 1];
      const next = text[end];

      if (prev !== undefined && /[A-Za-z0-9.]/.test(prev)) continue;
      if (next !== undefined && (/[A-Za-z0-9]/.test(next) || (next === '.' && isAlphaNum(text[end + 1])))) continue;
      if (!isValidIPv4(value)) continue;

      results.push({
        start,
        end,
        type: 'ip',
        subtype: 'ipv4',
        value,
        normalizedValue: value
      });
    }

    return results;
  }

  function detectPAN(text) {
    const results = [];
    const regex = /[A-Z]{5}[0-9]{4}[A-Z]/g;
    let match;

    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      const start = match.index;
      const end = start + value.length;

      if (isWordBoundaryChar(text[start - 1]) || isWordBoundaryChar(text[end])) continue;

      results.push({
        start,
        end,
        type: 'pan',
        value,
        normalizedValue: value
      });
    }
    return results;
  }

  function detectAadhaar(text) {
    const results = [];
    const regex = /(?:\d{4}([ -])\d{4}\1\d{4}|\d{12})/g;
    let match;

    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      const start = match.index;
      const end = start + value.length;

      const prev = text[start - 1];
      const next = text[end];

      if (prev !== undefined && /[A-Za-z0-9._+-]/.test(prev)) continue;
      if (/\d[ -]$/.test(text.slice(0, start))) continue;
      if (next !== undefined && /[A-Za-z0-9._]/.test(next)) continue;
      if (/^[ -]?\d/.test(text.slice(end))) continue;

      const digits = value.replace(/[ -]/g, '');
      // Reject all-zero or zero-prefixed numbers (e.g., zero-padded IDs)
      if (digits[0] === '0' || /^(\d)\1{11}$/.test(digits)) continue;

      results.push({
        start,
        end,
        type: 'aadhaar',
        value,
        normalizedValue: digits
      });
    }
    return results;
  }

  function detectPhones(text) {
    const results = [];
    const regex = /(?:\(\+?91\)[ .-]?|\+91[ .-]?|91[ .-]|0[ .-]?)?(?:[6-9]\d{9}|[6-9]\d{4}[ .-]\d{5}|[6-9]\d{2}[ .-]\d{3}[ .-]\d{4}|\([6-9]\d{2}\)[ .-]\d{3}[ .-]\d{4})/g;
    let match;

    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      const start = match.index;
      const end = start + value.length;

      const prev = text[start - 1];
      const next = text[end];

      const startsWithPlusOrParen = value.startsWith('+') || value.startsWith('(');
      if (!startsWithPlusOrParen && prev !== undefined && /[A-Za-z0-9+._-]/.test(prev)) continue;
      if (startsWithPlusOrParen && prev !== undefined && /[A-Za-z0-9.]/.test(prev)) continue;
      if (/\d[ .-]$/.test(text.slice(0, start))) continue;
      if (next !== undefined && /[A-Za-z0-9._]/.test(next)) continue;
      if (/^[ .-]\d/.test(text.slice(end))) continue;

      const digits = value.replace(/\D/g, '');
      const local10 = digits.slice(-10);
      if (!/^[6-9]\d{9}$/.test(local10)) continue;

      results.push({
        start,
        end,
        type: 'phone',
        value,
        normalizedValue: local10
      });
    }
    return results;
  }

  /* ==========================================================================
     Overlap Resolution & Detection Orchestration
     ========================================================================== */

  function resolveOverlaps(candidates) {
    // Prefer longest span first, then higher category priority, then earlier start
    const sorted = candidates.slice().sort((a, b) => {
      const lenDiff = (b.end - b.start) - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      const prioDiff = CATEGORIES[b.type].priority - CATEGORIES[a.type].priority;
      if (prioDiff !== 0) return prioDiff;
      return a.start - b.start;
    });

    const selected = [];
    for (let i = 0; i < sorted.length; i++) {
      const candidate = sorted[i];
      let overlaps = false;
      for (let j = 0; j < selected.length; j++) {
        const existing = selected[j];
        if (candidate.start < existing.end && candidate.end > existing.start) {
          overlaps = true;
          break;
        }
      }
      if (!overlaps) {
        selected.push(candidate);
      }
    }

    selected.sort((a, b) => a.start - b.start);
    return selected;
  }

  function detectPII(text) {
    if (!text) return [];
    const candidates = []
      .concat(detectEmails(text))
      .concat(detectCreditCards(text))
      .concat(detectIPs(text))
      .concat(detectPAN(text))
      .concat(detectAadhaar(text))
      .concat(detectPhones(text));

    return resolveOverlaps(candidates);
  }

  /* ==========================================================================
     Redaction Modes
     ========================================================================== */

  function partialMaskEmail(value) {
    const atIndex = value.indexOf('@');
    const local = value.slice(0, atIndex);
    const domain = value.slice(atIndex + 1);
    if (local.length <= 1) {
      return '*@' + domain;
    }
    return local[0] + '****@' + domain;
  }

  function partialMaskPhone(value) {
    const digits = value.replace(/\D/g, '');
    const last4 = digits.slice(-4);
    return '******' + last4;
  }

  function partialMaskAadhaar(value) {
    const digits = value.replace(/\D/g, '');
    return 'XXXX XXXX ' + digits.slice(-4);
  }

  function partialMaskPAN(value) {
    return 'XXXXX' + value.slice(5, 9) + 'X';
  }

  function partialMaskCreditCard(value) {
    const digits = value.replace(/\D/g, '');
    return 'XXXX-XXXX-XXXX-' + digits.slice(-4);
  }

  function partialMaskIP(value) {
    if (value.includes(':')) {
      const parts = value.split(':').filter((p) => p !== '');
      const prefix = parts.slice(0, 2).join(':');
      return (prefix || '****') + ':****:****';
    }
    const octets = value.split('.');
    return octets[0] + '.' + octets[1] + '.***.***';
  }

  function createPseudonymizer() {
    const state = {};
    Object.keys(CATEGORIES).forEach((cat) => {
      state[cat] = { count: 0, map: new Map() };
    });

    return function getPseudonym(match) {
      const bucket = state[match.type];
      const key = match.normalizedValue || match.value;
      if (bucket.map.has(key)) {
        return bucket.map.get(key);
      }
      bucket.count += 1;
      const num = String(bucket.count).padStart(2, '0');
      const token = CATEGORIES[match.type].prefix + '_' + num;
      bucket.map.set(key, token);
      return token;
    };
  }

  function getReplacement(match, mode, getPseudonym) {
    if (mode === 'full') {
      return '[REDACTED]';
    }
    if (mode === 'partial') {
      switch (match.type) {
        case 'email':
          return partialMaskEmail(match.value);
        case 'phone':
          return partialMaskPhone(match.value);
        case 'aadhaar':
          return partialMaskAadhaar(match.value);
        case 'pan':
          return partialMaskPAN(match.value);
        case 'credit_card':
          return partialMaskCreditCard(match.value);
        case 'ip':
          return partialMaskIP(match.value);
        default:
          return '[REDACTED]';
      }
    }
    if (mode === 'pseudonym') {
      return getPseudonym(match);
    }
    return '[REDACTED]';
  }

  /* ==========================================================================
     RFC-4180 CSV Span Scanner (Preserves exact structure, rows, columns & quotes)
     ========================================================================== */

  function parseCsvCellSpans(text) {
    const spans = [];
    const len = text.length;
    let i = 0;

    while (i < len) {
      if (text[i] === '"') {
        const contentStart = i + 1;
        i += 1;
        while (i < len) {
          if (text[i] === '"') {
            if (text[i + 1] === '"') {
              i += 2;
            } else {
              break;
            }
          } else {
            i += 1;
          }
        }
        const contentEnd = i < len ? i : len;
        if (i < len && text[i] === '"') i += 1;
        spans.push({ contentStart, contentEnd });
        while (i < len && text[i] !== ',' && text[i] !== '\n' && text[i] !== '\r') {
          i += 1;
        }
      } else {
        const contentStart = i;
        while (i < len && text[i] !== ',' && text[i] !== '\n' && text[i] !== '\r') {
          i += 1;
        }
        spans.push({ contentStart, contentEnd: i });
      }

      if (i < len && text[i] === ',') {
        i += 1;
      } else if (i < len && text[i] === '\r') {
        i += 1;
        if (i < len && text[i] === '\n') i += 1;
      } else if (i < len && text[i] === '\n') {
        i += 1;
      }
    }

    return spans;
  }

  /* ==========================================================================
     Main Sanitization Engine
     ========================================================================== */

  function sanitizeText(text, mode, options) {
    const opts = options || {};
    const isCsv = Boolean(opts.isCsv);
    const activeMode = mode || 'full';

    const stats = {
      email: 0,
      phone: 0,
      ip: 0,
      pan: 0,
      aadhaar: 0,
      credit_card: 0,
      total: 0
    };

    if (!text) {
      return {
        originalText: '',
        sanitizedText: '',
        matches: [],
        outputSegments: [],
        stats
      };
    }

    let rawMatches = [];
    if (isCsv) {
      const cellSpans = parseCsvCellSpans(text);
      for (let i = 0; i < cellSpans.length; i++) {
        const span = cellSpans[i];
        if (span.contentEnd <= span.contentStart) continue;
        const cellText = text.slice(span.contentStart, span.contentEnd);
        const cellMatches = detectPII(cellText);
        for (let j = 0; j < cellMatches.length; j++) {
          const m = cellMatches[j];
          rawMatches.push({
            start: span.contentStart + m.start,
            end: span.contentStart + m.end,
            type: m.type,
            subtype: m.subtype,
            value: m.value,
            normalizedValue: m.normalizedValue
          });
        }
      }
      rawMatches.sort((a, b) => a.start - b.start);
    } else {
      rawMatches = detectPII(text);
    }

    const getPseudonym = createPseudonymizer();
    const matches = [];
    const outputSegments = [];
    let sanitizedParts = [];
    let cursor = 0;

    for (let i = 0; i < rawMatches.length; i++) {
      const m = rawMatches[i];
      const replacement = getReplacement(m, activeMode, getPseudonym);

      if (m.start > cursor) {
        const plain = text.slice(cursor, m.start);
        sanitizedParts.push(plain);
        outputSegments.push({ isRedacted: false, text: plain });
      }

      sanitizedParts.push(replacement);
      outputSegments.push({ isRedacted: true, text: replacement, type: m.type });

      matches.push({
        start: m.start,
        end: m.end,
        type: m.type,
        subtype: m.subtype,
        value: m.value,
        normalizedValue: m.normalizedValue,
        replacement
      });

      stats[m.type] += 1;
      stats.total += 1;
      cursor = m.end;
    }

    if (cursor < text.length) {
      const tail = text.slice(cursor);
      sanitizedParts.push(tail);
      outputSegments.push({ isRedacted: false, text: tail });
    }

    return {
      originalText: text,
      sanitizedText: sanitizedParts.join(''),
      matches,
      outputSegments,
      stats
    };
  }

  /* ==========================================================================
     Self-Contained Unit Test Suite
     ========================================================================== */

  function runSelfTestSuite() {
    const cases = [];

    function test(name, fn) {
      try {
        fn();
        cases.push({ name, passed: true, detail: 'OK' });
      } catch (err) {
        cases.push({ name, passed: false, detail: err && err.message ? err.message : String(err) });
      }
    }

    function assertEqual(actual, expected, msg) {
      if (actual !== expected) {
        throw new Error((msg || 'Mismatch') + ' — expected: ' + JSON.stringify(expected) + ', got: ' + JSON.stringify(actual));
      }
    }

    function assertTrue(cond, msg) {
      if (!cond) {
        throw new Error(msg || 'Expected condition to be true');
      }
    }

    test('Email detection and boundary checks', () => {
      const res = sanitizeText('Contact john.doe+sec@company.co.in or invalid..dot@test.com', 'full');
      assertEqual(res.stats.email, 1);
      assertEqual(res.matches[0].value, 'john.doe+sec@company.co.in');
      assertEqual(res.sanitizedText, 'Contact [REDACTED] or invalid..dot@test.com');
    });

    test('Indian phone variations (+91, spaces, hyphens, 0-prefix, 10-digit)', () => {
      const input = 'A: +91 98765 43210, B: +91-9876543210, C: 09123456789, D: 9988776655, Bad: 1234567890';
      const res = sanitizeText(input, 'full');
      assertEqual(res.stats.phone, 4);
      assertTrue(res.sanitizedText.includes('Bad: 1234567890'), 'Must ignore numbers not starting with 6-9');
    });

    test('IPv4 valid and invalid octets / leading zeros / sentence punctuation', () => {
      const input = 'Valid 10.0.0.1 and 255.255.255.0. Invalid 999.10.1.1, 01.2.3.4, 1.2.3.4.5, v192.168.1.1';
      const res = sanitizeText(input, 'full');
      assertEqual(res.stats.ip, 2);
      assertEqual(res.matches[0].value, '10.0.0.1');
      assertEqual(res.matches[1].value, '255.255.255.0');
    });

    test('IPv6 full, compressed, loopback, sentence period, and timestamp non-false-positive', () => {
      const input = 'v6: 2001:0db8:85a3:0000:0000:8a2e:0370:7334, short: ::1, link: fe80::1. time: 12:34:56';
      const res = sanitizeText(input, 'full');
      assertEqual(res.stats.ip, 3);
      assertTrue(res.sanitizedText.includes('link: [REDACTED].'), 'Trailing sentence period must stay outside IPv6');
      assertTrue(res.sanitizedText.includes('time: 12:34:56'), 'Timestamp must not be flagged as IPv6');
    });

    test('Indian PAN format ABCDE1234F and lowercase non-match', () => {
      const res = sanitizeText('PAN: ABCDE1234F, lower: abcde1234f, long: ABCDE1234F9', 'partial');
      assertEqual(res.stats.pan, 1);
      assertEqual(res.sanitizedText, 'PAN: XXXXX1234X, lower: abcde1234f, long: ABCDE1234F9');
    });

    test('Indian Aadhaar 12 digits with spaces/hyphens and zero-prefix guard', () => {
      const res = sanitizeText('ID1: 5489 2310 7742, ID2: 6123-4567-8901, Zero: 0000 1234 5678', 'partial');
      assertEqual(res.stats.aadhaar, 2);
      assertTrue(res.sanitizedText.includes('XXXX XXXX 7742'));
      assertTrue(res.sanitizedText.includes('XXXX XXXX 8901'));
      assertTrue(res.sanitizedText.includes('0000 1234 5678'));
    });

    test('Credit card Luhn validation passes real cards and rejects non-Luhn 16-digit numbers', () => {
      const input = 'Good: 4532-0151-1283-0366, Amex: 3782 822463 10005, Bad: 8412-9034-5518-7741, Zeros: 0000000000000000';
      const res = sanitizeText(input, 'partial');
      assertEqual(res.stats.credit_card, 2);
      assertEqual(res.stats.aadhaar, 0, 'Non-Luhn 16-digit number must not leak into Aadhaar');
      assertEqual(res.stats.phone, 0, 'Non-Luhn 16-digit number must not leak into Phone');
      assertTrue(res.sanitizedText.includes('XXXX-XXXX-XXXX-0366'));
      assertTrue(res.sanitizedText.includes('XXXX-XXXX-XXXX-0005'));
      assertTrue(res.sanitizedText.includes('8412-9034-5518-7741'));
      assertTrue(res.sanitizedText.includes('0000000000000000'));
    });

    test('Overlapping patterns: email containing phone/PAN and IPv6 containing IPv4', () => {
      const input = 'Mail ABCDE1234F.9876543210@corp.in via ::ffff:192.0.2.128';
      const res = sanitizeText(input, 'full');
      assertEqual(res.stats.email, 1);
      assertEqual(res.stats.ip, 1);
      assertEqual(res.stats.pan, 0);
      assertEqual(res.stats.phone, 0);
      assertEqual(res.stats.total, 2);
      assertEqual(res.sanitizedText, 'Mail [REDACTED] via [REDACTED]');
    });

    test('Partial Mask formatting for all required categories', () => {
      const input = 'k@gmail.com | kavya@gmail.com | 9876501234 | 5489 2310 1234 | ABCDE1234F | 4532-0151-1283-0366';
      const res = sanitizeText(input, 'partial');
      assertEqual(
        res.sanitizedText,
        '*@gmail.com | k****@gmail.com | ******1234 | XXXX XXXX 1234 | XXXXX1234X | XXXX-XXXX-XXXX-0366'
      );
    });

    test('Consistent Pseudonymization across repeated values and separate categories', () => {
      const input = [
        '1: alice@example.com / +91 98765 43210 / 10.0.0.1',
        '2: bob@example.com / 9876543210 / 10.0.0.1',
        '3: alice@example.com / +91-9123456789'
      ].join('\n');
      const res = sanitizeText(input, 'pseudonym');
      const expected = [
        '1: EMAIL_01 / PHONE_01 / IP_01',
        '2: EMAIL_02 / PHONE_01 / IP_01',
        '3: EMAIL_01 / PHONE_02'
      ].join('\n');
      assertEqual(res.sanitizedText, expected);
      assertEqual(res.stats.email, 3, 'Stats must count total detected occurrences');
      assertEqual(res.stats.phone, 3);
      assertEqual(res.stats.ip, 2);
      assertEqual(res.stats.total, 8);
    });

    test('CSV structure preservation across quoted fields and line breaks', () => {
      const csv = [
        'name,email,phone,notes',
        '"Sharma, Kavya",kavya@finvault.in,+91 98765 43210,"PAN ABCDE1234F"',
        '"Rao,Dev",kavya@finvault.in,9876543210,"Ref 8412-9034-5518-7741"'
      ].join('\r\n');
      const res = sanitizeText(csv, 'pseudonym', { isCsv: true });
      const expected = [
        'name,email,phone,notes',
        '"Sharma, Kavya",EMAIL_01,PHONE_01,"PAN PAN_01"',
        '"Rao,Dev",EMAIL_01,PHONE_01,"Ref 8412-9034-5518-7741"'
      ].join('\r\n');
      assertEqual(res.sanitizedText, expected);
    });

    test('Sample text covers all 6 categories, repeats, and non-Luhn number', () => {
      const res = sanitizeText(SAMPLE_TEXT, 'pseudonym');
      assertTrue(res.stats.email >= 3, 'Sample should have >= 3 email occurrences');
      assertTrue(res.stats.phone >= 3, 'Sample should have >= 3 phone occurrences');
      assertTrue(res.stats.ip >= 3, 'Sample should have >= 3 IP occurrences');
      assertTrue(res.stats.pan >= 1, 'Sample should have >= 1 PAN');
      assertTrue(res.stats.aadhaar >= 2, 'Sample should have >= 2 Aadhaar');
      assertTrue(res.stats.credit_card === 2, 'Sample should have exactly 2 Luhn-valid credit cards');
      assertTrue(res.sanitizedText.includes('8412-9034-5518-7741'), 'Sample non-Luhn number must remain unredacted');
    });

    const passed = cases.filter((c) => c.passed).length;
    return {
      total: cases.length,
      passed,
      failed: cases.length - passed,
      cases
    };
  }

  /* ==========================================================================
     Browser UI Controller
     ========================================================================== */

  function initUI() {
    const dom = {
      input: document.getElementById('pii-input'),
      dropZone: document.getElementById('drop-zone'),
      fileInput: document.getElementById('file-input'),
      uploadBtn: document.getElementById('upload-btn'),
      sampleBtn: document.getElementById('sample-btn'),
      clearBtn: document.getElementById('clear-btn'),
      copyBtn: document.getElementById('copy-btn'),
      downloadBtn: document.getElementById('download-btn'),
      fmtTxtBtn: document.getElementById('fmt-txt-btn'),
      fmtCsvBtn: document.getElementById('fmt-csv-btn'),
      charCount: document.getElementById('char-count'),
      lineCount: document.getElementById('line-count'),
      csvModeIndicator: document.getElementById('csv-mode-indicator'),
      fileBadge: document.getElementById('file-badge'),
      statusPill: document.getElementById('detection-status-pill'),
      originalPreview: document.getElementById('original-preview'),
      sanitizedPreview: document.getElementById('sanitized-preview'),
      toastContainer: document.getElementById('toast-container'),
      modeRadios: document.querySelectorAll('input[name="redaction-mode"]'),
      openTestsBtn: document.getElementById('open-tests-btn'),
      closeTestsBtn: document.getElementById('close-tests-btn'),
      runTestsBtn: document.getElementById('run-tests-btn'),
      testModal: document.getElementById('test-modal'),
      testSummary: document.getElementById('test-summary'),
      testResults: document.getElementById('test-results'),
      stats: {
        total: document.getElementById('stat-total'),
        email: document.getElementById('stat-email'),
        phone: document.getElementById('stat-phone'),
        ip: document.getElementById('stat-ip'),
        pan: document.getElementById('stat-pan'),
        aadhaar: document.getElementById('stat-aadhaar'),
        credit_card: document.getElementById('stat-credit_card')
      }
    };

    const appState = {
      mode: 'full',
      exportFormat: 'txt',
      loadedFileName: null,
      isCsvFile: false,
      lastResult: sanitizeText('', 'full', { isCsv: false })
    };

    function showToast(message, variant) {
      const toast = document.createElement('div');
      toast.className = 'toast toast-' + (variant || 'info');
      toast.textContent = message;
      dom.toastContainer.appendChild(toast);

      setTimeout(() => {
        if (toast.parentNode) {
          toast.parentNode.removeChild(toast);
        }
      }, 3600);
    }

    function setExportFormat(fmt) {
      appState.exportFormat = fmt === 'csv' ? 'csv' : 'txt';
      const isCsv = appState.exportFormat === 'csv';
      dom.fmtTxtBtn.classList.toggle('is-active', !isCsv);
      dom.fmtTxtBtn.setAttribute('aria-pressed', String(!isCsv));
      dom.fmtCsvBtn.classList.toggle('is-active', isCsv);
      dom.fmtCsvBtn.setAttribute('aria-pressed', String(isCsv));
      dom.csvModeIndicator.textContent = isCsv ? 'Mode: CSV Structure Preserved' : 'Mode: Plain Text';
    }

    function updateFileBadge() {
      if (appState.loadedFileName) {
        dom.fileBadge.textContent = appState.loadedFileName;
        dom.fileBadge.classList.remove('hidden');
      } else {
        dom.fileBadge.textContent = '';
        dom.fileBadge.classList.add('hidden');
      }
    }

    function clearElement(el) {
      while (el.firstChild) {
        el.removeChild(el.firstChild);
      }
    }

    function createEmptyState(title, desc) {
      const wrap = document.createElement('div');
      wrap.className = 'empty-state';
      const pTitle = document.createElement('p');
      pTitle.className = 'empty-title';
      pTitle.textContent = title;
      const pDesc = document.createElement('p');
      pDesc.className = 'empty-desc';
      pDesc.textContent = desc;
      wrap.appendChild(pTitle);
      wrap.appendChild(pDesc);
      return wrap;
    }

    function renderOriginalPanel(text, matches) {
      clearElement(dom.originalPreview);

      if (!text) {
        dom.originalPreview.appendChild(
          createEmptyState(
            'No text to inspect yet',
            'Paste text above, drop a .txt or .csv file, or click Load Sample Text to see live PII highlighting.'
          )
        );
        return;
      }

      if (matches.length === 0) {
        const banner = document.createElement('div');
        banner.className = 'clean-banner';
        banner.textContent = 'No PII Detected — Input appears clean across all 6 monitored categories.';
        dom.originalPreview.appendChild(banner);
        dom.originalPreview.appendChild(document.createTextNode(text));
        return;
      }

      const frag = document.createDocumentFragment();
      let cursor = 0;

      for (let i = 0; i < matches.length; i++) {
        const m = matches[i];
        if (m.start > cursor) {
          frag.appendChild(document.createTextNode(text.slice(cursor, m.start)));
        }

        const mark = document.createElement('mark');
        mark.className = 'pii-mark pii-' + m.type;
        mark.title = CATEGORIES[m.type].label + ' -> ' + m.replacement;
        mark.appendChild(document.createTextNode(m.value));

        const tag = document.createElement('span');
        tag.className = 'pii-tag';
        tag.textContent = CATEGORIES[m.type].prefix;
        mark.appendChild(tag);

        frag.appendChild(mark);
        cursor = m.end;
      }

      if (cursor < text.length) {
        frag.appendChild(document.createTextNode(text.slice(cursor)));
      }

      dom.originalPreview.appendChild(frag);
    }

    function renderSanitizedPanel(result) {
      clearElement(dom.sanitizedPreview);

      if (!result.originalText) {
        dom.sanitizedPreview.appendChild(
          createEmptyState(
            'Sanitized output will appear here',
            'All detected PII is redacted live in your browser before copying or downloading.'
          )
        );
        return;
      }

      if (result.matches.length === 0) {
        const banner = document.createElement('div');
        banner.className = 'clean-banner';
        banner.textContent = 'Clean Output — No redactions required.';
        dom.sanitizedPreview.appendChild(banner);
        dom.sanitizedPreview.appendChild(document.createTextNode(result.sanitizedText));
        return;
      }

      const frag = document.createDocumentFragment();
      for (let i = 0; i < result.outputSegments.length; i++) {
        const seg = result.outputSegments[i];
        if (seg.isRedacted) {
          const span = document.createElement('span');
          span.className = 'redacted-token';
          span.textContent = seg.text;
          frag.appendChild(span);
        } else {
          frag.appendChild(document.createTextNode(seg.text));
        }
      }

      dom.sanitizedPreview.appendChild(frag);
    }

    function updateStatsAndStatus(text, result) {
      dom.charCount.textContent = String(text.length);
      dom.lineCount.textContent = text ? String(text.split(/\r\n|\r|\n/).length) : '0';

      Object.keys(dom.stats).forEach((key) => {
        dom.stats[key].textContent = String(result.stats[key] || 0);
      });

      dom.statusPill.className = 'status-pill';
      if (!text) {
        dom.statusPill.classList.add('status-idle');
        dom.statusPill.textContent = 'Waiting for input';
      } else if (result.stats.total === 0) {
        dom.statusPill.classList.add('status-clean');
        dom.statusPill.textContent = 'No PII Detected';
      } else {
        dom.statusPill.classList.add('status-detected');
        const noun = result.stats.total === 1 ? 'Entity' : 'Entities';
        dom.statusPill.textContent = result.stats.total + ' ' + noun + ' Highlighted';
      }
    }

    function processCurrentInput() {
      const text = dom.input.value;
      const isCsv = appState.isCsvFile || appState.exportFormat === 'csv';
      const result = sanitizeText(text, appState.mode, { isCsv });
      appState.lastResult = result;

      updateStatsAndStatus(text, result);
      renderOriginalPanel(text, result.matches);
      renderSanitizedPanel(result);
    }

    function isAllowedFile(file) {
      if (!file || !file.name) return false;
      const lower = file.name.toLowerCase();
      return lower.endsWith('.txt') || lower.endsWith('.csv');
    }

    function handleFileUpload(file) {
      if (!file) return;
      if (!isAllowedFile(file)) {
        showToast('Unsupported file type. Please upload a .txt or .csv file.', 'error');
        return;
      }

      const reader = new FileReader();
      reader.onload = function (event) {
        const content = typeof event.target.result === 'string' ? event.target.result : '';
        const isCsv = file.name.toLowerCase().endsWith('.csv');

        appState.loadedFileName = file.name;
        appState.isCsvFile = isCsv;
        setExportFormat(isCsv ? 'csv' : 'txt');
        updateFileBadge();

        dom.input.value = content;
        processCurrentInput();

        if (!content.trim()) {
          showToast('Loaded "' + file.name + '" (file is empty).', 'info');
        } else {
          showToast('Loaded "' + file.name + '" locally (' + content.length + ' chars).', 'success');
        }
      };

      reader.onerror = function () {
        showToast('Could not read the selected file.', 'error');
      };

      reader.readAsText(file);
    }

    function buildExportFilename() {
      const ext = appState.exportFormat === 'csv' ? 'csv' : 'txt';
      if (appState.loadedFileName) {
        const base = appState.loadedFileName.replace(/\.(txt|csv)$/i, '');
        return base + '_sanitized.' + ext;
      }
      const dateStr = new Date().toISOString().slice(0, 10);
      return 'privacyshield_sanitized_' + dateStr + '.' + ext;
    }

    function downloadSanitizedOutput() {
      if (!dom.input.value) {
        showToast('Nothing to download. Enter text or upload a file first.', 'error');
        return;
      }

      // Always re-run sanitization right before export to guarantee original text is never exported
      const isCsv = appState.isCsvFile || appState.exportFormat === 'csv';
      const safeResult = sanitizeText(dom.input.value, appState.mode, { isCsv });
      const content = safeResult.sanitizedText;
      const mimeType = appState.exportFormat === 'csv'
        ? 'text/csv;charset=utf-8'
        : 'text/plain;charset=utf-8';
      const filename = buildExportFilename();

      const blob = new Blob([content], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      setTimeout(() => URL.revokeObjectURL(url), 1000);

      showToast('Downloaded ' + filename + ' (' + safeResult.stats.total + ' redactions applied).', 'success');
    }

    function copySanitizedOutput() {
      if (!dom.input.value) {
        showToast('Nothing to copy. Enter text or load sample data first.', 'error');
        return;
      }

      const textToCopy = appState.lastResult.sanitizedText;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(textToCopy).then(
          () => showToast('Sanitized output copied to clipboard.', 'success'),
          () => fallbackCopy(textToCopy)
        );
      } else {
        fallbackCopy(textToCopy);
      }
    }

    function fallbackCopy(text) {
      const helper = document.createElement('textarea');
      helper.value = text;
      helper.setAttribute('readonly', '');
      helper.className = 'sr-only';
      document.body.appendChild(helper);
      helper.select();
      try {
        const ok = document.execCommand('copy');
        showToast(ok ? 'Sanitized output copied to clipboard.' : 'Clipboard copy failed.', ok ? 'success' : 'error');
      } catch (_err) {
        showToast('Clipboard copy is blocked in this context.', 'error');
      }
      document.body.removeChild(helper);
    }

    function resetAll() {
      dom.input.value = '';
      dom.fileInput.value = '';
      appState.loadedFileName = null;
      appState.isCsvFile = false;
      setExportFormat('txt');
      updateFileBadge();
      processCurrentInput();
      showToast('Cleared input and reset sanitized output.', 'info');
    }

    function renderSelfTestResults() {
      const report = runSelfTestSuite();
      clearElement(dom.testResults);

      dom.testSummary.textContent =
        report.passed + ' / ' + report.total + ' tests passed' +
        (report.failed > 0 ? ' (' + report.failed + ' failed)' : ' — All checks verified');

      for (let i = 0; i < report.cases.length; i++) {
        const c = report.cases[i];
        const row = document.createElement('div');
        row.className = 'test-row ' + (c.passed ? 'test-row-pass' : 'test-row-fail');

        const label = document.createElement('span');
        label.textContent = c.passed ? c.name : c.name + ' — ' + c.detail;

        const tag = document.createElement('span');
        tag.className = 'test-status-tag ' + (c.passed ? 'test-pass' : 'test-fail');
        tag.textContent = c.passed ? 'PASS' : 'FAIL';

        row.appendChild(label);
        row.appendChild(tag);
        dom.testResults.appendChild(row);
      }
    }

    // Event bindings
    dom.input.addEventListener('input', processCurrentInput);

    dom.modeRadios.forEach((radio) => {
      radio.addEventListener('change', (e) => {
        if (e.target.checked) {
          appState.mode = e.target.value;
          processCurrentInput();
        }
      });
    });

    dom.uploadBtn.addEventListener('click', () => dom.fileInput.click());
    dom.fileInput.addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) handleFileUpload(file);
    });

    dom.dropZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dom.dropZone.classList.add('is-dragover');
    });

    dom.dropZone.addEventListener('dragleave', (e) => {
      if (!dom.dropZone.contains(e.relatedTarget)) {
        dom.dropZone.classList.remove('is-dragover');
      }
    });

    dom.dropZone.addEventListener('drop', (e) => {
      e.preventDefault();
      dom.dropZone.classList.remove('is-dragover');
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (file) handleFileUpload(file);
    });

    dom.sampleBtn.addEventListener('click', () => {
      appState.loadedFileName = null;
      appState.isCsvFile = false;
      setExportFormat('txt');
      updateFileBadge();
      dom.input.value = SAMPLE_TEXT;
      processCurrentInput();
      showToast('Loaded sample dataset containing all 6 PII categories.', 'info');
    });

    dom.clearBtn.addEventListener('click', resetAll);
    dom.copyBtn.addEventListener('click', copySanitizedOutput);
    dom.downloadBtn.addEventListener('click', downloadSanitizedOutput);

    dom.fmtTxtBtn.addEventListener('click', () => {
      appState.isCsvFile = false;
      setExportFormat('txt');
      processCurrentInput();
    });

    dom.fmtCsvBtn.addEventListener('click', () => {
      setExportFormat('csv');
      processCurrentInput();
    });

    dom.openTestsBtn.addEventListener('click', () => {
      dom.testModal.classList.remove('hidden');
      renderSelfTestResults();
    });

    dom.closeTestsBtn.addEventListener('click', () => {
      dom.testModal.classList.add('hidden');
    });

    dom.testModal.addEventListener('click', (e) => {
      if (e.target === dom.testModal) {
        dom.testModal.classList.add('hidden');
      }
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !dom.testModal.classList.contains('hidden')) {
        dom.testModal.classList.add('hidden');
      }
    });

    dom.runTestsBtn.addEventListener('click', renderSelfTestResults);

    // Initial render
    processCurrentInput();
  }

  if (typeof document !== 'undefined') {
    document.addEventListener('DOMContentLoaded', initUI);
  }

  const api = {
    CATEGORIES,
    SAMPLE_TEXT,
    isValidLuhn,
    isValidEmail,
    isValidIPv4,
    isValidIPv6,
    detectPII,
    sanitizeText,
    parseCsvCellSpans,
    runSelfTestSuite
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.PrivacyShield = api;
  }
})(typeof window !== 'undefined' ? window : globalThis);
