# SafeScrub — Zero-Network Client-Side PII Sanitizer

**SafeScrub** detects, validates, classifies, and redacts sensitive PII directly inside the browser. Pasting confidential logs, support tickets, or CSVs into an online sanitizer is itself a data leak—SafeScrub executes 100% locally in memory with zero network traffic, enforced via a strict Content Security Policy (`connect-src 'none'`).

---

## Features

- **6 Sensitive Entity Types**:
  - **Credit Card (`CREDIT_CARD`)**: 13–19 digits (optional spaces/hyphens), gated by the **Luhn checksum**. Failing look-alikes are rejected and counted under **Luhn Shield**. Card networks (`Visa`, `Mastercard`, `Amex`, `RuPay`, `Discover`, `Diners`, `JCB`) are displayed as informational badges only.
  - **Aadhaar (`AADHAAR`)**: 12 digits starting `2–9`, optional `4-4-4` space/hyphen grouping, validated with the **Verhoeff checksum** (`verified` vs. `format-only` lower-confidence badge).
  - **PAN (`PAN`)**: 5 letters + 4 digits + 1 letter, strictly checking official 4th-character holder codes (`A B C F G H J L P T`).
  - **Email (`EMAIL`)**: Standard case-insensitive email format with structural validation.
  - **IPv4 (`IP`)**: Four octets `0–255`, ignoring longer dotted strings (`1.2.3.4.5`) and version numbers (`v2.4.1.0`).
  - **Phone (`PHONE`)**: Indian mobile numbers (optional `+91` / `91` / `0` prefix + 10 digits starting `6–9`, spaces or hyphens) and `+`-prefixed international E.164 numbers.
- **3 Redaction Modes**:
  1. **Full Mask**: Replaces every entity with `[REDACTED]`.
  2. **Partial Mask**: Preserves original separators and just enough context to verify (`XXXX-XXXX-XXXX-1111`, `XXXX XXXX 2346`, `ABCPEXXXXF`, `p***@example.com`, `+XX XXXXX X3210`, `192.168.XXX.XXX`).
  3. **Consistent Pseudonymization**: Maps normalized variants (`Priya.Sharma@Example.com` and `priya.sharma@example.com` -> `USER_01`; `+91 98765 43210`, `9876543210`, and `098765-43210` -> `PHONE_01`) deterministically in memory only.
- **CSV Safe**: CSVs are processed as plain text (never parsed or rewritten), replacements never emit commas, quotes, or line breaks, and CRLF/LF line endings stay intact.
- **Residual Verification & Audit Export**: Re-scans sanitized output to confirm `0 sensitive items remain` and exports a privacy-safe JSON audit report containing counts, positions, and validation statuses—never raw PII.

---

## How to Run

### Browser (Zero Server Needed)
Open [`index.html`](index.html) directly in any modern browser (`file://...`)—no build step, no `npm install`, no server, and no internet connection required.

### Automated Unit Tests (Node.js)
```bash
node tests.js
```

---

## How the Checksums Work

1. **Luhn Algorithm (Payment Cards)**:
   Starting from the rightmost check digit and moving left, every second digit is doubled; if doubling exceeds `9`, `9` is subtracted. All digits are summed, and the number passes only if `sum % 10 === 0`. Any 13–19 digit candidate failing Luhn is **not** redacted and increments the **Luhn Shield** counter.
2. **Verhoeff Algorithm (Aadhaar)**:
   Uses the dihedral group $D_5$ multiplication table (`d`) and position-dependent permutation table (`p`) across all 12 digits from right to left. Passing numbers receive a **`Verhoeff ✓`** (`verified`) status; failing 12-digit numbers matching the `2–9` Aadhaar format receive **`Format only`** (`format-only`) and are still redacted with a lower-confidence dashed style.
3. **Digit-Boundary Lookarounds & Overlap Resolution**:
   Numeric patterns enforce digit boundaries across spaces and hyphens on both sides so a 12-digit Aadhaar cannot be carved out of a 16-digit card number. Remaining overlaps are resolved deterministically by: **Evidence** (`verified > strict > format-only`) → **Match Length** → **Type Priority** (`CREDIT_CARD > AADHAAR > PAN > EMAIL > IP > PHONE`).

---

## Security & Privacy Model

- **Zero Network**: No `fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, CDNs, or external fonts. `<meta http-equiv="Content-Security-Policy">` enforces `connect-src 'none'`.
- **XSS-Safe Rendering**: All text and highlights are constructed with `textContent` and DOM nodes—`innerHTML` is never used.
- **In-Memory Only**: Nothing is written to `localStorage`, `sessionStorage`, `IndexedDB`, cookies, or `console`. Clicking **Clear** wipes all in-memory state.

---

## Known Limitations

- **Unstructured PII**: Free-form personal names, street/postal addresses, dates of birth, and organization names are **not** detected (structured pattern + checksum detector only).
- **IPv4 Only**: IPv6 addresses are not currently detected.
- **Non-Text Formats**: Binary documents (`.pdf`, `.docx`, `.xlsx`) are rejected; export/upload your data as `.txt` or `.csv`.
- **Huge Files (> 250 KB)**: Full files (including 5 MB+ inputs) are scanned asynchronously and exported in full, while the visual diff panes render a 120 KB preview window to maintain UI responsiveness.
