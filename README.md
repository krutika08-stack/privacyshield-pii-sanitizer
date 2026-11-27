# PrivacyShield — Client-Side PII Data Sanitizer

PrivacyShield is a browser-based cybersecurity utility that detects, classifies, highlights, and redacts Personally Identifiable Information (PII) from pasted text or uploaded `.txt` / `.csv` files — **100% locally inside the user's browser**.

---

## Features

### 1. Six Mandatory PII Categories
- **Email Addresses** — RFC-style local/domain boundary validation.
- **Indian Phone Numbers** — Supports `+91`, `(+91)`, `91-`, `0`-prefix, spaces, hyphens, and 10-digit mobile numbers (`[6-9]XXXXXXXXX`).
- **IPv4 & IPv6 Addresses** — Strict octet validation (`0–255`, no leading zeros) for IPv4, plus full, compressed (`::`), loopback (`::1`), and IPv4-mapped IPv6 validation while ignoring timestamps (`12:34:56`).
- **Indian PAN Numbers** — Matches uppercase `ABCDE1234F` format with word-boundary checks.
- **Indian Aadhaar Numbers** — Matches 12-digit identifiers with optional consistent spaces or hyphens while avoiding partial sub-matches inside longer numbers.
- **Credit Card Numbers (Luhn Validated)** — Supports 13–19 digit card formats (spaces, hyphens, or contiguous). Runs the **Luhn algorithm** and rejects non-Luhn random numeric sequences and all-zero strings.

### 2. Three Selectable Redaction Modes
1. **Full Mask** — Replaces every detected entity with `[REDACTED]`.
2. **Partial Mask** — Retains minimal verification context while masking sensitive characters:
   - Email: `k****@gmail.com`
   - Phone: `******3210`
   - Aadhaar: `XXXX XXXX 7742`
   - PAN: `XXXXX2501X`
   - Credit Card: `XXXX-XXXX-XXXX-0366`
   - IP Address: `192.168.***.***` / `2001:0db8:****:****`
3. **Consistent Pseudonymization** — Assigns deterministic, category-scoped placeholders (`EMAIL_01`, `PHONE_01`, `IP_01`, `PAN_01`, `AADHAAR_01`, `CARD_01`) so repeated values map to the exact same identifier throughout the document or CSV file.

### 3. Cybersecurity Dashboard & Workflow
- **Live Statistics Bar** — Real-time occurrence counts for all 6 categories plus total detected entities.
- **Side-by-Side Comparison** — Color-coded highlights on the **Original Text** panel paired with live **Sanitized Output** while preserving whitespace, formatting, and line breaks.
- **File Upload & Drag-and-Drop** — Accepts `.txt` and `.csv` files with extension validation and safe local `FileReader` processing.
- **CSV Structure Preservation** — RFC-4180 span parsing sanitizes each cell independently while maintaining rows, columns, quotes, delimiters, and consistent pseudonym mappings across the table.
- **Safe Export & Copy** — One-click clipboard copy and **Download Sanitized File** (`.txt` or `.csv`) that re-sanitizes on export so original data is never downloaded by mistake.
- **Built-In Self-Test Suite** — Click **Self-Tests** in the header to run all deterministic verification checks directly in the browser.

---

## Setup & Usage

No build step, package manager, backend, or internet connection is required.

1. Clone or open this repository locally:
   ```bash
   git clone <repository-url>
   cd privacyshield-pii-sanitizer
   ```
2. Open `index.html` directly in any modern browser (Chrome, Edge, Firefox, Safari) — works both via `file://` and via a static local server:
   ```bash
   # Optional local static server
   python -m http.server 8080
   ```
3. Paste text, drag-and-drop a `.txt` or `.csv` file, or click **Load Sample Text**.
4. Choose **Full Mask**, **Partial Mask**, or **Consistent Pseudonymization**, inspect the side-by-side comparison, and click **Copy Output** or **Download Sanitized File**.

---

## Privacy & Security Architecture

- **Zero Network Calls:** Enforced via `<meta http-equiv="Content-Security-Policy" ... connect-src 'none'; form-action 'none';>`. No `fetch`, `XMLHttpRequest`, CDNs, external fonts, or analytics exist anywhere in the codebase.
- **Zero Persistent Storage:** Original input, uploaded file contents, and detected PII are never written to `localStorage`, `sessionStorage`, IndexedDB, or cookies.
- **Zero Console Leakage:** Sensitive text and detected entities are never logged to the browser console.
- **XSS-Safe Rendering:** User-provided text and CSV content are rendered exclusively via `document.createTextNode` and `.textContent` — never via unescaped HTML strings.
- **Overlap-Safe Engine:** Candidate matches are sorted by span length and category priority (`email > credit_card > ip > pan > aadhaar > phone`) so nested patterns (e.g., a phone/PAN inside an email or IPv4 inside IPv6) are never double-redacted.

---

## Testing Instructions

### In-Browser Self-Tests
1. Open `index.html` in your browser.
2. Click **Self-Tests** in the top-right header.
3. Review the live pass/fail report covering all 6 PII detectors, Luhn validation, overlap resolution, all 3 redaction modes, repeated entities, and CSV structure preservation.

### Headless CLI Tests (Optional, Node.js)
Run the exact same self-test suite from the terminal:
```bash
node -e "const ps = require('./script.js'); const r = ps.runSelfTestSuite(); console.log(r); if (r.failed > 0) process.exit(1);"
```

---

## Project Structure

- `index.html` — Semantic dashboard layout, strict CSP header, side-by-side panels, and self-test modal.
- `style.css` — Dark-navy cybersecurity theme using pure CSS3 and system fonts.
- `script.js` — PII detection engine, Luhn validator, overlap resolver, CSV span parser, redaction modes, UI controller, and self-test suite.
- `README.md` — Project overview, setup, privacy architecture, and testing guide.
- `PROMPT_LOG.md` — Development prompt log starting from the initial project specification.
