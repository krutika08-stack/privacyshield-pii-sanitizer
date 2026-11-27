# Prompt Log — PrivacyShield

This document records the prompts and iterative engineering refinements used to build **PrivacyShield – Client-Side PII Data Sanitizer**.

---

## Prompt 1 — Initial Master Project Prompt

> Build PrivacyShield – Client-Side PII Data Sanitizer
>
> You are an expert full-stack developer and UI/UX designer. Build a complete, professional, production-quality browser-based application called PrivacyShield inside the currently opened GitHub repository.
>
> 1. Project Objective
> Create a browser-based data sanitization tool that detects, classifies, highlights and redacts Personally Identifiable Information (PII) from pasted text or uploaded TXT/CSV files.
> CRITICAL PRIVACY REQUIREMENT: All text processing must happen entirely inside the user's browser. Never transmit original text, uploaded files or detected PII to any external server, API, AI model, analytics service or database.
>
> 2. Technology
> Use only: HTML5, CSS3, Vanilla JavaScript. No backend, frameworks, external APIs, CDN dependencies or external font services.
> Create these files: `index.html`, `style.css`, `script.js`, `README.md`, `PROMPT_LOG.md`.
>
> 3. Mandatory PII Detection
> Implement detection for:
> 1. Email addresses.
> 2. Indian phone numbers, including `+91` and common formatting variations.
> 3. IPv4 and IPv6 addresses, with appropriate validation.
> 4. Indian PAN numbers (`ABCDE1234F` format).
> 5. Indian Aadhaar numbers (12 digits, allowing common spaces or hyphens).
> 6. Credit card numbers (13–19 digits, allowing spaces or hyphens).
> Implement the Luhn algorithm for credit card numbers. Avoid overlapping detections and false positives.
>
> 4. Three Redaction Modes
> A. Full Mask (`[REDACTED]`)
> B. Partial Mask (`k****@gmail.com`, `******1234`, `XXXX XXXX 1234`, `XXXXX1234X`, `XXXX-XXXX-XXXX-1234`)
> C. Consistent Pseudonymization (`EMAIL_01`, `EMAIL_02`, `PHONE_01`, separate categories, consistent mapping)
>
> 5–14. UI, Input, Side-by-Side Comparison, Statistics, Export (TXT & CSV structure preservation), Security, Self-Contained Tests, Verification & Documentation.

---

## Prompt 2 — Engine Architecture & Boundary Hardening

**Goal:** Ensure zero overlapping matches, strict Luhn validation, and false-positive prevention across numeric categories.

- Implemented longest-span-first overlap resolution (`email > credit_card > ip > pan > aadhaar > phone`) so composite strings such as `ABCDE1234F.9876543210@corp.in` or `::ffff:192.0.2.128` never trigger double redaction.
- Added boundary guards to Aadhaar and Indian phone detectors so failed-Luhn 16-digit numbers (e.g., `8412-9034-5518-7741`) are not partially matched as 12-digit Aadhaar or 10-digit phone numbers.
- Added strict RFC-4180 cell span scanning for CSV mode so commas, quotes, line breaks, and column counts remain untouched while sharing consistent pseudonym mappings across the entire CSV.

---

## Prompt 3 — Edge-Case Stress Testing & IP Boundary Fix

**Goal:** Stress-test punctuation boundaries, bracketed IPv6 ports, URI prefixes (`mailto:`, `tel:`), and 13–19 digit cards.

- Discovered during edge-case testing that IPv4 and IPv6 addresses ending a sentence (e.g., `Host is 192.168.1.5.` and `Host is 2001:db8::1.`) were skipped when treating any trailing `.` as part of an invalid IP chain.
- Updated `detectIPs` trailing boundary checks to reject `.` only when followed by an alphanumeric character (`1.2.3.4.5`), while preserving trailing sentence periods outside the redacted span.
- Verified 12/12 built-in unit tests and 8 additional edge-case checks via Node.js.

---

## Prompt 4 — Browser End-to-End Verification (UI, Offline, Responsive & Export)

**Goal:** Verify the rendered application in a live Chrome browser across desktop and mobile viewports, testing file upload/export, all 6 PII categories, all 3 redaction modes, console cleanliness, and zero external requests.

*(See final test results documented after browser verification.)*

