# Phishing Investigation Lab

A Python pipeline for static, offline triage of phishing `.eml` samples —
header/auth parsing, IOC extraction, threat-intel enrichment, MITRE ATT&CK
mapping, and auto-generated NIST 800-61-aligned investigation reports.

Companion project to [DetectionForge](../detectionforge).

> **Safety note:** All analysis in this project is static. No sample is ever
> opened, rendered, or executed — `.eml` files are parsed as text/structured
> data only. All URLs and domains in code, docs, and committed samples are
> defanged (`hxxp://`, `[.]`). Samples are synthetic or sourced from
> legal/ethical phishing corpora — never scraped from a live inbox without
> consent, and no real victim PII is committed.

## Status

- [x] Phase 1 — Header & auth parser
- [ ] Phase 2 — IOC extraction (URLs, domains, attachment hashes)
- [ ] Phase 3 — Threat-intel enrichment (VirusTotal, URLScan.io, PhishTank)
- [ ] Phase 4 — Risk scoring & MITRE ATT&CK mapping
- [ ] Phase 5 — Auto-generated investigation report (NIST 800-61 containment)

## Phase 1 — Header & Auth Parser

`src/phishlab/header_parser.py` reads a raw `.eml` file and extracts:

- Core headers: `From`, `Reply-To`, `Return-Path`, `To`, `Subject`, `Date`,
  `Message-ID`, and the full `Received` hop chain.
- SPF/DKIM/DMARC verdicts, parsed from the `Authentication-Results` header
  (`AuthResults` dataclass).
- Header anomalies (`HeaderAnomaly` dataclass), each with a severity:
  - `reply_to_mismatch` (high) — `From` and `Reply-To` domains differ, a
    classic "reply goes somewhere else" phishing pattern.
  - `return_path_mismatch` (medium) — `From` and `Return-Path` (envelope
    sender) domains differ.
  - `display_name_spoofing` (high) — the display name references a brand or
    domain that doesn't match the actual sending address.
  - `{spf,dkim,dmarc}_fail` (high) — an auth mechanism explicitly failed.
  - `{spf,dkim,dmarc}_missing` (low) — no result present for that mechanism.

### Usage

```python
from phishlab.header_parser import analyze_headers

result = analyze_headers("tests/fixtures/eml/phish_paypal_spoof.eml")

print(result.auth_results.fully_authenticated)  # False
for anomaly in result.anomalies:
    print(anomaly.severity, anomaly.kind, "-", anomaly.detail)
```

### Design notes

- Built on the stdlib `email` package (`policy.default`) rather than a
  third-party MIME parser — keeps the dependency surface minimal for
  something that will run in CI and eventually in a locked-down container.
- `Authentication-Results` can be appended by multiple hops (e.g. an
  internal relay after a gateway). The parser takes the **first** occurrence
  of each mechanism, which corresponds to the header the mail server closest
  to final delivery added — generally the verdict you want to trust.
- Anomaly detection intentionally stays header-only in this phase. IOC
  extraction (URLs in the body, attachment hashes) is Phase 2.

## Fixtures

Two synthetic, fully fabricated `.eml` samples live in
`tests/fixtures/eml/`:

- `phish_paypal_spoof.eml` — spoofed PayPal security alert. SPF/DKIM/DMARC
  all fail, `Reply-To` points to a different throwaway domain than `From`,
  urgency-driven body copy, defanged credential-harvesting link.
- `benign_newsletter.eml` — a routine internal newsletter with SPF/DKIM/DMARC
  all passing and consistent `From`/`Reply-To`/`Return-Path` domains.

Both are synthetic (no real organization, sender, or recipient) and every
URL in them is defanged.

## Running tests

```bash
pip install -r requirements.txt
pytest -v --cov=phishlab --cov-report=term-missing
```

## Project layout

```
PhishingInvestigationLab/
├── src/phishlab/
│   └── header_parser.py
├── tests/
│   ├── fixtures/eml/
│   │   ├── phish_paypal_spoof.eml
│   │   └── benign_newsletter.eml
│   └── test_header_parser.py
├── .github/workflows/ci.yml
├── pyproject.toml
└── requirements.txt
```
