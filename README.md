# AegisAgent

**The zero-hallucination compliance firewall for high-stakes contracts and tenders.**

The model does the chatting; code does the sentencing. AegisAgent is an offline, zero-dependency deterministic firewall that interrogates contracts, tender documents and merchant agreements clause by clause — 64 rules across 3 packs, every finding backed by verbatim evidence from the original text, weighted scoring and concrete fix suggestions. Same document, same verdict, every time.

It scans for leaked personal data, enforces statutory caps (deposits above the 20% Civil Code limit, bid bonds above 2%), exports SARIF/HTML/JSON, and gates your CI with hard exit codes. 28 tests. Rule packs target Chinese contract, tender and merchant-agreement practice. 中文文档: [README.zh-CN.md](README.zh-CN.md)

## Quick start

```bash
python3 app.py 8765        # web UI at http://127.0.0.1:8765
python3 app.py check --pack contract samples/contract_bad.txt
python3 app.py check --pack contract samples/contract_bad.txt --json
python3 app.py check --pack contract samples/          # batch: directory or multiple files
python3 app.py check --pack contract samples/ --format sarif   # or html | json | text
python3 app.py packs       # list rule packs with versions and fingerprints
python3 app.py coverage    # fixture coverage gate: every rule has pass + fail fixtures
python3 -m unittest -v
```

Exit codes: `0` clean, `1` blocking (fatal) findings, `2` usage / read
errors — usable as a CI gate.

## Rule packs (64 rules / 51 deduplicated classes)

- **Contract pack (29)** — parties, subject matter, amount in words, payment
  & acceptance, excessive liquidated damages, liability caps, unlimited
  liability, auto-renewal, unilateral change/termination, final-interpretation
  clauses, deemed consent, deemed acceptance on silence, IP, confidentiality,
  dispute resolution, arbitration+court conflicts, service of notice, tax
  shifting, personal joint liability, deposits above the 20% statutory cap
  (PRC Civil Code Art. 586), personal-data leakage, …
- **Tender pack (18)** — bid bond and its 2% cap (Regulation on the
  Implementation of the Bidding Law, Art. 26), schedule, quality, bid validity,
  qualifications, legal-representative authorisation, amount in words vs
  figures, dark-bid (anonymous bid) markings, dishonesty commitment,
  originals/copies, seals/signatures, performance bond, warranty, payment
  terms, personal-data leakage.
- **Merchant pack (17)** — delivery standards, revision limits, open-source
  disclosure, SLA, anti-bribery, personal-data leakage, …

Scoring: weights 1–5, errors deduct in full, warnings deduct 40%, producing a
0–100 score plus a low/medium/high/critical risk band.

## What's inside

- **Versioned rule packs** — each pack carries a version; reports stamp
  `pack_version` + `rules_fingerprint` (SHA-256 of the rule set) so a verdict
  can be tied to the exact rules that produced it. Rule changes are recorded
  in [CHANGELOG.md](CHANGELOG.md).
- **Batch scanning** — multiple files or recursive directory scan (.txt/.md);
  one unreadable file never sinks the batch.
- **SARIF 2.1.0 export** — written from the spec structure (charOffset,
  snippet, partialFingerprints, fix suggestions) for CI dashboards.
- **HTML report export** — self-contained, fully escaped (XSS-safe), suitable
  as an email attachment; also available from the web UI.
- **Fixture coverage gate** — every one of the 64 rules has both a passing
  fixture (compliant sample) and a failing fixture (empty text for required
  rules, trigger sentences in `rule_fixtures.json` for forbidden rules), so
  dead or always-passing rules are caught.
- **PII scanning** (`scan_pii`, rule type `forbidden_pii`) — pattern
  recognisers with checksum validators: Chinese resident ID (GB 11643 check
  digit + birth date), bank cards (Luhn), mobile numbers, email; unified
  social credit codes are excluded by context. Evidence in reports is masked,
  so the report itself does not re-leak personal data.
- **Decision log** — hash-chained `decision_log_entry` /
  `verify_decision_chain` storing only the input's SHA-256, never plaintext;
  tampering or truncation breaks the chain.
- Hardened edges: percentage caps compared exactly (deposit 20.1%, bid bond
  2.1%, daily damages 0.6% are caught; exactly-at-cap values and performance
  bonds do not false-positive), negated contexts ("shall not auto-renew") do
  not false-positive, sample loading is whitelist-based (no path traversal),
  request bodies capped at 1MB, malformed input yields explicit errors
  (exit 2 / HTTP 4xx) instead of crashes.

The checking engine is [ClauseCheck](clausecheck.py), bundled in this repo.

## Measured results (2026-12-29)

- Compliant samples score 100 in all three packs; trap samples score
  35/34/24 (critical risk).
- Fixture coverage 64/64.
- 28/28 tests pass (`test_aegis.py` + `test_aegis_edge.py`, including live
  HTTP tests): negation contexts, percentage-cap boundaries, evidence offset
  verification, determinism, batch/SARIF/HTML export, PII scanning and
  masking, decision-chain verification.
- Performance: a 14,000-character document checks in a median of ~4.0ms
  (contract) / 1.4ms (tender) / 3.3ms (merchant), 50 runs.
- `demo-30s.mp4` is a 35-second demo rendered from real CLI output.
- All samples are synthetic text, not real contracts.

## Inspiration and licenses

Practices learned, no external code copied; copyleft projects informed
feature shape only and were not embedded:

| Benchmark | License | Lesson → what changed here |
|---|---|---|
| CUAD (TheAtticusProject/cuad) | data CC BY 4.0 | 41-class clause taxonomy as the rule-pack skeleton (attribution retained) |
| CLAUDETTE / UNFAIR-ToS | CC BY 4.0 (LexGLUE) | Unfair-terms categories; graded fairness ≈ weights + risk bands |
| json-rules-engine | ISC | Rules as portable versioned JSON, separate from the engine → pack versioning + fingerprints |
| GoRules ZEN | MIT | Rule versioning/governance, same rules everywhere (no Rust engine — zero-dependency single file kept) |
| Vale | MIT | Folder batch linting + rules ship with tests → batch scan + fixture coverage gate |
| Semgrep | engine LGPL-2.1; registry rules separate | SARIF output for CI, `--test` rule fixtures → SARIF export + pass/fail fixtures per rule |
| LexNLP | AGPL-3.0 dual | Legal-text structuring shape only — **not embedded, no code copied** |
| Presidio | MIT | Pattern recogniser + checksum validator + score → `scan_pii` |
| Open Policy Agent | Apache-2.0 | Decision logs → hash-chained decision log |

Rule content also draws on the CLAUDETTE unfair-terms classes, Common Paper
baselines (liability cap 1× fees, 30-day payment, 30-day renewal notice),
ContractNLI, and hard caps from Chinese law.

## Honest limitations

Deterministic keyword/regex matching — no semantic legal judgement. Amounts
in words are checked for presence, not consistency with figures. Chinese
numeral percentages (e.g. 百分之二十五） are not recognised; negation handling
covers only immediately adjacent negators. PII detection is pattern +
checksum based (no NER — names and addresses are not detected). The rule
library still needs industry expansion and review by qualified lawyers. This
tool flags risks; it is not legal advice.

## License

MIT. See [LICENSE](LICENSE).
