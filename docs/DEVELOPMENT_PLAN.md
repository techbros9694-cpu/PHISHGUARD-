# PHISHGUARD MVP Development Plan

## Delivery order

1. API foundation, configuration, logging, and tests.
2. URL analysis with explainable heuristic indicators and safe reputation-provider adapters.
3. File upload validation, SHA-256 hashing, and ClamAV/YARA integration where available.
4. APK static analysis using MobSF or a focused manifest/permission parser.
5. Shared finding model, calibrated Safety Score, and JSON/HTML reports.
6. Quick Scan and Deep Scan orchestration.
7. Frontend integration, end-to-end tests, demo data, and documentation.

## Safety and accuracy requirements

- Never fetch/execute arbitrary submitted URLs or files as part of basic static analysis.
- Network lookups must be explicit, bounded, and protected against SSRF.
- Store uploads outside the public web root and enforce file-size limits.
- Treat unsupported checks as unknown, not safe.
- Scores must be derived from documented findings and confidence; no fabricated results.
- Quarantine/removal must require user authorization and preserve recovery options.

## MVP exclusions

Advanced dynamic sandboxing, guaranteed malware removal, and production-grade Windows executable behavioural analysis are outside the first MVP unless time and infrastructure allow.
