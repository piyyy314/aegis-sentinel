# Changelog

All notable changes to the Aegis Sentinel Security Dashboard are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [3.0.0] - 2026-12-03

### Added
- **Live Tamper-Evident Telemetry Bus (`server.ts`)**: Added `/api/telemetry/stream` (SSE), `/api/telemetry/events`, `/api/telemetry/verify-chain`, and `/api/telemetry/drill` with SHA-256 hash chaining and HMAC-SHA256 verification.
- **Real File Integrity Monitor (`/api/fim/verify`)**: Added startup SHA-256 baseline capture and on-demand verification across critical project files.
- **Live Cryptographic Engine Self-Test (`/api/crypto/audit`)**: Added live HKDF-SHA512, AES-256-GCM AEAD, Ed25519 sign/verify, and SHA3-256 runtime self-tests.
- **Live OSV.dev SBOM Vulnerability Scanner (`/api/sbom/osv`)**: Queries `api.osv.dev` against `package.json` dependencies.
- **Quantum & Stealth Operations Panel (`QuantumStealthPanel.tsx`)**: Dedicated UI for live crypto self-tests, FIM inspection, WAF metrics, and AI forensic triage.
- **AI Forensic Triage (`/api/ai/analyze`)**: Server-side `gemini-4-hydrogen` analysis for HNDL risk, stealth evasion, MITRE ATT&CK, and NIST controls.
- **Government/Enterprise GitHub Governance Files**: Added `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, and `.github/` templates & CI workflow.

### Changed
- Upgraded `@google/genai` to `3.7.0`, `express` to `5.3.0`, `vite` to `8.4.1`, and updated Gemini endpoints to `gemini-4-hydrogen`.
- Wired `CryptoAdvisoriesWidget` directly into the PQC & Crypto SBOM tab with component correlation and transparent API error reporting.
- Replaced browser `alert()` dialogs with non-blocking in-app toast notifications and added `ErrorBoundary`.
- Updated Executive PDF generation to compute a real WebCrypto SHA-256 attestation seal over live telemetry and SBOM data.
