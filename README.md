# Aegis Sentinel Security Dashboard

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Standards: NIST FIPS 203/204](https://img.shields.io/badge/Standards-NIST%20FIPS%20203%2F204-emerald.svg)](#post-quantum-cryptography-compliance)
[![Security Policy](https://img.shields.io/badge/Security-SECURITY.md-cyan.svg)](./SECURITY.md)

**Aegis Sentinel** is a full-stack defensive security operations, post-quantum cryptographic compliance, and tamper-evident telemetry platform engineered for enterprise and public-sector mission environments.

It pairs a hardened Express backend (`server.ts`) with a React + TypeScript operations console, executing live File Integrity Monitoring (SHA-256), live OpenSSL/Node cryptographic self-tests (HKDF-SHA512, AES-256-GCM AEAD, Ed25519, SHA3-256), real-time hash-chained Server-Sent Events (SSE), live OSV.dev runtime dependency vulnerability scanning, and Google Search-grounded threat intelligence via Gemini 4 Hydrogen (`@google/genai`).

---

## Core Capabilities

- **Tamper-Evident Hash-Chained Telemetry Bus (`/api/telemetry/stream`)**: Real-time Server-Sent Events (`EventSource`) streaming live host, WAF, FIM, and cryptographic self-test events. Every record is linked with a SHA-256 hash chain (`prevHash` → `eventHash`) and sealed with an HMAC-SHA256 integrity tag.
- **Live File Integrity Monitor (FIM Vault) (`/api/fim/verify`)**: Captures SHA-256 cryptographic baselines of server, build, and application source files at startup and executes sub-millisecond drift verification on demand and via periodic sweeps.
- **Runtime Cryptographic & PQC Self-Audit (`/api/crypto/audit`)**: Executes live HKDF-SHA512 key derivation, AES-256-GCM authenticated encryption round-trips, Ed25519 ephemeral sign/verify checks, and inspects OpenSSL cipher/curve support (`X25519`, `ChaCha20-Poly1305`, `SHA3-256`).
- **Cryptographic SBOM + Dual Threat Intelligence (`/api/sbom/osv`, `/api/sbom/advisories`)**:
  - **OSV.dev Live Dependency Audit**: Queries `https://api.osv.dev/v1/querybatch` against `package.json` dependencies in real time.
  - **Google Search-Grounded Advisories**: Uses server-side `gemini-4-hydrogen` with `{ googleSearch: {} }` to surface verified CVE, NIST, and CISA bulletins correlated with Cryptographic SBOM components.
- **AI Quantum-Stealth Forensic Triage (`/api/ai/analyze`)**: Evaluates telemetry events and cryptographic assets for Harvest-Now-Decrypt-Later (HNDL) exposure, stealth evasion risk, MITRE ATT&CK techniques, and NIST SP 800-53 controls.
- **Hardened HTTP Perimeter**: Strict security headers, 64KB JSON body limit, sliding-window API rate limiting, prototype-pollution/operator-injection inspection, URI traversal/XSS filtering, and URL scheme sanitization.
- **Cryptographically Sealed PDF & CycloneDX Exports**: Generates A4 executive PDF audit reports sealed with a live WebCrypto SHA-256 digest alongside CycloneDX CBOM JSON exports.

---

## Architecture Overview

```text
+-------------------------------------------------------------------+
|  Browser Console (React 19 + TypeScript + Vite + Tailwind CSS)    |
|  - ErrorBoundary & Strict URL Sanitization                        |
|  - ActiveThreatConsole (EventSource SSE + Typewriter Bus)         |
|  - CryptoAdvisoriesWidget (OSV.dev + Google Search Grounding)     |
|  - QuantumStealthPanel (FIM Vault, Crypto Self-Test, AI Triage)   |
+---------------------------------+---------------------------------+
                                  | HTTPS / JSON / SSE
+---------------------------------v---------------------------------+
|  Hardened Express Server (server.ts)                              |
|  - WAF Guard: Headers, 64KB Body Cap, Rate Limiter, URI/Key Check |
|  - Hash-Chained Telemetry Ledger (SHA-256 + HMAC-SHA256)          |
|  - Live FIM Vault (fs + crypto SHA-256 baseline verification)     |
|  - Crypto Engine (HKDF-SHA512, AES-256-GCM, Ed25519, SHA3-256)    |
|  - Upstream Clients: OSV.dev API & @google/genai (gemini-4-hydrogen)|
+-------------------------------------------------------------------+
```

---

## Quick Start

### Prerequisites
- Node.js `>= 20.x` (with OpenSSL 3.x)
- npm or Bun

### Installation & Local Execution

```bash
cp .env.example .env     # Configure GEMINI_API_KEY
npm install
npm run dev              # Starts Express + Vite middleware on port 3000
```

### Available Scripts

| Script | Description |
| --- | --- |
| `npm run dev` | Start the full-stack Express + Vite development server on port 3000 |
| `npm start` | Start the server via `tsx server.ts` |
| `npm run build` | Build the production frontend bundle into `dist/` |
| `npm run preview` | Preview the built frontend bundle |
| `npm run lint` | Run strict TypeScript type-checking (`tsc --noEmit`) |

---

## Configuration

| Variable | Required | Purpose |
| --- | --- | --- |
| `GEMINI_API_KEY` | For AI & Google Search grounding | Server-side key for `@google/genai` (`gemini-4-hydrogen`). Never exposed to browser code. |
| `APP_URL` | Optional | Public deployment URL for self-referential links. |
| `PORT` | Optional (default `3000`) | HTTP listen port. |

> Never commit `.env` files or API credentials. Configure secrets in your deployment environment or Secrets manager.

---

## API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Runtime health, OpenSSL version, FIM status, and hash-chain head |
| `GET` | `/api/metrics/overview` | Live host metrics, FIM snapshot, crypto self-test, WAF counters, and SBOM |
| `POST` | `/api/fim/verify` | Execute real-time SHA-256 baseline verification across monitored files |
| `POST` | `/api/crypto/audit` | Execute live HKDF-SHA512, AES-256-GCM, Ed25519, and SHA3-256 self-tests |
| `GET` | `/api/telemetry/events` | Retrieve buffered hash-chained telemetry events and chain verification |
| `GET` | `/api/telemetry/verify-chain` | Recompute and cryptographically verify the entire SHA-256 + HMAC ledger |
| `GET` | `/api/telemetry/stream` | Server-Sent Events (SSE) real-time telemetry bus |
| `POST` | `/api/telemetry/drill` | Dispatch an allowlisted defensive verification drill into the SSE bus |
| `POST` | `/api/sbom/osv` | Live OSV.dev batch vulnerability query across `package.json` dependencies |
| `POST` | `/api/sbom/advisories` | Google Search-grounded Crypto SBOM advisories via `gemini-4-hydrogen` |
| `POST` | `/api/ai/analyze` | Quantum HNDL & stealth forensic triage via `gemini-4-hydrogen` |

---

## Project Structure

```text
.
├── .github/
│   ├── ISSUE_TEMPLATE/          # Standardized bug & feature templates
│   ├── PULL_REQUEST_TEMPLATE.md # Security & QA verification checklist
│   └── workflows/ci.yml         # Automated lint, build, and audit workflow
├── docs/
│   ├── ARCHITECTURE.md          # Detailed system architecture & telemetry design
│   └── THREAT_MODEL.md          # Trust boundaries & NIST SP 800-53 controls
├── src/
│   ├── components/
│   │   ├── ActiveThreatConsole.tsx
│   │   ├── CryptoAdvisoriesWidget.tsx
│   │   ├── ErrorBoundary.tsx
│   │   └── QuantumStealthPanel.tsx
│   ├── types/security.ts        # Shared domain types & URL sanitization
│   ├── App.tsx                  # Operations console layout & PDF reporting
│   ├── index.css                # Tailwind CSS v4 styles
│   └── main.tsx                 # React entry point
├── server.ts                    # Hardened Express server & security engines
├── CHANGELOG.md
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── LICENSE                      # Apache License 2.0
└── SECURITY.md                  # Vulnerability disclosure & cryptographic policy
```

---

## Post-Quantum Cryptography Compliance

Aegis Sentinel maps system cryptographic primitives to **NIST FIPS 203 (ML-KEM)**, **NIST FIPS 204 (ML-DSA)**, and **CNSA 2.0** migration milestones, highlighting Harvest-Now-Decrypt-Later exposure on legacy RSA-2048 and ECDSA P-256 assets.

---

## Governance & Security

- Vulnerability reporting and coordinated disclosure procedures are documented in [SECURITY.md](./SECURITY.md).
- Threat boundaries and security controls are documented in [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md).
- Released under the [Apache License 2.0](./LICENSE).
