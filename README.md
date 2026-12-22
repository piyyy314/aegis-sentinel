# Aegis Sentinel Security Dashboard

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Standards: NIST FIPS 203/204](https://img.shields.io/badge/Standards-NIST%20FIPS%20203%2F204-emerald.svg)](#post-quantum-cryptography-compliance)
[![Security Policy](https://img.shields.io/badge/Security-SECURITY.md-cyan.svg)](./SECURITY.md)

**Aegis Sentinel** is a full-stack defensive security operations, post-quantum cryptographic compliance, and tamper-evident telemetry platform engineered for enterprise and public-sector mission environments.

It pairs a hardened Express 5 backend (`server.ts`) with a React 19 + TypeScript operations console, executing live File Integrity Monitoring (SHA-256) with **Bifrost Anti-Tamper** self-healing high-entropy canary vaults, **Quantum Stealth Ping** (LPI) presence checks, live OpenSSL/Node cryptographic self-tests, real-time hash-chained Server-Sent Events (SSE), a **340-rule MITRE ATT&CK & APT detection catalog**, live OSV.dev runtime dependency scanning, and Google Search-grounded threat intelligence via Gemini 4 Hydrogen (`@google/genai`).

---

## Core Capabilities

- **Tamper-Evident Hash-Chained Telemetry Bus (`/api/telemetry/stream`)**: Real-time Server-Sent Events (`EventSource`) retaining up to 500 live host, WAF, FIM, Bifrost, and threat sensor events. Every record is linked with a SHA-256 hash chain (`prevHash` → `eventHash`) and sealed with an HMAC-SHA256 integrity tag.
- **Self-Healing FIM & Bifrost Anti-Tamper (`/api/fim/verify`, `/api/fim/bifrost/*`)**: Captures SHA-256 baselines across critical files and periodically injects 4,096-byte CSPRNG high-entropy canary files inside a process-isolated temporary vault, triggering critical alerts and autonomous canary rollback if modified by a non-system process.
- **Quantum Stealth Ping (`QuantumStealthPing.tsx`)**: Simulates Low-Probability-of-Intercept (LPI) presence verification across Spread-Spectrum DSSS, Poisson-jittered covert timing, and ML-KEM-768 constant-frame profiles with spectral noise-floor telemetry and NDR signature evasion checks.
- **Runtime Cryptographic & PQC Self-Audit (`/api/crypto/audit`)**: Executes live HKDF-SHA512 key derivation, AES-256-GCM authenticated encryption round-trips, Ed25519 ephemeral sign/verify checks, and inspects OpenSSL cipher/curve support (`X25519`, `ChaCha20-Poly1305`, `SHA3-256`).
- **340+ MITRE ATT&CK & Nation-State APT Detection Rules (`src/data/mitreDetectionRules.ts`)**: Searchable, filterable Sigma blueprints spanning 11 Enterprise Tactics, 10 sensor platforms, CVE/RCE defensive rules, and 16 tracked APT profiles.
- **Cryptographic SBOM + Dual Threat Intelligence (`/api/sbom/osv`, `/api/sbom/advisories`)**:
  - **OSV.dev Live Dependency Audit**: Queries `https://api.osv.dev/v1/querybatch` across `package.json` runtime and dev dependencies in real time.
  - **Google Search-Grounded Advisories**: Uses server-side `gemini-4-hydrogen` with `{ googleSearch: {} }` to surface verified CVE, NIST, and CISA bulletins correlated with Cryptographic SBOM components.
- **AI Quantum-Stealth Forensic Triage (`/api/ai/analyze`)**: Evaluates telemetry events and cryptographic assets for Harvest-Now-Decrypt-Later (HNDL) exposure, stealth evasion risk, MITRE ATT&CK techniques, and NIST SP 800-53 controls.
- **Hardened HTTP Perimeter**: Strict security headers (including production CSP and `Cache-Control: no-store` on API JSON responses), 64KB JSON body limit, proxy-safe sliding-window API rate limiting, prototype-pollution/operator-injection filtering, multi-pass URI traversal/XSS filtering, and URL scheme sanitization.

---

## Quick Start

### Clone the repository

```bash
git clone https://github.com/piyyy314/aegis-sentinel.git
cd aegis-sentinel
```

### Prerequisites
- Node.js `>= 22.x` (with OpenSSL 3.x)
- npm (with locked `package-lock.json`)

### Installation & Local Execution

```bash
cp .env.example .env     # Optional: configure GEMINI_API_KEY for AI & Search grounding
npm ci
npm run dev              # Starts Express + Vite middleware on port 3000
```

### Production Build, Container & Live Verification

```bash
npm run lint             # Strict TypeScript check (tsc --noEmit)
npm run build            # Compile production frontend into dist/
npm run test:live        # Spawn production server and execute live security/WAF/Bifrost suite
docker build -t aegis-sentinel .
docker run -p 3000:3000 -e NODE_ENV=production aegis-sentinel
```

### Available Scripts

| Script | Description |
| --- | --- |
| `npm run dev` | Start the full-stack Express + Vite development server on port 3000 |
| `npm start` | Start the server via `tsx server.ts` |
| `npm run build` | Build the production frontend bundle into `dist/` |
| `npm run preview` | Preview the built frontend bundle |
| `npm run lint` | Run strict TypeScript type-checking (`tsc --noEmit`) |
| `npm run test:live` | Spawn production server on port 3199 and verify endpoints, Bifrost, crypto, and WAF |
| `npm run test:live:running` | Run live verification suite against an already-running server on port 3000 |

---

## API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Runtime health, OpenSSL version, FIM status, and hash-chain head |
| `GET` | `/api/metrics/overview` | Live host metrics, FIM & Bifrost snapshot, crypto self-test, WAF counters, and SBOM |
| `POST` | `/api/fim/verify` | Execute real-time SHA-256 baseline + Bifrost canary verification |
| `POST` | `/api/fim/bifrost/rotate` | Rotate the high-entropy Bifrost decoy canary on demand |
| `POST` | `/api/fim/bifrost/tamper-test` | Execute unauthorized-write detection and autonomous self-healing test |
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
│   ├── actions/setup-aegis/action.yml  # Composite Node 22 + locked npm setup action
│   ├── ISSUE_TEMPLATE/                 # Standardized bug, feature, and security routing
│   ├── workflows/
│   │   ├── ci.yml                      # Lint, build, live smoke & npm audit pipeline
│   │   ├── codeql.yml                  # Automated CodeQL JavaScript/TypeScript SAST
│   │   ├── deploy.yml                  # Full CI/CD build, test, GHCR publish & deploy
│   │   └── release.yml                 # CycloneDX SBOM & SHA-256 checksum release workflow
│   ├── CODEOWNERS
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── dependabot.yml
├── docs/
│   ├── ARCHITECTURE.md                 # System architecture, Bifrost & telemetry ledger design
│   └── THREAT_MODEL.md                 # Trust boundaries & NIST SP 800-53 controls
├── scripts/
│   └── verify-live.mjs                 # Automated production & adversarial WAF test harness
├── src/
│   ├── components/
│   │   ├── ActiveThreatConsole.tsx
│   │   ├── CryptoAdvisoriesWidget.tsx
│   │   ├── ErrorBoundary.tsx
│   │   ├── QuantumStealthPanel.tsx
│   │   └── QuantumStealthPing.tsx
│   ├── data/
│   │   └── mitreDetectionRules.ts      # 340 MITRE ATT&CK & APT Sigma blueprints
│   ├── types/security.ts               # Shared domain types & URL sanitization
│   └── App.tsx                         # Operations console layout & PDF reporting
├── Dockerfile                          # Multi-stage production container (non-root)
├── server.ts                           # Hardened Express 5 server & security engines
├── CHANGELOG.md
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── LICENSE                             # Apache License 2.0
└── SECURITY.md                         # Vulnerability disclosure & cryptographic policy
```

---

## Governance & Security

- Vulnerability reporting and coordinated disclosure procedures are documented in [SECURITY.md](./SECURITY.md).
- Threat boundaries and security controls are documented in [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md).
- Released under the [Apache License 2.0](./LICENSE).
