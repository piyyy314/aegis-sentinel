<div align="center">

# ⛨ AEGIS SENTINEL // DEFENSIVE OPERATIONS PLATFORM

**HOST INTEGRITY · THREAT INTELLIGENCE · PQC TELEMETRY**

[![CI](https://github.com/piyyy314/aegis-sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/piyyy314/aegis-sentinel/actions/workflows/ci.yml)
[![CodeQL](https://github.com/piyyy314/aegis-sentinel/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/piyyy314/aegis-sentinel/actions/workflows/codeql.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-3b82f6.svg?style=for-the-badge)](LICENSE)
[![Node.js 22+](https://img.shields.io/badge/Node.js-22%2B-339933.svg?style=for-the-badge&logo=nodedotjs)](https://nodejs.org/)
[![React 19](https://img.shields.io/badge/React-19-61dafb.svg?style=for-the-badge&logo=react)](https://react.dev/)
[![Express 5](https://img.shields.io/badge/Express-5-000000.svg?style=for-the-badge&logo=express)](https://expressjs.com/)

*A defensive security application prototype combining an Express API, a React console, project-file integrity checks, generated detection-rule templates, and process-local cryptographic telemetry.*

**Assurance boundary:** passing CI and CodeQL do not establish FIPS 140-3 validation, FedRAMP authorization, certified hardware, or production deployment. ML-DSA/PQC algorithm use is not equivalent to a validated cryptographic module.

</div>


## Core Capabilities

- **Process-local telemetry stream (`/api/telemetry/stream`)**: Sends events to connected browser clients using Server-Sent Events. The server retains at most 500 events in memory and computes SHA-256/SHA3-256 digests, HMAC-SHA256 tags, and ML-DSA signatures for the current process. The signing and HMAC keys are generated at startup unless configured; the event buffer and chain are not a durable, independently anchored audit log and reset when the process restarts.
- **Project-file integrity checks and Bifrost canary (`/api/fim/verify`, `/api/fim/bifrost/*`)**: Creates SHA-256 baselines for the configured project files and checks them when the verification endpoint is called. Bifrost creates a 4,096-byte CSPRNG canary in a process-specific temporary directory and checks its owner and content hash. The tamper-test endpoint deliberately modifies the canary and verifies that it is replaced. This is an application-level integrity exercise, not continuous host-wide monitoring, OS process attribution, or endpoint detection and response.
- **Quantum Stealth Ping (`QuantumStealthPing.tsx`)**: A UI simulation of LPI-style profiles and telemetry. It does not measure RF signals, perform physical spectrum analysis, or establish real-world LPI performance.
- **Generated MITRE ATT&CK rule templates (`src/data/mitreDetectionRules.ts`)**: Builds Sigma-style templates from a smaller base technique catalogue across example environment profiles. The generated count is not a count of independently authored, production-connected detectors; source telemetry integrations must be implemented and validated separately.
- **Cryptographic self-tests (`/api/crypto/audit`)**: Runs local HKDF-SHA512, AES-256-GCM, Ed25519, and OpenSSL capability checks. These tests do not establish FIPS 140-3 validation or certification of a cryptographic module.
- **Dependency and advisory lookups (`/api/sbom/osv`, `/api/sbom/advisories`)**: The OSV endpoint queries the public OSV service for known package advisories. The optional Gemini/Google Search path requires `GEMINI_API_KEY`; generated summaries are research aids and must be checked against the primary advisory and vendor sources.
- **AI-assisted triage (`/api/ai/analyze`)**: Produces model-assisted analysis of submitted telemetry and assets. It is not an independently verified detection engine or a substitute for incident-response validation.
- **HTTP perimeter controls**: Express middleware applies request-size limits, security headers, rate limiting, and input filtering. These controls are application-layer protections, not a complete network firewall or host security boundary.

### Evidence and operating boundaries

- CI and the live verification script exercise a local application instance; the Bifrost tamper test is deliberately simulated.
- Telemetry, its chain head, and its signing keys are process-local unless a separately implemented persistence and key-management layer is added.
- The app does not automatically collect host-wide endpoint, RF, satellite, or network-packet telemetry merely by opening its dashboard.
- ML-DSA algorithm support is not equivalent to FIPS 204 module validation; this project does not claim FIPS 140-3 validation or FedRAMP authorization.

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
npm run test:live        # Start a local server and run API, crypto, WAF, and simulated Bifrost smoke checks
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
| `npm run test:live` | Start a local server on port 3199 and run API, crypto, WAF, and simulated Bifrost smoke checks |
| `npm run test:live:running` | Run live verification suite against an already-running server on port 3000 |

---

## API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Runtime health, OpenSSL version, FIM status, and hash-chain head |
| `GET` | `/api/metrics/overview` | Application runtime, project-file integrity, canary, crypto self-test, WAF counters, and SBOM snapshot |
| `POST` | `/api/fim/verify` | Check configured project-file baselines and the current process canary |
| `POST` | `/api/fim/bifrost/rotate` | Rotate the high-entropy Bifrost decoy canary on demand |
| `POST` | `/api/fim/bifrost/tamper-test` | Deliberately modify the canary, verify detection, and recreate it (simulated tamper test) |
| `POST` | `/api/crypto/audit` | Execute live HKDF-SHA512, AES-256-GCM, Ed25519, and SHA3-256 self-tests |
| `GET` | `/api/telemetry/events` | Retrieve buffered hash-chained telemetry events and chain verification |
| `GET` | `/api/telemetry/verify-chain` | Recompute and cryptographically verify the entire SHA-256 + HMAC ledger |
| `GET` | `/api/telemetry/stream` | Server-Sent Events (SSE) real-time telemetry bus |
| `POST` | `/api/telemetry/drill` | Emit an allowlisted application test event into the SSE bus |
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
│   │   └── mitreDetectionRules.ts      # Generated Sigma-style templates from base techniques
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
