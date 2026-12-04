# Security Policy

## Supported Versions

| Version | Supported | Security Updates |
| --- | --- | --- |
| `3.x` (Current Mainline) | Yes | Active |
| `< 3.0` | No | Upgrade to `3.x` |

## Reporting a Vulnerability

**Do not open public GitHub issues for suspected security vulnerabilities.**

Please submit vulnerability reports privately to the maintainers using GitHub Private Vulnerability Reporting (Security Advisories) or your organization's coordinated disclosure channel. Include:

1. Affected component, API route, or file path.
2. Clear reproduction steps or proof-of-concept request.
3. Assessment of potential impact.

### Coordinated Disclosure Timeline

- **Acknowledgment**: Within 48 business hours.
- **Triage & Severity Assessment**: Within 5 business days.
- **Remediation & Advisory Release**: Coordinated with the reporter upon patch verification.

## Security Architecture Baselines

- **Secret Isolation**: `GEMINI_API_KEY` and `AUDIT_HMAC_SECRET` remain strictly server-side (`process.env`).
- **Cryptographic Baselines**: Runtime self-tests validate HKDF-SHA512, AES-256-GCM AEAD, Ed25519, and SHA3-256; SBOM tracking aligns with NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).
- **Tamper-Evident Logging**: Server telemetry events are hash-chained with SHA-256 and authenticated with HMAC-SHA256.
- **Input & Output Hardening**: Strict 64KB request body limits, rate limiting, key-injection filtering, path confinement (`path.resolve` boundary checks), and `https:`/`http:` URL validation.
