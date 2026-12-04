# Contributing to Aegis Sentinel

We welcome defensive security engineering improvements, post-quantum cryptography integrations, detection rules, and documentation enhancements.

## Development Workflow

1. Fork the repository and create a topic branch from `main`.
2. Install dependencies cleanly (`npm ci`) and copy `.env.example` to `.env` if testing Gemini features.
3. Ensure all local verification checks pass before opening a pull request:
   - `npm run lint` (`tsc --noEmit`)
   - `npm run build` (`vite build`)
   - `npm run test:live` (verifies Express server, Bifrost FIM, crypto self-tests, and WAF guards)
4. Do not commit secrets, `.env` files, or API credentials.
5. Sign commits using the Developer Certificate of Origin (`git commit -s`).

## Pull Request & CI/CD Standards

- Keep server-side secrets strictly within `server.ts` using `process.env`.
- Validate all new API inputs and sanitize any external URLs rendered in React.
- Pull requests targeting `main` must pass `.github/workflows/ci.yml` and `.github/workflows/codeql.yml`, with security-critical changes reviewed per `.github/CODEOWNERS`.
- Update documentation (`README.md`, `docs/`, or `CHANGELOG.md`) when adding endpoints or user-facing features.
