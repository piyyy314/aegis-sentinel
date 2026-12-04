# Contributing to Aegis Sentinel

We welcome defensive security engineering improvements, post-quantum cryptography integrations, detection rules, and documentation enhancements.

## Development Workflow

1. Fork the repository and create a topic branch from `main`.
2. Install dependencies (`npm install`) and copy `.env.example` to `.env` if testing Gemini features.
3. Ensure all checks pass before opening a pull request:
   - `npm run lint` (`tsc --noEmit`)
   - `npm run build` (`vite build`)
4. Do not commit secrets, `.env` files, or API credentials.
5. Sign commits using the Developer Certificate of Origin (`git commit -s`).

## Pull Request Standards

- Keep server-side secrets strictly within `server.ts` using `process.env`.
- Validate all new API inputs and sanitize any external URLs rendered in React.
- Update documentation (`README.md`, `docs/`, or `CHANGELOG.md`) when adding endpoints or user-facing features.
