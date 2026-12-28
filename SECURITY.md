# Security Policy

## Scope & Built-in Safeguards

Scout includes built-in defensive controls:
- **SSRF Protection:** Blocks `file://`, `gopher://`, `localhost`, and private/loopback/link-local/reserved IP ranges before network calls.
- **Path Traversal Protection:** Sanitizes user-supplied file paths (`--sites-file`, `--dump`, `image`).
- **Secrets Hygiene:** API keys are loaded from `.env`, environment variables, or optional system `keyring`, never written to logs or reports, and masked in config views.
- **TLS Verification:** Enabled by default; disabling requires explicit `--insecure` with a warning.
- **PII Redaction:** Supports `--redact email,phone,nick` prior to report export and `--redact-logs` for log sanitization.
- **Web-UI Hardening:** Binds to `127.0.0.1` by default, sets `Content-Security-Policy` / `X-Frame-Options: DENY`, enforces CSRF tokens on forms, and supports optional `--auth-token`.
