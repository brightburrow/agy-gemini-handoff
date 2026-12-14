# Security Policy & Threat Model

`agy-gemini-handoff` is designed to minimize local attack surface while automating an
isolated macOS Chrome session against `https://gemini.google.com/app`.

## Architectural Defenses

1. **Zero third-party dependencies:** 100% Python 3.10+ standard library. No `npm`/`pip`
   supply-chain dependencies, no Chrome browser extensions, no `MAIN`-world page hooks,
   and no public internet tunnels (`ngrok` / `cloudflared`).
2. **No local HTTP/WebSocket daemon:** Eliminates cross-origin browser CSRF, Cross-Site
   WebSocket Hijacking (CSWSH), and DNS-rebinding attack classes entirely.
3. **Isolated Chrome profile:** Launches Chrome with a dedicated `--user-data-dir`
   (`~/.gemini-handoff-chrome`, `0700` permissions), explicit
   `--remote-debugging-address=127.0.0.1`, and never passes `--remote-allow-origins=*`.
   Your daily Chrome cookies, logins, and tabs are never touched.
4. **Loopback-only CDP validation:** `WebSocketConnection` strictly rejects non-`ws://`
   schemes, non-loopback hosts, `@` userinfo, and CR/LF/NUL injection. Tab navigation is
   restricted strictly to `https://gemini.google.com/app` and `/app/<thread_id>`.
5. **No untrusted workspace config hijack:** `load_user_config()` reads only user-owned
   `~/.config/agy-gemini-handoff/config.json` and `AGY_GEMINI_*` environment variables —
   never repository-local config files that could redirect `profile_dir`, `data_dir`, or `port`.
6. **Pre-flight secret, lease & symlink containment (`EXIT_SECRET_BLOCKED = 15`):**
   - Resolves symlinks via `os.path.realpath()` before checking workspace containment
     (`--allowed-root` or `AGY_ALLOWED_ROOTS`) and sensitive path/glob blocklists
     (`.env*`, `*.pem`, `*.key`, `.ssh/`, `.aws/`, `.kube/`, `.gnupg/`, `.oma/leases/`,
     `.oma/env.sh`, `hub.token`, `*credentials*`, etc.).
   - Scans outbound prompts and text attachments for API keys, PEM keys, JWTs, database
     URIs with passwords, and full desk lease tokens.
   - Blocks `out_file` writes to sensitive paths, `.git/`, shell rc files, or paths
     escaping `AGY_ALLOWED_ROOTS`.
7. **Strict POSIX permissions:** Session ledger, lockfiles, and prompt/reply logs are
   written atomically with `0700` directory and `0600` file permissions.
8. **Strict human-gate boundaries (never bypassed):**
   - Sign-in expiry or CAPTCHA challenges fail fast with exit `10` (never bypassed).
   - Gemini Task confirmation cards fail fast with exit `11` (never auto-clicked).

## Residual Trust Boundary (Important)

- **Localhost CDP port (`127.0.0.1:9223`):** Chrome DevTools Protocol has no per-request
  auth token for other local processes running under your same macOS user account. Keep
  the dedicated Chrome profile strictly separate from sensitive banking/work accounts.
- **Consumer Web UI terms:** Automating consumer web interfaces is unofficial; pace calls
  like a human researcher for high-leverage reasoning turns only, or use official
  `@google/gemini-cli` / Gemini API when official SLA/ToS guarantees are required.
