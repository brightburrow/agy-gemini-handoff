# Security Policy & Threat Model

`agy-gemini-handoff` is designed to minimize local attack surface while automating an
isolated macOS Chrome session against `https://gemini.google.com/app`.

## Architectural Defenses

1. **Zero third-party dependencies:** 100% Python 3.10+ standard library. No `npm`/`pip`
   supply-chain dependencies, no Chrome browser extensions, no `MAIN`-world page hooks,
   and no public internet tunnels (`ngrok` / `cloudflared`).
2. **No local HTTP/WebSocket daemon:** Eliminates cross-origin browser CSRF, Cross-Site
   WebSocket Hijacking (CSWSH), and DNS-rebinding attack classes entirely.
3. **Isolated & verified Chrome profile:** Launches Chrome with a dedicated
   `--user-data-dir` (`~/.gemini-handoff-chrome`, `0700` permissions), explicit
   `--remote-debugging-address=127.0.0.1`, and never passes `--remote-allow-origins=*`.
   Before driving an already-running listener on the CDP port, `verify_cdp_profile()`
   inspects the listening process's `--user-data-dir` and refuses to connect if a
   different Chrome profile (such as your daily browser) owns that port.
4. **Loopback-only CDP validation:** `WebSocketConnection` strictly rejects non-`ws://`
   schemes, non-loopback hosts, `@` userinfo, and CR/LF/NUL injection. Tab navigation is
   restricted strictly to `https://gemini.google.com/app` and `/app/<thread_id>`.
5. **No untrusted workspace config hijack:** `load_user_config()` reads only user-owned
   `~/.config/agy-gemini-handoff/config.json` and `AGY_GEMINI_*` environment variables —
   never repository-local config files that could redirect `profile_dir`, `data_dir`, or `port`.
6. **Fail-closed workspace containment, secret/binary scanning & private outputs (`EXIT_SECRET_BLOCKED = 15`):**
   - **Fail-closed roots:** Any file input or `--out-file` requires explicit allowlisted
     workspace root(s) via `--allowed-root` (CLI or MCP) or `AGY_ALLOWED_ROOTS`. Missing
     roots refuse file access instead of allowing arbitrary filesystem reads/writes.
   - Resolves symlinks via `os.path.realpath()` before checking workspace containment and
     sensitive path/glob blocklists (`.env*`, plain `key`, `*.key`, `*_key`, `*.pem`,
     `*.p8`, `hosts.yml`, `account.json`, `*oauth*`, `*creds*`, `*credential*`, `.ssh/`,
     `.aws/`, `.kube/`, `.gnupg/`, `.docker/`, `.opengoat/`, `.pnp/`, `.config/gh/`,
     `.config/gcloud/`, `.claude/`, `.gemini/oauth_creds`, `.gemini/config/`,
     `.oma/leases/`, `.oma/env.sh`, `hub.token`, shell startup files, `.git/`, etc.).
   - Scans **both** text and binary files (including printable ASCII runs inside NUL-containing
     binaries and bounded ZIP archive entries) for API keys, PEM keys, JWTs, database URIs
     with passwords, and full desk lease tokens.
   - **`--redact` never uploads secret-bearing attachments:** `--redact` applies only to
     inline prompt text; any secret found inside an attached file (including oversized files
     exceeding `max_inline_bytes`) still fails closed with exit `15`.
   - **`--out-file` symlink & permission protection:** Refuses symlinks outright, validates
     resolved parent and target paths against allowed roots and shell/git/sensitive paths,
     and writes replies atomically with owner-only `0600` permissions.
7. **Strict POSIX permissions & per-session execution locking:** Session ledger, lockfiles,
   outputs, and prompt/reply logs are written atomically with `0700` directory and `0600`
   file permissions. A per-session-key `fcntl.flock` serializes concurrent CLI/MCP calls
   on the same session across the full browser turn while allowing distinct sessions to run
   in parallel.
8. **Strict human-gate boundaries (never bypassed):**
   - Sign-in expiry or CAPTCHA challenges fail fast with exit `10` (never bypassed).
   - Gemini Task confirmation cards fail fast with exit `11` (never auto-clicked), scoped
     to confirmation cards/unambiguous tool labels so generic cookie banners do not abort runs.

## Residual Trust Boundary (Important)

- **Localhost CDP port (`127.0.0.1:9223`):** Chrome DevTools Protocol has no per-request
  auth token for other local processes running under your same macOS user account. Keep
  the dedicated Chrome profile strictly separate from sensitive banking/work accounts.
- **Consumer Web UI terms:** Automating consumer web interfaces is unofficial; pace calls
  like a human researcher for high-leverage reasoning turns only, or use official
  `@google/gemini-cli` / Gemini API when official SLA/ToS guarantees are required.
