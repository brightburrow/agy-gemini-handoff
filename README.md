# agy-gemini-handoff

Zero-dependency macOS **Gemini Web handoff engine, CLI, stdio MCP server, and Antigravity Skill** — offload token-intensive research, mathematical strategy, and independent adversarial reviews to your separate Gemini Web subscription quota without disrupting your Antigravity workflow.

Built by [Bright Burrow Labs](https://brightburrowlabs.com), with loopback CDP and DOM interaction primitives adapted from [vimday/agy-orbit](https://github.com/vimday/agy-orbit) (MIT License; see [NOTICE](NOTICE)).

---

## Why This Exists

- **Separate quota, zero host wait tokens:** Hand off heavy reasoning turns (literature scouting, exact certificate/algorithm design, independent Red-Team code & proof audits, dead-end escapes) to Gemini Web while Antigravity waits at 0 tokens and resumes automatically as soon as the structured Markdown + LaTeX response returns.
- **Task mode + Model routing by default:** Defaults to **Gemini Task mode** (cloud sandbox with Python/NumPy/web browsing) with **`Neon`**, and **`Neon High`** whenever `--mode chat` is used — with live-verified switching across **`Neon`**, **`Carbon`**, and **`Hydrogen`**.
- **Math, LaTeX & code fidelity:** Extracts KaTeX `<annotation encoding="application/x-tex">` and `data-math` cleanly into `$...$` / `$$...$$` (including inside Markdown tables), preserves fenced code blocks (using `~~~~` when code contains triple backticks), strips `model-thoughts` / UI chrome, and reads Deep Research panels.
- **Hardened minimal attack surface:** Pure Python 3.10+ stdlib (zero pip/npm packages, no browser extension, no public tunnel, no local HTTP/WS server), isolated Chrome profile (`~/.gemini-handoff-chrome` on `127.0.0.1:9223`), symlink-safe workspace containment, and pre-flight secret/lease scanning.

```mermaid
flowchart LR
  AGY["Antigravity Agent\n(CLI Skill or MCP stdio)"] -->|"0 wait tokens"| ENG["agy-gemini-handoff\n(Pure Python stdlib)\n• Secret & realpath gate\n• flock 0600 session store"]
  ENG -->|"Loopback CDP\n127.0.0.1:9223"| CHROME["Isolated macOS Chrome\n~/.gemini-handoff-chrome\n(Background focus emulation)"]
  CHROME <-->|"Task / Chat\nNeon / Carbon / Hydrogen"| GEM["gemini.google.com/app"]
  ENG -->|"Clean Markdown + LaTeX\n($...$ / $$...$$)"| AGY
```

---

## Repository Layout

```text
agy-gemini-handoff/
├── gemini_handoff/               # Pure Python 3.10+ stdlib handoff package
│   ├── cdp.py                    # Loopback-only RFC 6455 WS + isolated macOS Chrome CDP
│   ├── browser.py                # KaTeX/LaTeX + Deep Research extraction & CAPTCHA/login gates
│   ├── security.py               # Symlink-safe secret/lease scanner & workspace containment
│   ├── store.py                  # POSIX flock atomic JSON store (0700/0600 perms)
│   ├── prompts.py                # Role presets + external --playbook template loader
│   ├── constants.py              # Exit codes, selectors, secret patterns, defaults
│   └── engine.py                 # Shared orchestration engine for CLI & MCP server
├── scripts/
│   ├── gemini_handoff.py         # Zero-token-wait CLI (doctor, handoff, ask, collect, sessions, reset)
│   └── gemini_handoff_mcp.py     # Zero-dependency JSON-RPC 2.0 stdio MCP server
├── .agents/skills/
│   └── gemini-handoff/SKILL.md   # Drop-in Antigravity Skill
├── examples/
│   └── mcp_config.example.json   # Drop-in Antigravity MCP config template
├── tests/
│   └── test_handoff.py           # Offline security, mock-CDP, MCP stdio & Node.js KaTeX tests
├── SECURITY.md                   # Threat model & security boundaries
├── NOTICE                        # MIT attribution to vimday/agy-orbit
└── LICENSE                       # MIT License
```

---

## Quick Start (macOS)

Requires **macOS**, **Python 3.10+** (standard library only), and **Google Chrome** (or Brave/Chromium/Edge).

### 1. Run the offline test suite

```bash
python3 -m unittest discover -s tests -v
```

### 2. One-time isolated Chrome sign-in

```bash
python3 scripts/gemini_handoff.py doctor --launch
```

This starts a dedicated Chrome instance using `~/.gemini-handoff-chrome` on `127.0.0.1:9223` (leaving your daily Chrome completely untouched) and opens `https://gemini.google.com/app`. Sign in once, minimize or background the window, and verify:

```bash
python3 scripts/gemini_handoff.py doctor
# -> [gemini-handoff doctor] OK
```

### 3. Run a handoff via CLI

```bash
# Default: Task mode + Neon (cloud sandbox with Python & browsing)
python3 scripts/gemini_handoff.py handoff \
  --role strategy \
  --task my-problem \
  --spec /path/to/problem.json \
  --allowed-root /path/to/workspace

# Independent adversarial code review in a fresh tab with Carbon
python3 scripts/gemini_handoff.py handoff \
  --role code_review \
  --task pr-42 \
  --model Carbon \
  --attach /path/to/changes.patch \
  --allowed-root /path/to/workspace

# Plug in an external playbook (e.g., lefttosolve-toolkit's REDTEAM_CERTIFIED.md)
python3 scripts/gemini_handoff.py handoff \
  --role redteam_certified \
  --task demo-problem \
  --playbook /path/to/lefttosolve-toolkit/playbooks/REDTEAM_CERTIFIED.md \
  --spec /path/to/problems/demo-problem.json \
  --submission-dir /path/to/stage/submission \
  --allowed-root /path/to/workspace

# Chat mode with explicit Neon High thinking level
python3 scripts/gemini_handoff.py ask \
  --session math-check \
  --mode chat --model Neon --thinking high \
  --prompt "Verify the exact inequality and explain the edge cases."

# Harvest a long-running Task response if it timed out while still generating
python3 scripts/gemini_handoff.py collect --session handoff:my-problem:strategy
```

### 4. Register as a Native Antigravity MCP Server (Optional)

Add the entry from [examples/mcp_config.example.json](examples/mcp_config.example.json) to `~/.gemini/config/mcp_config.json` (replacing `/path/to/...` with your local paths). Antigravity then gets 4 native tools:

- `gemini_handoff_status` — verify Chrome CDP, sign-in, active model, and saved tabs
- `gemini_handoff_run` — run structured role or custom handoffs with 0-token wait
- `gemini_handoff_collect` — harvest a still-generating response without re-sending
- `gemini_handoff_reset` — clear a session binding to start a fresh tab

You can also copy `.agents/skills/gemini-handoff` into `~/.agents/skills/` (or any workspace's `.agents/skills/`) to teach Antigravity when to delegate vs. keep work local.

---

## Live-Verified Modes, Models & Exit Codes

| Control | Options | Notes |
| :--- | :--- | :--- |
| **Mode** | `task` *(default)*, `chat` | `task` runs in Gemini's cloud sandbox with read-only sandbox hygiene; `chat` exposes Thinking levels. |
| **Model** | `Neon` *(default)*, `Carbon`, `Hydrogen`, `auto`, `keep` | Override per call via `--model` or via `AGY_GEMINI_MODEL`. |
| **Thinking** | `high` *(default)*, `medium`, `low`, `auto` | Applied automatically in `chat` mode (`Neon High`); Task mode manages depth automatically. |

| Exit Code | Constant | Meaning |
| ---: | :--- | :--- |
| `0` | `EXIT_OK` | Clean Markdown + LaTeX reply returned |
| `2` | `EXIT_ERROR` | CDP / browser / timeout error (use `collect` if still generating) |
| `10` | `EXIT_AUTH_OR_CAPTCHA` | Sign-in required or CAPTCHA challenge — human intervention needed (never bypassed) |
| `11` | `EXIT_NEEDS_APPROVAL` | Gemini Task confirmation card appeared — approve manually, then `collect` (never auto-clicked) |
| `12` | `EXIT_QUOTA_LIMIT` | Gemini Web usage limit reached — fall back cleanly to host agent |
| `15` | `EXIT_SECRET_BLOCKED` | Pre-flight scanner blocked a secret, desk lease, sensitive file, or path escape |

---

## Security & Responsible Use

See [SECURITY.md](SECURITY.md) for the full threat model. Key principles:
- **Human-paced, high-leverage delegation only:** Reserve Gemini Web handoffs for substantive reasoning/review turns (not tight compile-fix loops).
- **Never bypass human gates:** Sign-in, CAPTCHA, and Task approval prompts always fail fast and notify you.
- **Official alternative:** If you require an officially supported programmatic API with zero browser DOM dependency, use `@google/gemini-cli` or the official Gemini API instead.

---

## License & Attribution

MIT License — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
