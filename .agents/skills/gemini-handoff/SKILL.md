---
name: gemini-handoff
description: >-
  Automatically hand off token-intensive research, mathematical strategy, architecture
  design, and independent adversarial review work from Antigravity to Gemini Web on
  macOS via an isolated Chrome profile with 0 host wait tokens and intact KaTeX/LaTeX.
---

# Gemini Web Handoff Skill (macOS)

Use this skill whenever a task is **reasoning- or literature-heavy** and **self-contained**,
so Antigravity preserves its own quota without disrupting its agentic loop.

## Good Handoff Targets vs. Keep Local

**Hand off to Gemini Web (`gemini_handoff_run` MCP tool or `scripts/gemini_handoff.py`):**
- Literature scouting / state-of-the-art checks (`--role research` / `--role scout`)
- Deep mathematical strategy, algorithm/certificate design, or proof blueprints (`--role strategy`, `--role formalize_draft`)
- Independent adversarial code or proof review in a **guaranteed fresh tab** (`--role code_review`, `--role redteam`, `--role redteam_certified`, `--role redteam_lean`, optionally with `--playbook <path>`)
- Orthogonal brainstorming after dead ends (`--role dead_end_escape`)

**Keep local in Antigravity:**
- Deterministic zero-token scripts, git/PR operations, and file edits
- Tight local compile/test loops (Lean 4 `lake build`, Docker sandboxes, pytest/cargo loops)
- Heavy local CPU / Colab GPU search jobs
- Anything touching credentials, `.env`, SSH keys, or desk leases

## Workflow

1. **Preflight once per session:** call `gemini_handoff_status` (or `python3 scripts/gemini_handoff.py doctor`).
2. **Dispatch (0 Antigravity wait tokens):**
   - Defaults to **Task mode (`--mode task`) with `Neon`** (cloud sandbox with Python & web browsing), and **`Neon High`** whenever `--mode chat` is used. Override anytime with `--model Carbon|Hydrogen` or `--mode chat --thinking high|medium|low`.
   - Always pass `--allowed-root <workspace>` (or configure `AGY_ALLOWED_ROOTS` in MCP env).
3. **Handle structured exit codes:**
   - `0`: Clean Markdown + LaTeX (`$...$`/`$$...$$`) returned — continue the workflow immediately.
   - `10`: Sign-in or CAPTCHA required in isolated Chrome — alert the user and stop (never bypass).
   - `11`: Gemini Task confirmation card appeared — notify the user to approve, then call `collect`.
   - `12`: Gemini Web quota limit reached — fall back cleanly to Antigravity.
   - `15`: Secret/lease/containment gate blocked the send — remove sensitive data before retrying.
