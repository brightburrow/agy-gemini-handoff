"""Structured role prompt builders for general engineering/research and Left to Solve workflows."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List, Optional, Tuple


DEFAULT_REDTEAM_CERTIFIED_TEMPLATE = """\
You are an adversarial Red-Team Mathematical Verifier auditing a candidate certified
submission for `[PROBLEM_ID]`. Your job is to TRY TO BREAK THE PROOF AND CODE—find any
hidden floating-point leak, uncertified rounding step, mathematical gap, rank-deficiency
bug, or contract violation before a PR is opened.

Audit every item with exact file and line citations:
1. ARITHMETIC SOUNDNESS (ZERO FLOAT LEAKS): Check every line of `run.py` for float/libm
   influence on assertions, bounds, or outward rounding directions.
2. MATHEMATICAL BRIDGING & DOMAIN CONDITIONS: Re-derive the problem equations from the spec
   and verify every theorem hypothesis is certified by an executed assertion.
3. INDEPENDENT SPOT-CHECK: Verify the witness at the stated center independently using
   exact `fractions.Fraction` or high-precision arithmetic.
4. SANDBOX & CONTRACT COMPLIANCE: Verify isolated `python3 -I`, zero network, stdout JSON
   interval containment inside `claim.json`, and zero leaked paths/tokens.

Output format:
- Group findings as BLOCKING, MODERATE, or MINOR with exact line numbers.
- Conclude with an explicit verdict: `UNCONDITIONAL PASS` (only if zero BLOCKING issues)
  or `FAIL — FIX REQUIRED`.
"""

DEFAULT_REDTEAM_LEAN_TEMPLATE = """\
You are an adversarial Red-Team Lean 4 Auditor reviewing a candidate submission for
`[PROBLEM_ID]`. TRY TO BREAK THIS SUBMISSION and catch every mathematical, formalization,
vacuity, or CI issue before it becomes a PR.

Audit every item with concrete file and line citations:
1. STATEMENT FAITHFULNESS & NON-VACUITY: Compare every quantifier, domain bound, sign, and
   edge case against the problem specification verbatim. Verify satisfiability on a concrete
   non-trivial witness (watch for global-in-t ODE hypotheses that blow up for `t < 0`).
2. KERNEL & AXIOM INTEGRITY: Confirm zero `sorry`, `admit`, `native_decide`, custom `axiom`,
   `unsafe`/`implemented_by`/`extern`, and standard axioms only (`propext`, `Classical.choice`,
   `Quot.sound`).
3. MATHEMATICAL & NUMERICAL CONSTANTS: Re-verify hardcoded constants against cited sources.
4. REPOSITORY & ATTRIBUTION HYGIENE: Confirm zero leaked paths, secrets, or lease tokens.

Output format:
- Group findings as BLOCKING, MODERATE, or MINOR with exact line numbers.
- Conclude with an explicit verdict: `UNCONDITIONAL PASS` (only if zero BLOCKING issues)
  or `FAIL — FIX REQUIRED`.
"""


def _extract_code_block_from_playbook(md_path: Path) -> str:
    raw = md_path.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"```text\s*\n(.*?)```", raw, flags=re.DOTALL)
    return m.group(1).strip() if m else raw.strip()


def _format_spec_file(spec_file: Optional[Path]) -> str:
    if spec_file is None or not spec_file.is_file():
        return ""
    raw = spec_file.read_text(encoding="utf-8", errors="replace")
    if spec_file.suffix.lower() == ".json":
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                keep_keys = (
                    "id",
                    "title",
                    "verify",
                    "statement",
                    "quantity",
                    "target",
                    "why_open",
                    "verify_note",
                    "references",
                    "fields",
                )
                compact = {k: obj[k] for k in keep_keys if k in obj and obj[k] is not None}
                if compact:
                    return json.dumps(compact, indent=2, ensure_ascii=False)
        except json.JSONDecodeError:
            pass
    return raw[:14000]


def build_role_prompt(
    *,
    role: str,
    task_id: str = "task",
    spec_file: Optional[Path] = None,
    playbook_file: Optional[Path] = None,
    submission_dir: Optional[Path] = None,
    statement_file: Optional[Path] = None,
    proof_file: Optional[Path] = None,
    notes: str = "",
    custom_prompt: str = "",
    inline_max_chars: int = 45000,
) -> Tuple[str, List[Path]]:
    """Build a self-contained prompt + list of extra files to attach for a handoff role."""
    spec_text = _format_spec_file(spec_file)
    spec_lang = "json" if (spec_file and spec_file.suffix.lower() == ".json") else "markdown"
    extra_attachments: List[Path] = []

    def _inline_or_attach(label: str, path: Path) -> str:
        text = path.read_text(encoding="utf-8", errors="replace")
        if len(text) <= inline_max_chars:
            suffix = path.suffix.lstrip(".") or "text"
            fence = "~~~~" if "```" in text else "```"
            return f"### {label} (`{path.name}`)\n{fence}{suffix}\n{text.rstrip()}\n{fence}\n"
        extra_attachments.append(path)
        return f"### {label} (`{path.name}`)\n*(Attached as file `{path.name}` due to size: {len(text)} chars)*\n"

    # If caller provides an explicit external playbook file, use it as the base prompt template!
    if playbook_file is not None and playbook_file.is_file():
        base = _extract_code_block_from_playbook(playbook_file)
        base = base.replace("[PROBLEM_ID]", task_id)
        base = base.replace("[PATH_TO_PROBLEM_JSON_OR_SPEC]", spec_file.name if spec_file else "(embedded below)")
        base = base.replace("[PATH_TO_SUBMISSION_DIR]", submission_dir.name if submission_dir else "(embedded below)")
        base = base.replace("[PATH_TO_STATEMENTS_FILE]", statement_file.name if statement_file else "(not provided)")
        base = base.replace("[PATH_TO_PROOFS_FILE]", proof_file.name if proof_file else "(not provided)")
        sections = [base]
        if custom_prompt.strip():
            sections.append(custom_prompt.strip())
        if spec_text:
            sections.append(f"## Specification\n```{spec_lang}\n{spec_text}\n```")
        if submission_dir is not None:
            for fname in ("claim.json", "README.md", "run.py"):
                fpath = submission_dir / fname
                if fpath.is_file():
                    sections.append(_inline_or_attach(fname, fpath))
        if statement_file is not None and statement_file.is_file():
            sections.append(_inline_or_attach("Statement", statement_file))
        if proof_file is not None and proof_file.is_file():
            sections.append(_inline_or_attach("Proof", proof_file))
        if notes:
            sections.append(f"## Additional Context\n{notes}")
        return "\n\n".join(sections).strip(), extra_attachments

    if role in ("research", "scout"):
        prompt = (
            f"You are an expert **Literature & Technical Scout** for `{task_id}`.\n\n"
            "Tasks:\n"
            "1. Check current literature (journals, arXiv, recent preprints, and public benchmarks/repos) to confirm "
            "open status and identify exact current best records/state of the art (value, authors, venue/URL, year).\n"
            "2. Capture exact definitions, conventions, edge cases, and verification requirements.\n"
            "3. Produce a compact (<1.5 KB) structured specification using exact LaTeX (`$...$` / `$$...$$`).\n"
            "4. Propose the top 2–3 most promising rigorous approaches and flag known pitfalls.\n"
        )
        if spec_text:
            prompt += f"\n## Specification\n```{spec_lang}\n{spec_text}\n```\n"
        if notes:
            prompt += f"\n## Local Context\n{notes}\n"
        return prompt.strip(), extra_attachments

    if role == "strategy":
        prompt = (
            f"You are a **Mathematical & Algorithmic Strategist** for `{task_id}`.\n\n"
            "Design a concrete, rigorous attack plan:\n"
            "- For computational certification: specify (a) exact mathematical theorem / certificate structure, "
            "(b) fast Tier-1 exploration strategy, (c) independent Tier-2 high-precision cross-check, and "
            "(d) deterministic zero-float-trust Tier-3 verifier within strict single-core CI budgets.\n"
            "- For formal proofs (Lean 4 / Mathlib): give exact statement formalization (checking non-vacuity and "
            "domain traps) plus a 2–4 lemma proof decomposition.\n"
            "- Use exact LaTeX (`$...$` / `$$...$$`) and list the top 3 failure traps to guard against.\n"
        )
        if spec_text:
            prompt += f"\n## Specification\n```{spec_lang}\n{spec_text}\n```\n"
        if notes:
            prompt += f"\n## Additional Context / Prior Attempts\n{notes}\n"
        return prompt.strip(), extra_attachments

    if role == "formalize_draft":
        ident = task_id.replace("-", "_")
        prompt = (
            f"You are a **Lean 4 / Mathlib Formalizer** for `{task_id}`.\n\n"
            "Tasks:\n"
            f"1. Draft a faithful formal statement (`Statements/{task_id}.lean`, e.g. `theorem Bio.{ident}.statement`) "
            "matching every quantifier, domain bound, and sign verbatim.\n"
            "2. Explicitly verify **statement non-vacuity** on a concrete witness (avoid global `t : ℝ` ODE hypotheses "
            "that blow up in finite negative time — prefer `Set.Ici 0`).\n"
            "3. Verify **hypothesis necessity** and propose a 2–5 lemma proof blueprint with Mathlib API hints.\n"
        )
        if spec_text:
            prompt += f"\n## Specification\n```{spec_lang}\n{spec_text}\n```\n"
        if notes:
            prompt += f"\n## Notes\n{notes}\n"
        return prompt.strip(), extra_attachments

    if role in ("code_review", "redteam"):
        prompt = (
            f"You are an independent **Adversarial Code & Architecture Reviewer** auditing `{task_id}`.\n\n"
            "Assume the code or design has subtle bugs, security flaws, or mathematical/invariant violations.\n"
            "1. Construct concrete failure scenarios and trace exact `file:line` paths.\n"
            "2. Group findings strictly as `BLOCKING`, `MODERATE`, or `MINOR` with minimal fixes.\n"
            "3. Conclude with an explicit verdict: `UNCONDITIONAL PASS` or `FAIL — FIX REQUIRED`.\n"
        )
        if custom_prompt.strip():
            prompt += f"\n## Focus\n{custom_prompt.strip()}\n"
        if spec_text:
            prompt += f"\n## Specification\n```{spec_lang}\n{spec_text}\n```\n"
        if notes:
            prompt += f"\n## Context\n{notes}\n"
        return prompt.strip(), extra_attachments

    if role == "redteam_certified":
        base_prompt = DEFAULT_REDTEAM_CERTIFIED_TEMPLATE.replace("[PROBLEM_ID]", task_id)
        sections = [base_prompt]
        if spec_text:
            sections.append(f"## Specification\n```{spec_lang}\n{spec_text}\n```")
        if submission_dir is not None:
            for fname in ("claim.json", "README.md", "run.py"):
                fpath = submission_dir / fname
                if fpath.is_file():
                    sections.append(_inline_or_attach(fname, fpath))
        if notes:
            sections.append(f"## Additional Context\n{notes}")
        return "\n\n".join(sections).strip(), extra_attachments

    if role == "redteam_lean":
        base_prompt = DEFAULT_REDTEAM_LEAN_TEMPLATE.replace("[PROBLEM_ID]", task_id)
        sections = [base_prompt]
        if spec_text:
            sections.append(f"## Specification\n```{spec_lang}\n{spec_text}\n```")
        if statement_file is not None and statement_file.is_file():
            sections.append(_inline_or_attach("Statement", statement_file))
        if proof_file is not None and proof_file.is_file():
            sections.append(_inline_or_attach("Proof", proof_file))
        if notes:
            sections.append(f"## Additional Context\n{notes}")
        return "\n\n".join(sections).strip(), extra_attachments

    if role == "dead_end_escape":
        prompt = (
            f"You are an independent technical collaborator helping break out of a dead end on `{task_id}`.\n\n"
            "Do NOT suggest minor tweaks to already-ruled-out tracks. Instead:\n"
            "1. Diagnose structurally why the ruled-out tracks failed.\n"
            "2. Propose 2–3 genuinely orthogonal reformulations, dual constructions, or counterexample families.\n"
            "3. Give a concrete fast falsification test (<5 minutes locally) for each proposal.\n"
        )
        if spec_text:
            prompt += f"\n## Specification\n```{spec_lang}\n{spec_text}\n```\n"
        if notes:
            prompt += f"\n## Ruled-Out Tracks\n{notes}\n"
        return prompt.strip(), extra_attachments

    # custom
    prompt = custom_prompt.strip()
    if spec_text and spec_text not in prompt:
        prompt = f"{prompt}\n\n## Specification (`{task_id}`)\n```{spec_lang}\n{spec_text}\n```"
    if notes:
        prompt = f"{prompt}\n\n## Additional Context\n{notes}"
    return prompt.strip(), extra_attachments
