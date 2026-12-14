#!/usr/bin/env python3
"""Zero-token-wait macOS CLI for handing off token-intensive agent work to Gemini Web.

Connects directly over loopback CDP to an isolated Chrome profile (~/.gemini-handoff-chrome,
port 9223) with Task/Chat mode & Neon/Carbon/Hydrogen selection, intact KaTeX/LaTeX output,
pre-flight secret/lease scanning, and fail-fast CAPTCHA/login gates.

Examples:
    python3 scripts/gemini_handoff.py doctor --launch
    python3 scripts/gemini_handoff.py handoff --role strategy --task my-problem --spec problem.json
    python3 scripts/gemini_handoff.py handoff --role redteam_certified --task my-problem --spec problem.json --submission-dir ./sub
    python3 scripts/gemini_handoff.py handoff --role code_review --task pr-42 --attach diff.patch --model Carbon
    python3 scripts/gemini_handoff.py ask --session demo --prompt "Derive..." --attach paper.pdf
    python3 scripts/gemini_handoff.py collect --session handoff:my-problem:strategy
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gemini_handoff.cdp import load_user_config
from gemini_handoff.constants import EXIT_ERROR, EXIT_OK, VALID_MODES, VALID_ROLES
from gemini_handoff.engine import (
    HandoffResult,
    list_sessions,
    reset_session,
    run_collect,
    run_doctor,
    run_handoff,
)


def _emit_result(res: HandoffResult, *, as_json: bool) -> int:
    if as_json:
        payload = res.to_meta_dict()
        payload["reply"] = res.reply
        if res.deep_research:
            payload["deep_research"] = res.deep_research
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return res.exit_code

    if not res.ok:
        sys.stderr.write(f"[gemini-handoff] ERROR (exit={res.exit_code}): {res.error}\n")
        for f in res.findings:
            sys.stderr.write(f"  - {f}\n")
        if res.reply:
            print(res.reply)
        return res.exit_code

    meta = (
        f"<!-- gemini-handoff: session={res.session_key} role={res.role} "
        f"round={res.round_num} model={res.active_model or 'Neon'} "
        f"elapsed={res.elapsed_sec}s url={res.thread_url} -->"
    )
    print(res.reply)
    print()
    print(meta)
    return EXIT_OK


def _add_common_cdp_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--port", type=int, default=None, help="Isolated Chrome CDP port (default: 9223)")
    ap.add_argument("--profile-dir", type=Path, default=None, help="Isolated Chrome profile dir")
    ap.add_argument("--data-dir", type=Path, default=None, help="Private state/log dir (0700/0600)")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON output")


def _apply_cfg_overrides(args: argparse.Namespace) -> dict:
    cfg = load_user_config()
    if getattr(args, "port", None) is not None:
        cfg["port"] = int(args.port)
    if getattr(args, "profile_dir", None) is not None:
        cfg["profile_dir"] = str(args.profile_dir.expanduser().resolve())
    if getattr(args, "data_dir", None) is not None:
        cfg["data_dir"] = str(args.data_dir.expanduser().resolve())
    if getattr(args, "focus_steal", False):
        cfg["focus_steal"] = True
    if getattr(args, "no_notify", False):
        cfg["notify_on_human_gate"] = False
    return cfg


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Zero-dependency macOS Gemini Web handoff CLI for Antigravity and agentic workflows."
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    # doctor
    doc = sub.add_parser("doctor", help="Verify isolated Chrome CDP and Gemini Web sign-in")
    doc.add_argument("--launch", action="store_true", help="Launch isolated Chrome and open Gemini if needed")
    _add_common_cdp_args(doc)

    # handoff (structured role presets or external playbook)
    ho = sub.add_parser("handoff", help="Run a structured role handoff to Gemini Web")
    ho.add_argument("--role", required=True, choices=VALID_ROLES, help="Workflow role preset")
    ho.add_argument("--task", "--problem", dest="task_id", required=True, help="Task or problem identifier")
    ho.add_argument("--spec", "--problem-json", dest="spec_file", type=Path, default=None, help="Optional JSON/Markdown spec file")
    ho.add_argument("--playbook", type=Path, default=None, help="Optional external Markdown playbook template")
    ho.add_argument("--submission-dir", type=Path, default=None, help="Certified folder (run.py, claim.json, README.md)")
    ho.add_argument("--statement-file", type=Path, default=None, help="Optional Lean statement file")
    ho.add_argument("--proof-file", type=Path, default=None, help="Optional Lean proof file")
    ho.add_argument("--notes", default="", help="Extra context, PR notes, or dead-end summary")
    ho.add_argument("--notes-file", type=Path, default=None, help="Read extra context/notes from a file")
    ho.add_argument("--prompt", default="", help="Additional or custom prompt text")
    ho.add_argument("--attach", type=Path, action="append", default=[], help="Attach file(s) via CDP (repeatable)")
    ho.add_argument("--allowed-root", type=Path, action="append", default=[], help="Restrict readable/writable files to root(s)")
    ho.add_argument("--session", default=None, help="Override session key (default: handoff:<task>:<role>)")
    ho.add_argument("--new-tab", action="store_true", help="Force a brand-new Gemini conversation tab")
    ho.add_argument("--reuse-tab", action="store_true", help="Allow reusing existing tab on independent review roles")
    ho.add_argument("--mode", choices=VALID_MODES, default=None, help="Gemini Web mode: task (default) or chat")
    ho.add_argument("--model", default=None, help="Target Gemini Web model: Neon (default), Carbon, Hydrogen, auto, keep")
    ho.add_argument("--thinking", default=None, help="Chat-mode thinking tier: high (default), medium, low, auto")
    ho.add_argument("--tool", default="none", help="Optional composer tool pill: none|deep_research|deep_think")
    ho.add_argument("--timeout", type=float, default=None, help="Polling timeout in seconds (default: 900)")
    ho.add_argument("--redact", action="store_true", help="Redact inline secrets instead of blocking")
    ho.add_argument("--out-file", type=Path, default=None, help="Save clean Markdown/LaTeX reply to file")
    ho.add_argument("--no-launch", action="store_true", help="Do not auto-launch Chrome if CDP is down")
    ho.add_argument("--focus-steal", action="store_true", help="Allow bringing Chrome to front on send retry")
    ho.add_argument("--no-notify", action="store_true", help="Disable macOS notification on human gate")
    _add_common_cdp_args(ho)

    # ask (direct ad-hoc handoff)
    ask = sub.add_parser("ask", help="Send a direct prompt + optional attachments to Gemini Web")
    ask.add_argument("--prompt", default="", help="Prompt text")
    ask.add_argument("--prompt-file", type=Path, default=None, help="Read prompt text from UTF-8 file")
    ask.add_argument("--session", default=None, help="Session key for 1-to-1 tab binding")
    ask.add_argument("--new-tab", action="store_true", help="Force a brand-new Gemini conversation tab")
    ask.add_argument("--attach", type=Path, action="append", default=[], help="Attach file(s) via CDP (repeatable)")
    ask.add_argument("--allowed-root", type=Path, action="append", default=[], help="Restrict readable/writable files to root(s)")
    ask.add_argument("--mode", choices=VALID_MODES, default=None, help="Gemini Web mode: task (default) or chat")
    ask.add_argument("--model", default=None, help="Target Gemini Web model: Neon (default), Carbon, Hydrogen, auto, keep")
    ask.add_argument("--thinking", default=None, help="Chat-mode thinking tier: high (default), medium, low, auto")
    ask.add_argument("--tool", default="none", help="Optional composer tool pill: none|deep_research|deep_think")
    ask.add_argument("--timeout", type=float, default=None)
    ask.add_argument("--redact", action="store_true")
    ask.add_argument("--out-file", type=Path, default=None)
    ask.add_argument("--no-launch", action="store_true")
    ask.add_argument("--focus-steal", action="store_true")
    ask.add_argument("--no-notify", action="store_true")
    _add_common_cdp_args(ask)

    # collect
    col = sub.add_parser("collect", help="Harvest a still-generating Gemini Web response without resending")
    col.add_argument("--session", required=True, help="Session key to collect from")
    col.add_argument("--timeout", type=float, default=None)
    col.add_argument("--out-file", type=Path, default=None)
    col.add_argument("--allowed-root", type=Path, action="append", default=[], help="Allowlisted root(s) for --out-file")
    _add_common_cdp_args(col)

    # sessions
    ses = sub.add_parser("sessions", help="List active saved Gemini Web tab bindings")
    _add_common_cdp_args(ses)

    # reset
    rst = sub.add_parser("reset", help="Unbind a saved session key so the next call opens a fresh tab")
    rst.add_argument("--session", required=True, help="Session key to remove")
    _add_common_cdp_args(rst)

    args = ap.parse_args(argv)
    cfg = _apply_cfg_overrides(args)

    if args.cmd == "doctor":
        rep = run_doctor(cfg, launch=bool(args.launch))
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            status = "OK" if rep["ok"] else "NOT READY"
            print(f"[gemini-handoff doctor] {status}")
            print(f"  Chrome binary : {rep['chrome_bin'] or '(not found)'}")
            print(f"  CDP endpoint  : 127.0.0.1:{rep['port']} ({'listening' if rep['cdp_listening'] else 'offline'})")
            print(f"  Profile dir   : {rep['profile_dir']}")
            print(f"  Signed in     : {rep['signed_in']} (model: {rep['active_model'] or 'unknown'})")
            print(f"  Saved tabs    : {rep['saved_sessions']}")
            print(f"  Detail        : {rep['message']}")
        return EXIT_OK if rep["ok"] else EXIT_ERROR

    if args.cmd == "sessions":
        data = list_sessions(cfg)
        if args.json:
            print(json.dumps(data, indent=2))
        elif not data:
            print("No saved Gemini handoff sessions.")
        else:
            for k, v in sorted(data.items()):
                print(
                    f"  {k:44s} | r={v.get('round', 0)} | {v.get('status', '?'):12s} | "
                    f"{v.get('active_model') or '-'} | {v.get('thread_url') or '-'}"
                )
        return EXIT_OK

    if args.cmd == "reset":
        removed = reset_session(args.session, cfg)
        if args.json:
            print(json.dumps({"session": args.session, "removed": removed}))
        else:
            print(f"Session '{args.session}': {'removed' if removed else 'not found'}")
        return EXIT_OK

    if args.cmd == "collect":
        res = run_collect(
            session_key=args.session,
            timeout_sec=args.timeout,
            out_file=args.out_file,
            allowed_roots=args.allowed_root or None,
            cfg=cfg,
        )
        return _emit_result(res, as_json=bool(args.json))

    if args.cmd == "handoff":
        notes = args.notes
        if args.notes_file is not None:
            notes = (notes + "\n\n" if notes else "") + args.notes_file.read_text(encoding="utf-8")
        force_new: Optional[bool] = True if args.new_tab else (False if args.reuse_tab else None)
        res = run_handoff(
            role=args.role,
            task_id=args.task_id,
            prompt=args.prompt,
            spec_file=args.spec_file,
            playbook_file=args.playbook,
            submission_dir=args.submission_dir,
            statement_file=args.statement_file,
            proof_file=args.proof_file,
            notes=notes,
            attach_files=args.attach,
            session_key=args.session,
            force_new_tab=force_new,
            mode=args.mode,
            model=args.model,
            thinking=args.thinking,
            tool_pill=args.tool,
            timeout_sec=args.timeout,
            redact=bool(args.redact),
            out_file=args.out_file,
            allowed_roots=args.allowed_root or None,
            cfg=cfg,
            auto_launch=not bool(args.no_launch),
        )
        return _emit_result(res, as_json=bool(args.json))

    if args.cmd == "ask":
        prompt_text = args.prompt
        if args.prompt_file is not None:
            prompt_text = args.prompt_file.read_text(encoding="utf-8")
        res = run_handoff(
            role="custom",
            prompt=prompt_text,
            attach_files=args.attach,
            session_key=args.session,
            force_new_tab=bool(args.new_tab),
            mode=args.mode,
            model=args.model,
            thinking=args.thinking,
            tool_pill=args.tool,
            timeout_sec=args.timeout,
            redact=bool(args.redact),
            out_file=args.out_file,
            allowed_roots=args.allowed_root or None,
            cfg=cfg,
            auto_launch=not bool(args.no_launch),
        )
        return _emit_result(res, as_json=bool(args.json))

    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
