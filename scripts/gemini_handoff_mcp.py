#!/usr/bin/env python3
"""Zero-dependency pure-stdlib stdio MCP server for macOS Gemini Web handoff.

Exposes 4 tools over JSON-RPC 2.0 stdio with concurrent worker threads so `ping`,
`tools/list`, `gemini_handoff_status`, and parallel sessions remain responsive while
long-running Gemini Web handoffs execute:
  - gemini_handoff_status
  - gemini_handoff_run
  - gemini_handoff_collect
  - gemini_handoff_reset

Security:
  - Fail-closed on file access: pass `--allowed-root <dir>` (repeatable) and/or set
    `AGY_ALLOWED_ROOTS` in the MCP server env; any tool call referencing a file path
    without configured roots is refused with exit 15.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import threading
from typing import Any, Dict, List, Optional, Sequence

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gemini_handoff.cdp import load_user_config
from gemini_handoff.constants import VALID_MODES, VALID_ROLES
from gemini_handoff.engine import (
    list_sessions,
    reset_session,
    run_collect,
    run_doctor,
    run_handoff,
)
from gemini_handoff.security import load_allowed_roots_from_env

SERVER_NAME = "agy-gemini-handoff"
SERVER_VERSION = "0.2.0"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "gemini_handoff_status",
        "description": (
            "Check whether the isolated macOS Gemini Web Chrome profile is running, profile-verified, "
            "signed in, and ready for automatic handoff. Also lists active session bindings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "launch": {
                    "type": "boolean",
                    "description": "Launch isolated Chrome if not already listening (default false).",
                }
            },
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "gemini_handoff_run",
        "description": (
            "Hand off token-intensive work (research, strategy, code_review, redteam, scout, "
            "formalize_draft, redteam_certified, redteam_lean, dead_end_escape, or custom) to "
            "Gemini Web in an isolated background Chrome tab (defaults to Task mode + Neon, or "
            "Neon High in Chat mode) and wait with 0 host tokens until the clean Markdown + LaTeX "
            "response returns. File arguments require --allowed-root or AGY_ALLOWED_ROOTS."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "role": {
                    "type": "string",
                    "enum": list(VALID_ROLES),
                    "description": "Workflow role (code_review and redteam* roles auto-open a fresh independent tab).",
                },
                "task_id": {
                    "type": "string",
                    "description": "Task or problem identifier (used for default session key).",
                },
                "prompt": {
                    "type": "string",
                    "description": "Prompt text (required when role='custom').",
                },
                "spec_file": {
                    "type": "string",
                    "description": "Optional path to a JSON or Markdown specification file.",
                },
                "playbook_file": {
                    "type": "string",
                    "description": "Optional path to an external Markdown playbook template.",
                },
                "submission_dir": {
                    "type": "string",
                    "description": "Optional directory with run.py, claim.json, README.md (for redteam_certified).",
                },
                "statement_file": {
                    "type": "string",
                    "description": "Optional Lean statement file path (for redteam_lean).",
                },
                "proof_file": {
                    "type": "string",
                    "description": "Optional Lean proof file path (for redteam_lean).",
                },
                "notes": {
                    "type": "string",
                    "description": "Optional concise context or dead-end notes.",
                },
                "attach_files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of file paths (PDFs, briefs, code) to upload safely via CDP.",
                },
                "session_key": {
                    "type": "string",
                    "description": "Optional explicit session key (default: handoff:<task_id>:<role>).",
                },
                "new_tab": {
                    "type": "boolean",
                    "description": "Force a brand-new Gemini conversation tab.",
                },
                "mode": {
                    "type": "string",
                    "enum": list(VALID_MODES),
                    "description": "Gemini Web mode: 'task' (default — cloud sandbox) or 'chat'.",
                },
                "model": {
                    "type": "string",
                    "description": "Gemini Web model: 'Neon' (default), 'Carbon', 'Hydrogen', 'auto', or 'keep'.",
                },
                "thinking": {
                    "type": "string",
                    "description": "Chat-mode thinking tier: 'high' (default), 'medium', 'low', or 'auto'.",
                },
                "tool": {
                    "type": "string",
                    "description": "Optional composer tool pill: none|deep_research|deep_think.",
                },
                "timeout_sec": {
                    "type": "number",
                    "description": "Wait timeout in seconds (default 900).",
                },
                "out_file": {
                    "type": "string",
                    "description": "Optional local path (0600, inside allowed roots) to save the reply.",
                },
            },
            "required": ["role"],
        },
    },
    {
        "name": "gemini_handoff_collect",
        "description": "Collect an in-flight Gemini Web response for a bound session_key without re-sending.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_key": {"type": "string", "description": "Session key returned by gemini_handoff_run."},
                "timeout_sec": {"type": "number", "description": "Wait timeout in seconds (default 900)."},
                "out_file": {"type": "string", "description": "Optional path (inside allowed roots) to write the reply."},
            },
            "required": ["session_key"],
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "gemini_handoff_reset",
        "description": "Remove a saved session binding so the next call opens a brand-new Gemini Web tab.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_key": {"type": "string", "description": "Session key to clear."},
            },
            "required": ["session_key"],
        },
    },
]


def _opt_path(val: Any) -> Optional[Path]:
    if isinstance(val, str) and val.strip():
        return Path(val.strip()).expanduser()
    return None


def _resolve_mcp_roots(cli_roots: Sequence[Path]) -> List[Path]:
    combined: List[Path] = []
    seen = set()
    for p in list(cli_roots) + load_allowed_roots_from_env():
        rp = Path(p.expanduser()).resolve()
        if rp not in seen:
            seen.add(rp)
            combined.append(rp)
    return combined


def _handle_tool_call(name: str, args: Dict[str, Any], allowed_roots: Sequence[Path]) -> Dict[str, Any]:
    cfg = load_user_config()
    if name == "gemini_handoff_status":
        rep = run_doctor(cfg, launch=bool(args.get("launch", False)))
        rep["sessions"] = list_sessions(cfg)
        rep["allowed_roots"] = [str(r) for r in allowed_roots]
        return {
            "content": [{"type": "text", "text": json.dumps(rep, indent=2, ensure_ascii=False)}],
            "isError": False,
        }

    if name == "gemini_handoff_reset":
        skey = str(args.get("session_key") or "").strip()
        if not skey:
            return {"content": [{"type": "text", "text": "session_key is required"}], "isError": True}
        removed = reset_session(skey, cfg)
        return {
            "content": [{"type": "text", "text": json.dumps({"session_key": skey, "removed": removed})}],
            "isError": False,
        }

    if name == "gemini_handoff_collect":
        skey = str(args.get("session_key") or "").strip()
        if not skey:
            return {"content": [{"type": "text", "text": "session_key is required"}], "isError": True}
        res = run_collect(
            session_key=skey,
            timeout_sec=float(args["timeout_sec"]) if args.get("timeout_sec") is not None else None,
            out_file=_opt_path(args.get("out_file")),
            allowed_roots=allowed_roots,
            cfg=cfg,
        )
        text = res.reply if res.ok else f"ERROR (exit={res.exit_code}): {res.error}"
        meta = json.dumps(res.to_meta_dict(), ensure_ascii=False)
        return {
            "content": [{"type": "text", "text": f"{text}\n\n<!-- gemini-handoff-meta: {meta} -->"}],
            "isError": not res.ok,
        }

    if name == "gemini_handoff_run":
        role = str(args.get("role") or "custom").strip()
        if role not in VALID_ROLES:
            return {"content": [{"type": "text", "text": f"Invalid role: {role!r}"}], "isError": True}
        raw_attach = args.get("attach_files") or []
        attach_paths = [Path(str(p)).expanduser() for p in raw_attach if str(p).strip()]
        new_tab = args.get("new_tab")
        res = run_handoff(
            role=role,
            task_id=str(args.get("task_id") or args.get("problem_id") or ""),
            prompt=str(args.get("prompt") or ""),
            spec_file=_opt_path(args.get("spec_file") or args.get("problem_json")),
            playbook_file=_opt_path(args.get("playbook_file")),
            submission_dir=_opt_path(args.get("submission_dir")),
            statement_file=_opt_path(args.get("statement_file")),
            proof_file=_opt_path(args.get("proof_file")),
            notes=str(args.get("notes") or ""),
            attach_files=attach_paths,
            session_key=str(args["session_key"]) if args.get("session_key") else None,
            force_new_tab=bool(new_tab) if new_tab is not None else None,
            mode=str(args["mode"]) if args.get("mode") else None,
            model=str(args["model"]) if args.get("model") else None,
            thinking=str(args["thinking"]) if args.get("thinking") else None,
            tool_pill=str(args.get("tool") or "none"),
            timeout_sec=float(args["timeout_sec"]) if args.get("timeout_sec") is not None else None,
            out_file=_opt_path(args.get("out_file")),
            allowed_roots=allowed_roots,
            cfg=cfg,
        )
        meta = json.dumps(res.to_meta_dict(), ensure_ascii=False)
        if not res.ok:
            detail = f"ERROR (exit={res.exit_code}, gate={res.human_gate or 'none'}): {res.error}"
            if res.findings:
                detail += "\nFindings:\n" + "\n".join(f"- {f}" for f in res.findings)
            return {
                "content": [{"type": "text", "text": f"{detail}\n\n<!-- gemini-handoff-meta: {meta} -->"}],
                "isError": True,
            }
        return {
            "content": [{"type": "text", "text": f"{res.reply}\n\n<!-- gemini-handoff-meta: {meta} -->"}],
            "isError": False,
        }

    return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}


def handle_jsonrpc_message(
    msg: Dict[str, Any],
    *,
    allowed_roots: Sequence[Path] = (),
) -> Optional[Dict[str, Any]]:
    """Process one JSON-RPC 2.0 request/notification and return a response dict (or None)."""
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if req_id is None:
        return None

    if method == "initialize":
        requested = str(params.get("protocolVersion") or "")
        negotiated = (
            requested
            if requested in SUPPORTED_PROTOCOL_VERSIONS
            else SUPPORTED_PROTOCOL_VERSIONS[0]
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = str(params.get("name") or "")
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool arguments must be an object"},
            }
        try:
            res = _handle_tool_call(name, tool_args, allowed_roots=allowed_roots)
            return {"jsonrpc": "2.0", "id": req_id, "result": res}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Internal error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_next_message(stream: Any) -> Optional[Dict[str, Any]]:
    """Read newline-delimited JSON-RPC (MCP stdio standard) or Content-Length framed JSON."""
    while True:
        raw_line = stream.readline()
        if not raw_line:
            return None
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        if line.lower().startswith("content-length:"):
            length = int(line.split(":", 1)[1].strip())
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            return json.loads(body.decode("utf-8"))
        return json.loads(line)


def serve_stdio(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-dependency stdio MCP server for agy-gemini-handoff.")
    ap.add_argument(
        "--allowed-root",
        type=Path,
        action="append",
        default=[],
        help="Allowlisted workspace root(s) for file inputs/outputs (merged with AGY_ALLOWED_ROOTS).",
    )
    args = ap.parse_args(argv)
    allowed_roots = _resolve_mcp_roots(args.allowed_root)

    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    write_lock = threading.Lock()
    workers: List[threading.Thread] = []

    def _emit(resp: Optional[Dict[str, Any]]) -> None:
        if resp is None:
            return
        payload = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")
        with write_lock:
            stdout.write(payload)
            stdout.flush()

    def _run_async(msg: Dict[str, Any]) -> None:
        try:
            _emit(handle_jsonrpc_message(msg, allowed_roots=allowed_roots))
        except Exception as exc:
            sys.stderr.write(f"[{SERVER_NAME}] worker error: {exc}\n")
            sys.stderr.flush()

    while True:
        try:
            msg = _read_next_message(stdin)
        except Exception as exc:
            sys.stderr.write(f"[{SERVER_NAME}] parse error: {exc}\n")
            sys.stderr.flush()
            continue
        if msg is None:
            break
        if not isinstance(msg, dict):
            continue

        method = msg.get("method")
        if method == "tools/call":
            # Dispatch potentially long-running tool calls on a worker thread so ping,
            # tools/list, and concurrent sessions remain responsive.
            workers = [t for t in workers if t.is_alive()]
            t = threading.Thread(target=_run_async, args=(msg,), daemon=True)
            workers.append(t)
            t.start()
        else:
            _emit(handle_jsonrpc_message(msg, allowed_roots=allowed_roots))

    for t in workers:
        t.join(timeout=5.0)
    return 0


if __name__ == "__main__":
    sys.exit(serve_stdio())
