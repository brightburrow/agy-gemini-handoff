"""High-level orchestration engine shared by CLI and stdio MCP server."""

from __future__ import annotations

import contextlib
from dataclasses import asdict, dataclass, field
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .browser import (
    HumanGateError,
    inspect_page_state,
    is_stuck_stop_state,
    poll_for_response,
    recover_stuck_stop_state,
    submit_prompt,
    switch_gemini_mode,
    switch_gemini_model,
    switch_thinking_level,
    toggle_composer_tool,
    upload_attachment_via_cdp,
    wait_for_composer,
)
from .cdp import (
    CDPError,
    CDPSession,
    cdp_http_json,
    create_new_tab,
    ensure_isolated_chrome,
    find_bound_tab_ws_url,
    find_chrome_binary,
    load_user_config,
    minimize_chrome_window,
    notify_macos,
    open_or_reuse_tab,
    prune_duplicate_zombie_tabs,
    verify_cdp_profile,
)
from .constants import (
    DEFAULT_SELECTORS,
    EXIT_AUTH_OR_CAPTCHA,
    EXIT_ERROR,
    EXIT_NEEDS_APPROVAL,
    EXIT_OK,
    EXIT_QUOTA_LIMIT,
    EXIT_SECRET_BLOCKED,
    GEMINI_APP_URL,
    INDEPENDENT_ROLES,
    ROLE_DEFAULT_MODELS,
    TASK_SANDBOX_HYGIENE_RULE,
)
from .prompts import build_role_prompt
from .security import (
    SecurityError,
    ensure_private_dir,
    load_allowed_roots_from_env,
    scan_outbound_bundle,
    validate_outbound_file,
    validate_output_file,
    write_private_text,
)
from .store import LockedJsonStore, SessionExecutionLock, resolve_session_key, safe_slug


@dataclass
class HandoffResult:
    ok: bool
    exit_code: int
    session_key: str
    role: str = "custom"
    task_id: str = ""
    reply: str = ""
    deep_research: str = ""
    thread_url: str = ""
    tab_id: str = ""
    round_num: int = 0
    active_model: str = ""
    elapsed_sec: float = 0.0
    log_dir: str = ""
    out_file: str = ""
    error: str = ""
    human_gate: str = ""
    findings: List[str] = field(default_factory=list)

    def to_meta_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("reply", None)
        d.pop("deep_research", None)
        return d


def _sessions_store(cfg: Dict[str, Any]) -> LockedJsonStore:
    data_dir = Path(str(cfg["data_dir"]))
    ensure_private_dir(data_dir)
    return LockedJsonStore(data_dir / "sessions.json")


def run_doctor(
    cfg: Optional[Dict[str, Any]] = None,
    *,
    launch: bool = False,
) -> Dict[str, Any]:
    """Check Chrome binary, isolated CDP port & profile ownership, sign-in status, and sessions."""
    conf = cfg or load_user_config()
    port = int(conf["port"])
    profile_dir = Path(str(conf["profile_dir"]))
    verify_profile = bool(conf.get("verify_cdp_profile", True))
    background_launch = not bool(conf.get("focus_steal", False))
    chrome_bin = find_chrome_binary()
    store = _sessions_store(conf)
    sessions = store.list_all()

    report: Dict[str, Any] = {
        "ok": False,
        "chrome_bin": chrome_bin,
        "port": port,
        "profile_dir": str(profile_dir),
        "data_dir": str(conf["data_dir"]),
        "cdp_listening": False,
        "profile_verified": False,
        "signed_in": False,
        "captcha_detected": None,
        "active_model": "",
        "gemini_tabs": 0,
        "saved_sessions": len(sessions),
        "message": "",
    }

    if launch:
        try:
            version_info = ensure_isolated_chrome(
                port,
                profile_dir,
                auto_launch=True,
                verify_profile=verify_profile,
                background=background_launch,
            )
            report["cdp_listening"] = True
            report["profile_verified"] = verify_profile
            report["browser"] = version_info.get("Browser", "")
        except CDPError as exc:
            report["message"] = str(exc)
            return report
    else:
        try:
            version_info = cdp_http_json(port, "/json/version", timeout=2.0)
            report["cdp_listening"] = True
            if isinstance(version_info, dict):
                report["browser"] = version_info.get("Browser", "")
        except CDPError:
            report["message"] = (
                f"Isolated Chrome is not listening on 127.0.0.1:{port}. "
                "Run `python3 scripts/gemini_handoff.py doctor --launch` to start it and sign into Gemini Web once."
            )
            return report
        if verify_profile:
            try:
                verify_cdp_profile(port, profile_dir)
                report["profile_verified"] = True
            except CDPError as exc:
                report["message"] = str(exc)
                return report

    try:
        targets = cdp_http_json(port, "/json/list", timeout=3.0)
    except CDPError as exc:
        report["message"] = str(exc)
        return report

    pages = [t for t in (targets if isinstance(targets, list) else []) if isinstance(t, dict) and t.get("type") == "page"]
    gemini_pages = [p for p in pages if "gemini.google.com" in str(p.get("url", ""))]
    if not gemini_pages and launch:
        with contextlib.suppress(CDPError):
            created = create_new_tab(port, GEMINI_APP_URL, background=background_launch)
            if isinstance(created, dict):
                if background_launch and not pages:
                    minimize_chrome_window(port, target_id=str(created.get("id") or ""))
                time.sleep(1.5)
                gemini_pages = [created]
    report["gemini_tabs"] = len(gemini_pages)

    if not gemini_pages:
        report["message"] = (
            "Isolated Chrome is running, but no https://gemini.google.com/app tab is open yet. "
            "Run `doctor --launch` or open https://gemini.google.com/app in that window."
        )
        return report

    ws_url = str(gemini_pages[0].get("webSocketDebuggerUrl") or "")
    if not ws_url:
        report["message"] = "Found Gemini tab without webSocketDebuggerUrl."
        return report

    try:
        with CDPSession(ws_url, timeout=10.0) as cdp:
            state = inspect_page_state(cdp, DEFAULT_SELECTORS)
        report["active_model"] = str(state.get("activeModel") or "")
        report["captcha_detected"] = state.get("captchaDetected")
        report["signed_in"] = (not bool(state.get("signedOut"))) and bool(state.get("hasComposer"))
        if state.get("captchaDetected"):
            report["message"] = f"CAPTCHA detected ({state['captchaDetected']}); solve manually in isolated Chrome."
        elif state.get("signedOut"):
            report["message"] = "Not signed in yet — sign into https://gemini.google.com/app in the isolated Chrome window."
        elif not state.get("hasComposer"):
            report["message"] = "Gemini tab open, but composer is not ready yet (still loading or blocked)."
        else:
            report["ok"] = True
            report["message"] = "Ready for automatic zero-token-wait Gemini Web handoff."
    except CDPError as exc:
        report["message"] = str(exc)

    return report


def run_handoff(
    *,
    role: str = "custom",
    task_id: str = "",
    prompt: str = "",
    spec_file: Optional[Path] = None,
    playbook_file: Optional[Path] = None,
    submission_dir: Optional[Path] = None,
    statement_file: Optional[Path] = None,
    proof_file: Optional[Path] = None,
    notes: str = "",
    attach_files: Sequence[Path] = (),
    session_key: Optional[str] = None,
    force_new_tab: Optional[bool] = None,
    mode: Optional[str] = None,
    model: Optional[str] = None,
    thinking: Optional[str] = None,
    tool_pill: str = "none",
    timeout_sec: Optional[float] = None,
    redact: bool = False,
    out_file: Optional[Path] = None,
    allowed_roots: Optional[Sequence[Path]] = None,
    cfg: Optional[Dict[str, Any]] = None,
    auto_launch: bool = True,
    apply_settings: bool = False,
    poll_interval: float = 2.0,
) -> HandoffResult:
    """Execute a complete security-checked Antigravity -> Gemini Web -> Antigravity handoff."""
    t0 = time.monotonic()
    conf = dict(cfg or load_user_config())
    port = int(conf["port"])
    profile_dir = Path(str(conf["profile_dir"]))
    data_dir = Path(str(conf["data_dir"]))
    verify_profile = bool(conf.get("verify_cdp_profile", True))
    eff_mode = (mode or str(conf.get("mode", "task"))).strip().lower()
    raw_model = (model or str(conf.get("model", "Neon"))).strip()
    if raw_model.lower() in ("", "auto", "default") and role in ROLE_DEFAULT_MODELS:
        eff_model = ROLE_DEFAULT_MODELS[role]
    else:
        eff_model = raw_model
    eff_thinking = (thinking or str(conf.get("thinking", "high"))).strip()
    eff_timeout = float(timeout_sec if timeout_sec is not None else conf.get("timeout", 900.0))
    focus_steal = bool(conf.get("focus_steal", False))
    notify = bool(conf.get("notify_on_human_gate", True))
    max_attach_bytes = int(conf.get("max_attach_bytes", 15 * 1024 * 1024))
    max_inline_bytes = int(conf.get("max_inline_bytes", 45 * 1024))

    roots = list(allowed_roots) if allowed_roots is not None else load_allowed_roots_from_env()
    skey = resolve_session_key(explicit_session=session_key, task_id=task_id or None, role=role)
    is_independent = role in INDEPENDENT_ROLES
    eff_force_new = is_independent if force_new_tab is None else force_new_tab

    # Fail-closed validation on --out-file (rejects symlinks, sensitive/shell paths, and missing/escaped roots)
    safe_out_file: Optional[Path] = None
    if out_file is not None:
        try:
            safe_out_file = validate_output_file(out_file, allowed_roots=roots, require_roots=True)
        except SecurityError as exc:
            return HandoffResult(
                ok=False,
                exit_code=EXIT_SECRET_BLOCKED,
                session_key=skey,
                role=role,
                task_id=task_id,
                error=str(exc),
                findings=[str(exc)],
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

    # Validate explicit input files before reading them (fail-closed if no allowed_roots configured!)
    pre_read_paths: List[Path] = []
    for maybe_p in (spec_file, playbook_file, statement_file, proof_file):
        if maybe_p is not None:
            pre_read_paths.append(maybe_p)
    if submission_dir is not None:
        for fname in ("claim.json", "README.md", "run.py"):
            cand = submission_dir / fname
            if cand.exists() or cand.is_symlink():
                pre_read_paths.append(cand)
    try:
        for p in pre_read_paths:
            _, pre_findings = validate_outbound_file(
                p,
                allowed_roots=roots,
                require_roots=True,
                max_bytes=max_attach_bytes,
                scan_contents=True,
            )
            if pre_findings and not redact:
                return HandoffResult(
                    ok=False,
                    exit_code=EXIT_SECRET_BLOCKED,
                    session_key=skey,
                    role=role,
                    task_id=task_id,
                    error="Pre-flight secret scanner blocked outbound file(s). Remove secrets or pass --redact for inline text only.",
                    findings=pre_findings,
                    elapsed_sec=round(time.monotonic() - t0, 2),
                )
    except SecurityError as exc:
        return HandoffResult(
            ok=False,
            exit_code=EXIT_SECRET_BLOCKED,
            session_key=skey,
            role=role,
            task_id=task_id,
            error=str(exc),
            findings=[str(exc)],
            elapsed_sec=round(time.monotonic() - t0, 2),
        )

    built_prompt, role_attachments = build_role_prompt(
        role=role,
        task_id=task_id or "custom-task",
        spec_file=spec_file,
        playbook_file=playbook_file,
        submission_dir=submission_dir,
        statement_file=statement_file,
        proof_file=proof_file,
        notes=notes,
        custom_prompt=prompt,
        inline_max_chars=max_inline_bytes,
    )
    if not built_prompt:
        return HandoffResult(
            ok=False,
            exit_code=EXIT_ERROR,
            session_key=skey,
            role=role,
            task_id=task_id,
            error="Prompt is empty. Pass --prompt or a structured --role with inputs.",
            elapsed_sec=round(time.monotonic() - t0, 2),
        )

    if eff_mode == "task" and role != "custom" and TASK_SANDBOX_HYGIENE_RULE not in built_prompt:
        built_prompt = f"{built_prompt}\n\n{TASK_SANDBOX_HYGIENE_RULE}"

    all_attachments: List[Path] = list(role_attachments) + list(attach_files)

    try:
        sanitized_prompt, validated_attachments, prompt_findings, attachment_findings = scan_outbound_bundle(
            prompt=built_prompt,
            attach_paths=all_attachments,
            allowed_roots=roots,
            require_roots=True,
            max_attach_bytes=max_attach_bytes,
            redact=redact,
        )
    except SecurityError as exc:
        return HandoffResult(
            ok=False,
            exit_code=EXIT_SECRET_BLOCKED,
            session_key=skey,
            role=role,
            task_id=task_id,
            error=str(exc),
            findings=[str(exc)],
            elapsed_sec=round(time.monotonic() - t0, 2),
        )

    # CRITICAL: Attached files are never rewritten on disk, so secrets in ANY attachment
    # (including oversized files auto-attached by build_role_prompt) ALWAYS fail closed even with --redact!
    if attachment_findings:
        return HandoffResult(
            ok=False,
            exit_code=EXIT_SECRET_BLOCKED,
            session_key=skey,
            role=role,
            task_id=task_id,
            error=(
                "Pre-flight secret scanner blocked secret(s) inside attached file(s). "
                "--redact only redacts inline prompt text and never uploads unredacted files."
            ),
            findings=attachment_findings + prompt_findings,
            elapsed_sec=round(time.monotonic() - t0, 2),
        )

    if prompt_findings and not redact:
        return HandoffResult(
            ok=False,
            exit_code=EXIT_SECRET_BLOCKED,
            session_key=skey,
            role=role,
            task_id=task_id,
            error="Pre-flight secret scanner blocked outbound payload. Remove secrets/leases or pass --redact.",
            findings=prompt_findings,
            elapsed_sec=round(time.monotonic() - t0, 2),
        )

    try:
        ensure_isolated_chrome(
            port,
            profile_dir,
            auto_launch=auto_launch,
            verify_profile=verify_profile,
            background=not focus_steal,
        )
    except CDPError as exc:
        return HandoffResult(
            ok=False,
            exit_code=EXIT_ERROR,
            session_key=skey,
            role=role,
            task_id=task_id,
            error=str(exc),
            elapsed_sec=round(time.monotonic() - t0, 2),
        )

    store = _sessions_store(conf)

    # Hold per-session POSIX flock across the entire browser interaction so concurrent CLI/MCP
    # calls targeting the same session_key never race or interleave in the same tab.
    with SessionExecutionLock(data_dir / "locks", skey):
        existing = None if eff_force_new else store.get(skey)
        round_num = 1 if (existing is None or eff_force_new) else int(existing.get("round", 0)) + 1

        try:
            target, is_new_conv, expected_url = open_or_reuse_tab(
                port,
                existing,
                force_new=eff_force_new,
                background=not focus_steal,
            )
            tab_id = str(target.get("id") or "")
            ws_url = str(target.get("webSocketDebuggerUrl") or "")
            if not ws_url:
                raise CDPError("Opened Gemini tab has no webSocketDebuggerUrl")

            with CDPSession(ws_url, timeout=30.0) as cdp:
                with contextlib.suppress(CDPError):
                    cdp.call("Page.enable")
                cdp.set_focus_emulation(True)

                state = wait_for_composer(cdp, DEFAULT_SELECTORS, timeout=35.0, expected_url=expected_url)
                if is_stuck_stop_state(state):
                    recover_stuck_stop_state(cdp, DEFAULT_SELECTORS, expected_url=expected_url)
                    state = inspect_page_state(cdp, DEFAULT_SELECTORS)

                if is_new_conv or apply_settings:
                    if eff_mode in ("chat", "task"):
                        switch_gemini_mode(cdp, DEFAULT_SELECTORS, eff_mode, wait_timeout=3.0)
                    if eff_model and eff_model.lower() not in ("auto", "default", "none", "keep"):
                        switch_gemini_model(cdp, DEFAULT_SELECTORS, eff_model, wait_timeout=5.0)
                    if eff_mode == "chat" and eff_thinking and eff_thinking.lower() not in ("auto", "default", "none", "keep"):
                        switch_thinking_level(cdp, DEFAULT_SELECTORS, eff_thinking)
                    if tool_pill and tool_pill.lower() not in ("none", "auto"):
                        toggle_composer_tool(cdp, tool_pill)

                for att_path in validated_attachments:
                    ok_up = upload_attachment_via_cdp(cdp, DEFAULT_SELECTORS, att_path, timeout=20.0)
                    if not ok_up:
                        raise CDPError(f"Failed to upload attachment '{att_path.name}' to Gemini Web.")

                pre_state = inspect_page_state(cdp, DEFAULT_SELECTORS)
                baseline_count = int(pre_state.get("responseCount", 0))
                baseline_last = str(pre_state.get("lastResponse") or "")
                active_model = str(pre_state.get("activeModel") or eff_model)

                submit_prompt(
                    cdp,
                    DEFAULT_SELECTORS,
                    sanitized_prompt,
                    focus_steal=focus_steal,
                )

                cur_href = str(inspect_page_state(cdp, DEFAULT_SELECTORS).get("href") or expected_url or GEMINI_APP_URL)
                store.upsert(
                    skey,
                    {
                        "tab_id": tab_id,
                        "thread_url": cur_href,
                        "round": round_num,
                        "role": role,
                        "task_id": task_id,
                        "active_model": active_model,
                        "status": "generating",
                    },
                )

                def _reconnect() -> Optional[CDPSession]:
                    new_ws = find_bound_tab_ws_url(port, tab_id, cur_href)
                    if not new_ws:
                        return None
                    try:
                        return CDPSession(new_ws, timeout=30.0)
                    except CDPError:
                        return None

                poll_res = poll_for_response(
                    cdp,
                    DEFAULT_SELECTORS,
                    baseline_count=baseline_count,
                    baseline_last_text=baseline_last,
                    mode=eff_mode,
                    timeout_sec=eff_timeout,
                    poll_interval=poll_interval,
                    reconnect_fn=_reconnect,
                )

        except HumanGateError as gate:
            if notify:
                notify_macos("Gemini Handoff", str(gate))
            return HandoffResult(
                ok=False,
                exit_code=EXIT_AUTH_OR_CAPTCHA,
                session_key=skey,
                role=role,
                task_id=task_id,
                reply=gate.partial_reply,
                thread_url=gate.href,
                error=str(gate),
                human_gate=gate.kind,
                elapsed_sec=round(time.monotonic() - t0, 2),
            )
        except CDPError as exc:
            return HandoffResult(
                ok=False,
                exit_code=EXIT_ERROR,
                session_key=skey,
                role=role,
                task_id=task_id,
                error=str(exc),
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

        log_dir = data_dir / "logs" / safe_slug(skey) / f"r{round_num:02d}"
        ensure_private_dir(log_dir)
        write_private_text(log_dir / "prompt.md", sanitized_prompt)

        final_href = poll_res.href or GEMINI_APP_URL
        prune_duplicate_zombie_tabs(port, final_href, tab_id)

        if poll_res.captcha_detected or poll_res.signed_out:
            msg = (
                f"CAPTCHA detected ({poll_res.captcha_detected})"
                if poll_res.captcha_detected
                else "Gemini session signed out mid-run"
            )
            if notify:
                notify_macos("Gemini Handoff", msg)
            store.upsert(skey, {"tab_id": tab_id, "thread_url": final_href, "status": "human_gate"})
            return HandoffResult(
                ok=False,
                exit_code=EXIT_AUTH_OR_CAPTCHA,
                session_key=skey,
                role=role,
                task_id=task_id,
                reply=poll_res.reply,
                thread_url=final_href,
                tab_id=tab_id,
                round_num=round_num,
                active_model=active_model,
                log_dir=str(log_dir),
                error=f"{msg}. Resolve manually in isolated Chrome ({profile_dir}) and re-run.",
                human_gate="captcha" if poll_res.captcha_detected else "auth",
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

        if poll_res.approval_prompt:
            msg = f"Gemini requested confirmation ('{poll_res.approval_prompt}'). Approve manually in Chrome, then run `collect`."
            if notify:
                notify_macos("Gemini Handoff", msg)
            store.upsert(skey, {"tab_id": tab_id, "thread_url": final_href, "status": "needs_approval"})
            return HandoffResult(
                ok=False,
                exit_code=EXIT_NEEDS_APPROVAL,
                session_key=skey,
                role=role,
                task_id=task_id,
                reply=poll_res.reply,
                thread_url=final_href,
                tab_id=tab_id,
                round_num=round_num,
                active_model=active_model,
                log_dir=str(log_dir),
                error=msg,
                human_gate="approval",
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

        if poll_res.quota_banner and not poll_res.reply:
            store.upsert(skey, {"tab_id": tab_id, "thread_url": final_href, "status": "quota_limit"})
            return HandoffResult(
                ok=False,
                exit_code=EXIT_QUOTA_LIMIT,
                session_key=skey,
                role=role,
                task_id=task_id,
                thread_url=final_href,
                tab_id=tab_id,
                round_num=round_num,
                active_model=active_model,
                log_dir=str(log_dir),
                error=f"Gemini Web usage limit reached ({poll_res.quota_banner}). Fall back to host agent or retry later.",
                human_gate="quota",
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

        if poll_res.error_banner and not poll_res.reply:
            store.upsert(skey, {"tab_id": tab_id, "thread_url": final_href, "status": "error"})
            return HandoffResult(
                ok=False,
                exit_code=EXIT_ERROR,
                session_key=skey,
                role=role,
                task_id=task_id,
                thread_url=final_href,
                tab_id=tab_id,
                round_num=round_num,
                active_model=active_model,
                log_dir=str(log_dir),
                error=f"Gemini Web error banner: {poll_res.error_banner}",
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

        write_private_text(log_dir / "reply.md", poll_res.reply)
        out_file_str = ""
        if safe_out_file is not None:
            write_private_text(safe_out_file, poll_res.reply + "\n")
            out_file_str = str(safe_out_file)

        store.upsert(
            skey,
            {
                "tab_id": tab_id,
                "thread_url": final_href,
                "round": round_num,
                "role": role,
                "task_id": task_id,
                "active_model": active_model,
                "status": "completed",
                "last_reply_chars": len(poll_res.reply),
            },
        )

        result = HandoffResult(
            ok=True,
            exit_code=EXIT_OK,
            session_key=skey,
            role=role,
            task_id=task_id,
            reply=poll_res.reply,
            deep_research=poll_res.deep_research,
            thread_url=final_href,
            tab_id=tab_id,
            round_num=round_num,
            active_model=active_model,
            elapsed_sec=round(time.monotonic() - t0, 2),
            log_dir=str(log_dir),
            out_file=out_file_str,
            findings=prompt_findings,
        )
        write_private_text(log_dir / "meta.json", json.dumps(result.to_meta_dict(), indent=2) + "\n")
        return result


def run_collect(
    *,
    session_key: str,
    timeout_sec: Optional[float] = None,
    out_file: Optional[Path] = None,
    allowed_roots: Optional[Sequence[Path]] = None,
    cfg: Optional[Dict[str, Any]] = None,
    poll_interval: float = 2.0,
) -> HandoffResult:
    """Collect a finished or still-generating Gemini Web response without re-sending."""
    t0 = time.monotonic()
    conf = dict(cfg or load_user_config())
    roots = list(allowed_roots) if allowed_roots is not None else load_allowed_roots_from_env()
    safe_out_file: Optional[Path] = None
    if out_file is not None:
        try:
            safe_out_file = validate_output_file(out_file, allowed_roots=roots, require_roots=True)
        except SecurityError as exc:
            return HandoffResult(
                ok=False,
                exit_code=EXIT_SECRET_BLOCKED,
                session_key=session_key,
                error=str(exc),
                findings=[str(exc)],
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

    port = int(conf["port"])
    profile_dir = Path(str(conf["profile_dir"]))
    data_dir = Path(str(conf["data_dir"]))
    verify_profile = bool(conf.get("verify_cdp_profile", True))
    eff_timeout = float(timeout_sec if timeout_sec is not None else conf.get("timeout", 900.0))

    if verify_profile:
        try:
            verify_cdp_profile(port, profile_dir)
        except CDPError as exc:
            return HandoffResult(
                ok=False,
                exit_code=EXIT_ERROR,
                session_key=session_key,
                error=str(exc),
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

    store = _sessions_store(conf)
    with SessionExecutionLock(data_dir / "locks", session_key):
        rec = store.get(session_key)
        if not rec:
            return HandoffResult(
                ok=False,
                exit_code=EXIT_ERROR,
                session_key=session_key,
                error=f"No saved session found for '{session_key}'.",
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

        tab_id = str(rec.get("tab_id") or "")
        thread_url = str(rec.get("thread_url") or "")
        ws_url = find_bound_tab_ws_url(port, tab_id, thread_url)
        if not ws_url:
            return HandoffResult(
                ok=False,
                exit_code=EXIT_ERROR,
                session_key=session_key,
                thread_url=thread_url,
                error=f"Could not locate bound Chrome tab for session '{session_key}' on port {port}.",
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

        try:
            with CDPSession(ws_url, timeout=30.0) as cdp:
                cdp.set_focus_emulation(True)
                poll_res = poll_for_response(
                    cdp,
                    DEFAULT_SELECTORS,
                    baseline_count=0,
                    baseline_last_text="",
                    mode=str(conf.get("mode", "task")),
                    timeout_sec=eff_timeout,
                    poll_interval=poll_interval,
                )
        except CDPError as exc:
            return HandoffResult(
                ok=False,
                exit_code=EXIT_ERROR,
                session_key=session_key,
                thread_url=thread_url,
                error=str(exc),
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

        if poll_res.captcha_detected or poll_res.signed_out:
            return HandoffResult(
                ok=False,
                exit_code=EXIT_AUTH_OR_CAPTCHA,
                session_key=session_key,
                thread_url=poll_res.href,
                error="Sign-in or CAPTCHA required in isolated Chrome.",
                human_gate="captcha" if poll_res.captcha_detected else "auth",
                elapsed_sec=round(time.monotonic() - t0, 2),
            )

        out_file_str = ""
        if safe_out_file is not None and poll_res.reply:
            write_private_text(safe_out_file, poll_res.reply + "\n")
            out_file_str = str(safe_out_file)

        store.upsert(session_key, {"thread_url": poll_res.href or thread_url, "status": "completed"})
        return HandoffResult(
            ok=True,
            exit_code=EXIT_OK,
            session_key=session_key,
            role=str(rec.get("role") or "custom"),
            task_id=str(rec.get("task_id") or ""),
            reply=poll_res.reply,
            deep_research=poll_res.deep_research,
            thread_url=poll_res.href or thread_url,
            tab_id=tab_id,
            round_num=int(rec.get("round") or 0),
            active_model=str(rec.get("active_model") or ""),
            out_file=out_file_str,
            elapsed_sec=round(time.monotonic() - t0, 2),
        )


def list_sessions(cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    conf = cfg or load_user_config()
    return _sessions_store(conf).list_all()


def reset_session(session_key: str, cfg: Optional[Dict[str, Any]] = None) -> bool:
    conf = cfg or load_user_config()
    return _sessions_store(conf).delete(session_key)
