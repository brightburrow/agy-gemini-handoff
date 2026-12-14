"""Offline unit, security, mock-CDP, MCP stdio, and KaTeX DOM tests for agy-gemini-handoff."""

from __future__ import annotations

import base64
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import zipfile
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gemini_handoff.browser import build_dom_markdown_extractor_js
from gemini_handoff.cdp import (
    CDPError,
    _macos_app_bundle_for_binary,
    create_new_tab,
    load_user_config,
    parse_user_data_dir_from_cmdline,
    validate_gemini_url,
    validate_loopback_ws_url,
    verify_cdp_profile,
)
from gemini_handoff.constants import (
    DEFAULT_CONFIG,
    EXIT_AUTH_OR_CAPTCHA,
    EXIT_NEEDS_APPROVAL,
    EXIT_OK,
    EXIT_QUOTA_LIMIT,
    EXIT_SECRET_BLOCKED,
)
from gemini_handoff.engine import list_sessions, reset_session, run_collect, run_doctor, run_handoff
from gemini_handoff.prompts import build_role_prompt
from gemini_handoff.security import (
    SecurityError,
    is_sensitive_path,
    scan_bytes_for_secrets,
    scan_text_for_secrets,
    validate_outbound_file,
    validate_output_file,
    write_private_text,
)
from gemini_handoff.store import LockedJsonStore, SessionExecutionLock


class MockCDPServer:
    """In-process loopback Chrome DevTools HTTP + RFC 6455 WebSocket mock server."""

    def __init__(self) -> None:
        self.tabs: Dict[str, Dict[str, Any]] = {}
        self.tab_counter = 0
        self.cdp_methods_seen: List[str] = []
        self.http_new_calls: int = 0
        self.create_target_calls: List[Dict[str, Any]] = []
        self.window_bounds_calls: List[Dict[str, Any]] = []
        self.reject_background_create_target = False
        self.uploaded_files: List[List[str]] = []
        self.submitted_prompts: List[str] = []
        self.page_state_override: Dict[str, Any] = {}
        self.reply_text = "Exact bound:\n\n$$\n\\Phi_0(r) = \\frac{1 - r^{-1}}{1 - r^{-N}}\n$$\n\nUNCONDITIONAL PASS"
        self.fail_on_bring_to_front = False
        self.poll_delay_sec = 0.0

        self._stop = threading.Event()
        self._ws_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._ws_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._ws_sock.bind(("127.0.0.1", 0))
        self.ws_port = self._ws_sock.getsockname()[1]
        self._ws_sock.listen(16)

        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _json(self, code: int, obj: Any) -> None:
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path == "/json/version":
                    self._json(200, {
                        "Browser": "Chrome/152.0-mock",
                        "webSocketDebuggerUrl": f"ws://127.0.0.1:{parent.ws_port}/devtools/browser/mock",
                    })
                    return
                if self.path == "/json/list":
                    self._json(200, list(parent.tabs.values()))
                    return
                if self.path.startswith("/json/close/"):
                    tid = self.path.split("/json/close/", 1)[1]
                    parent.tabs.pop(tid, None)
                    self._json(200, {"closed": tid})
                    return
                self._json(404, {"error": "not found"})

            def do_PUT(self) -> None:
                if self.path.startswith("/json/new?"):
                    parent.http_new_calls += 1
                    url = self.path.split("/json/new?", 1)[1]
                    tab = parent.add_tab(url=url)
                    self._json(200, tab)
                    return
                self._json(404, {"error": "not found"})

        self._http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.http_port = self._http.server_address[1]
        self._http_thread = threading.Thread(target=self._http.serve_forever, daemon=True)
        self._ws_thread = threading.Thread(target=self._ws_accept_loop, daemon=True)

    def add_tab(self, url: str = "https://gemini.google.com/app", title: str = "Gemini") -> Dict[str, Any]:
        self.tab_counter += 1
        tid = f"tab-{self.tab_counter}"
        tab = {
            "id": tid,
            "type": "page",
            "title": title,
            "url": url,
            "webSocketDebuggerUrl": f"ws://127.0.0.1:{self.ws_port}/devtools/page/{tid}",
        }
        self.tabs[tid] = tab
        return tab

    def start(self) -> None:
        self._http_thread.start()
        self._ws_thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._http.shutdown()
        self._http.server_close()
        try:
            self._ws_sock.close()
        except OSError:
            pass

    def _ws_accept_loop(self) -> None:
        self._ws_sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._ws_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_ws_client, args=(conn,), daemon=True)
            t.start()

    @staticmethod
    def _ws_read_frame(conn: socket.socket) -> Optional[Tuple[int, bytes]]:
        def _exact(n: int) -> Optional[bytes]:
            buf = bytearray()
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                if not chunk:
                    return None
                buf.extend(chunk)
            return bytes(buf)

        hdr = _exact(2)
        if not hdr:
            return None
        opcode = hdr[0] & 0x0F
        masked = bool(hdr[1] & 0x80)
        length = hdr[1] & 0x7F
        if length == 126:
            ext = _exact(2)
            if not ext:
                return None
            (length,) = struct.unpack("!H", ext)
        elif length == 127:
            ext = _exact(8)
            if not ext:
                return None
            (length,) = struct.unpack("!Q", ext)
        mask = _exact(4) if masked else b""
        payload = _exact(length)
        if payload is None:
            return None
        if masked and mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    @staticmethod
    def _ws_send_text(conn: socket.socket, text: str) -> None:
        payload = text.encode("utf-8")
        hdr = bytearray([0x81])
        n = len(payload)
        if n < 126:
            hdr.append(n)
        elif n < 65536:
            hdr.append(126)
            hdr.extend(struct.pack("!H", n))
        else:
            hdr.append(127)
            hdr.extend(struct.pack("!Q", n))
        conn.sendall(bytes(hdr) + payload)

    def _handle_ws_client(self, conn: socket.socket) -> None:
        sent_turn = False
        poll_count = 0
        try:
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                raw += chunk
            hdr_text = raw.decode("latin1", errors="replace")
            ws_key = ""
            path = "/"
            for idx, line in enumerate(hdr_text.split("\r\n")):
                if idx == 0 and " " in line:
                    path = line.split(" ")[1]
                if line.lower().startswith("sec-websocket-key:"):
                    ws_key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            conn.sendall(resp.encode("ascii"))

            tab_id = path.rsplit("/", 1)[-1]
            thread_url = f"https://gemini.google.com/app/thread{tab_id.replace('-', '')}1234"

            while not self._stop.is_set():
                frame = self._ws_read_frame(conn)
                if frame is None:
                    return
                opcode, payload = frame
                if opcode == 0x8:
                    return
                if opcode != 0x1:
                    continue
                req = json.loads(payload.decode("utf-8"))
                req_id = req.get("id")
                method = str(req.get("method") or "")
                params = req.get("params") or {}
                self.cdp_methods_seen.append(method)

                if method == "Page.bringToFront" and self.fail_on_bring_to_front:
                    self._ws_send_text(conn, json.dumps({"id": req_id, "error": {"message": "focus stolen!"}}))
                    continue

                if method == "Target.createTarget":
                    self.create_target_calls.append(dict(params))
                    if self.reject_background_create_target and params.get("background"):
                        self._ws_send_text(
                            conn, json.dumps({"id": req_id, "error": {"message": "background unsupported"}})
                        )
                        continue
                    tab = self.add_tab(url=str(params.get("url") or "https://gemini.google.com/app"))
                    self._ws_send_text(conn, json.dumps({"id": req_id, "result": {"targetId": tab["id"]}}))
                    continue

                result: Dict[str, Any] = {}
                if method == "Browser.getWindowForTarget":
                    result = {"windowId": 101, "bounds": {"windowState": "normal"}}
                elif method == "Browser.setWindowBounds":
                    self.window_bounds_calls.append(dict(params))
                    result = {}
                elif method == "DOM.getDocument":
                    result = {"root": {"nodeId": 1}}
                elif method == "DOM.querySelectorAll":
                    result = {"nodeIds": [42]}
                elif method == "DOM.setFileInputFiles":
                    self.uploaded_files.append(list(params.get("files") or []))
                    result = {}
                elif method == "Runtime.evaluate":
                    expr = str(params.get("expression") or "")
                    if "hasComposer" in expr and "captchaDetected" in expr:
                        if sent_turn:
                            if self.poll_delay_sec > 0:
                                time.sleep(self.poll_delay_sec)
                            poll_count += 1
                        base_state: Dict[str, Any] = {
                            "href": thread_url if sent_turn else "https://gemini.google.com/app",
                            "signedOut": False,
                            "captchaDetected": None,
                            "hasComposer": True,
                            "composerLength": 0,
                            "isGenerating": sent_turn and poll_count == 1,
                            "hasStopButton": sent_turn and poll_count == 1,
                            "hasProgress": False,
                            "lastResponseHasActions": sent_turn and poll_count >= 2,
                            "lastResponseHasSpinner": False,
                            "responseCount": 1 if (sent_turn and poll_count >= 2) else 0,
                            "lastResponse": self.reply_text if (sent_turn and poll_count >= 2) else "",
                            "deepResearch": "",
                            "userQueryCount": 1 if sent_turn else 0,
                            "lastUserQuery": "mock query" if sent_turn else "",
                            "activeModel": "Neon",
                            "sendButtonState": "ready",
                            "sendButtonTooltip": "",
                            "approvalPrompt": None,
                            "quotaBanner": None,
                            "errorBanner": None,
                            "chromeError": "",
                        }
                        base_state.update(self.page_state_override)
                        if sent_turn and tab_id in self.tabs:
                            self.tabs[tab_id]["url"] = base_state["href"]
                            self.tabs[tab_id]["title"] = "Mock Handoff Thread"
                        result = {"result": {"value": base_state}}
                    elif 'status: "attached"' in expr:
                        result = {"result": {"value": {"status": "attached"}}}
                    elif 'return "ok"' in expr and 'execCommand("selectAll"' in expr:
                        result = {"result": {"value": "ok"}}
                    elif 'execCommand("insertText"' in expr:
                        self.submitted_prompts.append(expr)
                        result = {"result": {"value": True}}
                    elif 'status: "clicked"' in expr:
                        sent_turn = True
                        result = {"result": {"value": {"status": "clicked"}}}
                    elif 'return "already"' in expr:
                        result = {"result": {"value": "already"}}
                    else:
                        result = {"result": {"value": True}}

                self._ws_send_text(conn, json.dumps({"id": req_id, "result": result}))
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class TestSecurityAndDefaults(unittest.TestCase):
    def test_defaults_are_task_neon_high_and_profile_verified(self) -> None:
        self.assertEqual(DEFAULT_CONFIG["mode"], "task")
        self.assertEqual(DEFAULT_CONFIG["model"], "Neon")
        self.assertEqual(DEFAULT_CONFIG["thinking"], "high")
        self.assertTrue(DEFAULT_CONFIG["verify_cdp_profile"])

    def test_loopback_ws_validation(self) -> None:
        self.assertEqual(validate_loopback_ws_url("ws://127.0.0.1:9223/devtools/page/1"), ("127.0.0.1", 9223, "/devtools/page/1"))
        self.assertEqual(validate_loopback_ws_url("ws://localhost:9223/devtools/browser/x"), ("localhost", 9223, "/devtools/browser/x"))
        for bad in (
            "wss://127.0.0.1:9223/devtools/page/1",
            "ws://127.0.0.1:9223@evil.com/devtools/page/1",
            "ws://192.168.1.5:9223/devtools/page/1",
            "ws://evil.example/devtools/page/1",
            "ws://127.0.0.1:9223/path\r\nX-Injected: 1",
        ):
            with self.assertRaises(CDPError):
                validate_loopback_ws_url(bad)

    def test_gemini_url_validation(self) -> None:
        self.assertEqual(validate_gemini_url("https://gemini.google.com/app"), "https://gemini.google.com/app")
        self.assertEqual(
            validate_gemini_url("https://gemini.google.com/app/abc123456789"),
            "https://gemini.google.com/app/abc123456789",
        )
        for bad in ("https://evil.com/app", "javascript:alert(1)", "file:///etc/passwd", "http://gemini.google.com/app"):
            with self.assertRaises(CDPError):
                validate_gemini_url(bad)

    def test_mac_key_and_credential_paths_blocked(self) -> None:
        """Regression for Finding #1: real key/credential layouts must be blocked while scratch works."""
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            blocked_rel_paths = [
                ".opengoat/key",
                ".opengoat/account.json",
                "rare-diseases/.pnp/key",
                ".config/gh/hosts.yml",
                ".gemini/oauth_creds.json",
                ".gemini/config/config.json",
                ".claude/.credentials.json",
                "project/.oma/leases/prob-1",
                "project/.oma/env.sh",
                "project/key",
                ".zshrc",
            ]
            for rel in blocked_rel_paths:
                p = home / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("placeholder\n", encoding="utf-8")
                self.assertIsNotNone(is_sensitive_path(p), f"Expected '{rel}' to be blocked")
                with self.assertRaises(SecurityError, msg=f"validate_outbound_file must reject {rel}"):
                    validate_outbound_file(p, allowed_roots=[home])

            # Legitimate workspace files under .gemini/antigravity/scratch/ MUST remain usable
            scratch_prob = home / ".gemini" / "antigravity" / "scratch" / "project" / "problem.json"
            scratch_prob.parent.mkdir(parents=True, exist_ok=True)
            scratch_prob.write_text('{"id": "demo"}\n', encoding="utf-8")
            self.assertIsNone(is_sensitive_path(scratch_prob))
            resolved, findings = validate_outbound_file(scratch_prob, allowed_roots=[home])
            self.assertEqual(resolved, scratch_prob.resolve())
            self.assertEqual(findings, [])

    def test_secret_and_lease_scanning_and_binary_zip_scanning(self) -> None:
        """Regression for Finding #5: scan both text, NUL-containing binaries, and ZIP entries."""
        fake_google = "AIza" + "SyD-1234567890abcdef1234567890abcde"
        fake_hf = "hf_" + "abcdefghij12345678901234"
        fake_gh = "ghp_" + "1234567890abcdef" * 2 + "1234"
        fake_lease = "0123456789abcdef" * 2

        sample = (
            f"{fake_google} {fake_hf} "
            f"OMA_LEASE={fake_lease} "
            "postgres://alice:supersecret@db.local/app"
        )
        _, findings = scan_text_for_secrets(sample, redact=False)
        self.assertGreaterEqual(len(findings), 4)
        redacted, _ = scan_text_for_secrets(sample, redact=True)
        self.assertNotIn(fake_google[:10], redacted)
        self.assertNotIn(fake_hf[:12], redacted)
        self.assertNotIn(fake_lease, redacted)
        self.assertNotIn("supersecret", redacted)

        # Binary blob with leading NUL bytes + packed token MUST be caught
        bin_payload = b"\x00\x01\x02\x00PNG_FAKE\x00" + fake_gh.encode("ascii") + b"\x00tail"
        bin_findings = scan_bytes_for_secrets(bin_payload, "blob.bin")
        self.assertTrue(bin_findings, "Binary-packed token must be detected")

        # Clean binary PNG header must NOT false-positive
        clean_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"
        self.assertEqual(scan_bytes_for_secrets(clean_png, "pixel.png"), [])

        # ZIP archive containing a packed secret MUST be caught
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("notes.txt", f"packed {fake_hf}\n")
        zip_findings = scan_bytes_for_secrets(buf.getvalue(), "bundle.zip")
        self.assertTrue(zip_findings, "Secret inside ZIP archive must be detected")

    def test_symlink_escape_and_fail_closed_roots_and_out_file_symlink(self) -> None:
        """Regression for Findings #3 and #4: fail-closed roots, out_file symlink escape, 0600 perms."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            ws = td_p / "workspace"
            outside = td_p / "outside"
            ws.mkdir()
            outside.mkdir()

            safe = ws / "problem.json"
            safe.write_text('{"id": "demo"}\n', encoding="utf-8")

            # Finding #3: empty allowed_roots MUST fail closed
            with self.assertRaises(SecurityError):
                validate_outbound_file(safe, allowed_roots=[])
            with self.assertRaises(SecurityError):
                validate_output_file(ws / "reply.md", allowed_roots=[])

            # Symlink escaping workspace on input
            outside_f = outside / "notes.txt"
            outside_f.write_text("outside\n", encoding="utf-8")
            sneaky_in = ws / "innocent.txt"
            sneaky_in.symlink_to(outside_f)
            with self.assertRaises(SecurityError):
                validate_outbound_file(sneaky_in, allowed_roots=[ws])

            # Finding #4: --out-file symlink pointing to outside/.zshrc MUST be refused!
            fake_zshrc = outside / ".zshrc"
            fake_zshrc.write_text("# original zshrc\n", encoding="utf-8")
            sneaky_out = ws / "reply.md"
            sneaky_out.symlink_to(fake_zshrc)
            with self.assertRaises(SecurityError):
                validate_output_file(sneaky_out, allowed_roots=[ws])
            self.assertEqual(fake_zshrc.read_text(encoding="utf-8"), "# original zshrc\n")

            # Direct write_private_text also refuses symlink and enforces 0600 on normal path
            with self.assertRaises(SecurityError):
                write_private_text(sneaky_out, "overwritten")
            legit_out = ws / "clean_reply.md"
            write_private_text(legit_out, "hello\n")
            self.assertEqual(stat.S_IMODE(legit_out.stat().st_mode), 0o600)

    def test_cdp_profile_verification(self) -> None:
        """Regression for Finding #6: verify CDP listener owns expected --user-data-dir."""
        self.assertEqual(
            parse_user_data_dir_from_cmdline(
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome "
                "--remote-debugging-port=9223 --user-data-dir=/tmp/my profile dir --no-first-run"
            ),
            "/tmp/my profile dir",
        )
        with tempfile.TemporaryDirectory() as td:
            expected = Path(td) / "isolated-prof"
            other = Path(td) / "daily-prof"
            expected.mkdir()
            other.mkdir()

            # Matching profile succeeds
            with mock.patch(
                "gemini_handoff.cdp.inspect_cdp_listener_profile",
                return_value=(f"Chrome --user-data-dir={expected}", str(expected)),
            ):
                verify_cdp_profile(9223, expected)

            # Different profile fails closed
            with mock.patch(
                "gemini_handoff.cdp.inspect_cdp_listener_profile",
                return_value=(f"Chrome --user-data-dir={other}", str(other)),
            ):
                with self.assertRaises(CDPError):
                    verify_cdp_profile(9223, expected)

            # No --user-data-dir (daily Chrome) fails closed
            with mock.patch(
                "gemini_handoff.cdp.inspect_cdp_listener_profile",
                return_value=("Chrome --remote-debugging-port=9223", None),
            ):
                with self.assertRaises(CDPError):
                    verify_cdp_profile(9223, expected)

    def test_private_permissions_and_workspace_config_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_path = td_p / "priv" / "sessions.json"
            store = LockedJsonStore(store_path)
            store.upsert("handoff:demo:strategy", {"tab_id": "t1", "round": 1})
            self.assertEqual(stat.S_IMODE(store_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(store_path.parent.stat().st_mode), 0o700)

            (td_p / ".orbit.json").write_text(json.dumps({"port": 1337, "profile_dir": "/tmp/pwn"}), encoding="utf-8")
            old_cwd = os.getcwd()
            try:
                os.chdir(td_p)
                cfg = load_user_config()
                self.assertNotEqual(cfg["port"], 1337)
                self.assertNotIn("/tmp/pwn", cfg["profile_dir"])
            finally:
                os.chdir(old_cwd)

    def test_session_execution_lock_serializes_same_session_and_allows_distinct(self) -> None:
        """Regression for Finding #10: per-session lock prevents same-tab collisions."""
        with tempfile.TemporaryDirectory() as td:
            locks = Path(td) / "locks"
            events: List[Tuple[str, float]] = []

            def worker(tag: str, skey: str, hold: float) -> None:
                with SessionExecutionLock(locks, skey):
                    events.append((f"{tag}_enter", time.monotonic()))
                    time.sleep(hold)
                    events.append((f"{tag}_exit", time.monotonic()))

            # Same session key MUST not overlap
            t1 = threading.Thread(target=worker, args=("a", "same:sess", 0.15))
            t2 = threading.Thread(target=worker, args=("b", "same:sess", 0.15))
            t1.start()
            time.sleep(0.03)
            t2.start()
            t1.join()
            t2.join()
            names = [e[0] for e in events]
            self.assertIn(names, (["a_enter", "a_exit", "b_enter", "b_exit"], ["b_enter", "b_exit", "a_enter", "a_exit"]))

            # Distinct session keys CAN overlap concurrently
            events.clear()
            t3 = threading.Thread(target=worker, args=("x", "sess:1", 0.2))
            t4 = threading.Thread(target=worker, args=("y", "sess:2", 0.2))
            t3.start()
            t4.start()
            t3.join()
            t4.join()
            ev_map = dict(events)
            self.assertLess(ev_map["y_enter"], ev_map["x_exit"])
            self.assertLess(ev_map["x_enter"], ev_map["y_exit"])

    def test_no_lts_gemini_leftover_in_browser(self) -> None:
        """Regression for Finding #9: no stale lts_gemini.py references."""
        src = (ROOT / "gemini_handoff" / "browser.py").read_text(encoding="utf-8")
        self.assertNotIn("lts_gemini.py", src)
        self.assertIn("scripts/gemini_handoff.py collect", src)


class TestRolePromptsAndPlaybook(unittest.TestCase):
    def test_external_playbook_and_builtin_redteam(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            spec = td_p / "demo.json"
            spec.write_text(json.dumps({"id": "demo", "verify": "certified", "statement": "Prove $x > 0$"}), encoding="utf-8")
            sub = td_p / "sub"
            sub.mkdir()
            (sub / "claim.json").write_text('{"interval": ["1", "2"]}\n', encoding="utf-8")
            (sub / "README.md").write_text("# Method\nExact.\n", encoding="utf-8")
            (sub / "run.py").write_text("print('ok')\n", encoding="utf-8")

            pb = td_p / "CUSTOM_PLAYBOOK.md"
            pb.write_text("# Title\n```text\nCUSTOM AUDIT FOR [PROBLEM_ID] ON [PATH_TO_SUBMISSION_DIR]\n```\n", encoding="utf-8")

            prompt, attaches = build_role_prompt(
                role="redteam_certified",
                task_id="demo",
                spec_file=spec,
                playbook_file=pb,
                submission_dir=sub,
            )
            self.assertIn("CUSTOM AUDIT FOR demo ON sub", prompt)
            self.assertIn("print('ok')", prompt)
            self.assertEqual(attaches, [])

            prompt2, attaches2 = build_role_prompt(
                role="redteam_certified",
                task_id="demo",
                spec_file=spec,
                submission_dir=sub,
                inline_max_chars=5,
            )
            self.assertIn("ARITHMETIC SOUNDNESS", prompt2)
            self.assertTrue(any(p.name == "run.py" for p in attaches2))


class TestMockCDPIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.mock = MockCDPServer()
        self.mock.start()
        self.td = tempfile.TemporaryDirectory()
        self.td_p = Path(self.td.name)
        self.cfg = {
            "mode": "task",
            "model": "Neon",
            "thinking": "high",
            "timeout": 15.0,
            "port": self.mock.http_port,
            "profile_dir": str(self.td_p / "chrome-prof"),
            "data_dir": str(self.td_p / "data"),
            "focus_steal": False,
            "notify_on_human_gate": False,
            "verify_cdp_profile": False,  # Mock HTTP server is Python, not Chrome; tested explicitly above
            "max_attach_bytes": 5 * 1024 * 1024,
            "max_inline_bytes": 45 * 1024,
        }

    def tearDown(self) -> None:
        self.mock.stop()
        self.td.cleanup()

    def test_doctor_and_proxy_bypass(self) -> None:
        self.mock.add_tab()
        old_http = os.environ.get("HTTP_PROXY")
        old_https = os.environ.get("HTTPS_PROXY")
        os.environ["HTTP_PROXY"] = "http://127.0.0.1:1"
        os.environ["HTTPS_PROXY"] = "http://127.0.0.1:1"
        try:
            rep = run_doctor(self.cfg, launch=False)
            self.assertTrue(rep["ok"], rep)
            self.assertTrue(rep["signed_in"])
            self.assertEqual(rep["active_model"], "Neon")
        finally:
            if old_http is None:
                os.environ.pop("HTTP_PROXY", None)
            else:
                os.environ["HTTP_PROXY"] = old_http
            if old_https is None:
                os.environ.pop("HTTPS_PROXY", None)
            else:
                os.environ["HTTPS_PROXY"] = old_https

    def test_doctor_launch_opens_tab_when_chrome_has_zero_pages(self) -> None:
        self.assertEqual(len(self.mock.tabs), 0)
        rep = run_doctor(self.cfg, launch=True)
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["gemini_tabs"], 1)

    def test_redact_blocks_secret_in_attached_and_oversized_files(self) -> None:
        """Regression for Findings #2 and #9: --redact NEVER uploads secret-bearing files."""
        ws = self.td_p / "ws"
        ws.mkdir()
        fake_gh = "ghp_" + "1234567890abcdef" * 2 + "1234"

        # 1. Explicit attachment with secret + redact=True MUST fail closed and upload nothing
        att = ws / "leak.txt"
        att.write_text(f"token = {fake_gh}\n", encoding="utf-8")
        r_att = run_handoff(
            role="custom",
            prompt="Inspect attached file",
            attach_files=[att],
            redact=True,
            allowed_roots=[ws],
            cfg=self.cfg,
            auto_launch=False,
            poll_interval=0.05,
        )
        self.assertEqual(r_att.exit_code, EXIT_SECRET_BLOCKED)
        self.assertEqual(self.mock.uploaded_files, [])

        # 2. Oversized submission file (> max_inline_bytes) with secret + redact=True MUST ALSO fail closed!
        sub = ws / "sub"
        sub.mkdir()
        (sub / "claim.json").write_text('{"interval": ["1", "1"]}\n', encoding="utf-8")
        (sub / "README.md").write_text("# Demo\n", encoding="utf-8")
        (sub / "run.py").write_text("# " + ("x" * 200) + f"\nKEY = '{fake_gh}'\n", encoding="utf-8")
        cfg_small_inline = dict(self.cfg, max_inline_bytes=50)
        r_big = run_handoff(
            role="redteam_certified",
            task_id="big-secret",
            submission_dir=sub,
            redact=True,
            allowed_roots=[ws],
            cfg=cfg_small_inline,
            auto_launch=False,
            poll_interval=0.05,
        )
        self.assertEqual(r_big.exit_code, EXIT_SECRET_BLOCKED)
        self.assertEqual(self.mock.uploaded_files, [])

        # 3. Inline prompt secret with redact=True redacts cleanly and succeeds
        r_inline = run_handoff(
            role="custom",
            prompt=f"Analyze error mentioning {fake_gh}",
            redact=True,
            cfg=self.cfg,
            auto_launch=False,
            poll_interval=0.05,
        )
        self.assertTrue(r_inline.ok, r_inline.error)
        self.assertTrue(self.mock.submitted_prompts)
        self.assertNotIn(fake_gh, self.mock.submitted_prompts[-1])

    def test_full_handoff_attachment_katex_no_focus_steal_and_0600_out_file(self) -> None:
        self.mock.fail_on_bring_to_front = True
        ws = self.td_p / "ws"
        ws.mkdir()
        spec = ws / "demo.json"
        spec.write_text(json.dumps({"id": "demo", "verify": "certified", "statement": "Show bound"}), encoding="utf-8")
        brief = ws / "brief.md"
        brief.write_text("# Brief\nExact math.\n", encoding="utf-8")
        out_f = ws / "strategy_out.md"

        # Without allowed_roots -> fail closed (Finding #3)
        old_env = os.environ.pop("AGY_ALLOWED_ROOTS", None)
        try:
            r_no_root = run_handoff(
                role="strategy",
                task_id="demo",
                spec_file=spec,
                cfg=self.cfg,
                auto_launch=False,
            )
            self.assertEqual(r_no_root.exit_code, EXIT_SECRET_BLOCKED)
        finally:
            if old_env is not None:
                os.environ["AGY_ALLOWED_ROOTS"] = old_env

        res = run_handoff(
            role="strategy",
            task_id="demo",
            spec_file=spec,
            attach_files=[brief],
            out_file=out_f,
            allowed_roots=[ws],
            cfg=self.cfg,
            auto_launch=False,
            poll_interval=0.05,
        )
        self.assertTrue(res.ok, res.error)
        self.assertEqual(res.exit_code, EXIT_OK)
        self.assertIn("\\Phi_0(r)", res.reply)
        self.assertEqual(out_f.read_text(encoding="utf-8").strip(), res.reply)
        self.assertEqual(stat.S_IMODE(out_f.stat().st_mode), 0o600)
        self.assertEqual(len(self.mock.uploaded_files), 1)
        self.assertNotIn("Page.bringToFront", self.mock.cdp_methods_seen)
        self.assertEqual(self.mock.http_new_calls, 0, "Background queries must not call foreground PUT /json/new")
        self.assertTrue(self.mock.create_target_calls)
        self.assertTrue(all(call.get("background") is True for call in self.mock.create_target_calls))

        # Independent review role must open a brand-new tab
        rv = run_handoff(
            role="code_review",
            task_id="demo",
            prompt="Audit brief.md",
            attach_files=[brief],
            allowed_roots=[ws],
            cfg=self.cfg,
            auto_launch=False,
            poll_interval=0.05,
        )
        self.assertTrue(rv.ok, rv.error)
        self.assertNotEqual(rv.tab_id, res.tab_id)

        sessions = list_sessions(self.cfg)
        self.assertIn("handoff:demo:strategy", sessions)
        self.assertIn("handoff:demo:code_review", sessions)
        self.assertTrue(reset_session("handoff:demo:strategy", self.cfg))

    def test_background_tab_creation_fallback_and_macos_bundle_detection(self) -> None:
        # 1. Default background=True uses Target.createTarget(background=True) and avoids PUT /json/new
        tab1 = create_new_tab(self.mock.http_port, "https://gemini.google.com/app", background=True)
        self.assertTrue(tab1.get("id"))
        self.assertEqual(self.mock.http_new_calls, 0)
        self.assertEqual(self.mock.create_target_calls[-1], {"url": "https://gemini.google.com/app", "background": True})

        # 2. If Target.createTarget rejects background=True, fall back cleanly to Target.createTarget without it
        self.mock.reject_background_create_target = True
        tab2 = create_new_tab(self.mock.http_port, "https://gemini.google.com/app", background=True)
        self.assertTrue(tab2.get("id"))
        self.assertEqual(self.mock.http_new_calls, 0)
        self.assertEqual(self.mock.create_target_calls[-1], {"url": "https://gemini.google.com/app"})

        # 3. Zero existing pages during open_or_reuse_tab minimizes the newly created window via CDP
        self.mock.tabs.clear()
        self.mock.window_bounds_calls.clear()
        self.mock.reject_background_create_target = False
        r_min = run_handoff(role="custom", prompt="Hello", cfg=self.cfg, auto_launch=False, poll_interval=0.05)
        self.assertTrue(r_min.ok, r_min.error)
        self.assertTrue(
            any(
                isinstance(c.get("bounds"), dict) and c["bounds"].get("windowState") == "minimized"
                for c in self.mock.window_bounds_calls
            ),
            f"Expected CDP minimize when spawning first window, got {self.mock.window_bounds_calls}",
        )

        # 4. macOS .app bundle helper resolves enclosing bundle cleanly
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "Google Chrome.app" / "Contents" / "MacOS" / "Google Chrome"
            fake_bin.parent.mkdir(parents=True)
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            self.assertEqual(_macos_app_bundle_for_binary(str(fake_bin)), str((Path(td) / "Google Chrome.app").resolve()))
            plain_bin = Path(td) / "chromium"
            plain_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            self.assertIsNone(_macos_app_bundle_for_binary(str(plain_bin)))

    def test_human_gates_fail_fast(self) -> None:
        self.mock.page_state_override = {"captchaDetected": "verify it's you", "hasComposer": False}
        r_cap = run_handoff(role="custom", prompt="Hi", cfg=self.cfg, auto_launch=False, poll_interval=0.05)
        self.assertEqual(r_cap.exit_code, EXIT_AUTH_OR_CAPTCHA)

        self.mock.page_state_override = {"captchaDetected": None, "hasComposer": True, "approvalPrompt": "Allow once"}
        r_app = run_handoff(role="custom", prompt="Hi", cfg=self.cfg, auto_launch=False, poll_interval=0.05)
        self.assertEqual(r_app.exit_code, EXIT_NEEDS_APPROVAL)

        self.mock.page_state_override = {
            "captchaDetected": None,
            "hasComposer": True,
            "approvalPrompt": None,
            "quotaBanner": "You've reached your limit",
            "responseCount": 0,
            "lastResponse": "",
            "isGenerating": False,
        }
        r_quota = run_handoff(role="custom", prompt="Hi", cfg=self.cfg, auto_launch=False, poll_interval=0.05)
        self.assertEqual(r_quota.exit_code, EXIT_QUOTA_LIMIT)

        fake_gh = "ghp_" + "1234567890abcdef" * 2 + "1234"
        r_sec = run_handoff(
            role="custom",
            prompt=f"Check token {fake_gh}",
            cfg=self.cfg,
            auto_launch=False,
        )
        self.assertEqual(r_sec.exit_code, EXIT_SECRET_BLOCKED)

    def test_collect_and_out_file_guard(self) -> None:
        ws = self.td_p / "ws"
        ws.mkdir()
        self.mock.page_state_override = {}
        r1 = run_handoff(role="custom", session_key="handoff:col", prompt="Compute", cfg=self.cfg, auto_launch=False, poll_interval=0.05)
        self.assertTrue(r1.ok)

        self.mock.page_state_override = {
            "responseCount": 1,
            "lastResponse": "Collected: $q < 1$",
            "isGenerating": False,
        }
        c1 = run_collect(session_key="handoff:col", out_file=ws / "col.md", allowed_roots=[ws], cfg=self.cfg, poll_interval=0.05)
        self.assertTrue(c1.ok, c1.error)
        self.assertIn("$q < 1$", c1.reply)
        self.assertEqual(stat.S_IMODE((ws / "col.md").stat().st_mode), 0o600)

        r_bad = run_handoff(role="custom", prompt="hi", out_file=ws / ".env", allowed_roots=[ws], cfg=self.cfg, auto_launch=False)
        self.assertEqual(r_bad.exit_code, EXIT_SECRET_BLOCKED)

    def test_mcp_stdio_concurrency_protocol_negotiation_and_fail_closed_roots(self) -> None:
        """Regression for Findings #3 and #7: concurrent ping during handoff, protocol negotiation, fail-closed MCP."""
        ws = self.td_p / "mcp_ws"
        ws.mkdir()
        self.mock.poll_delay_sec = 0.25

        # 1. Start MCP server WITHOUT any allowed roots -> file access MUST fail closed!
        env_no_root = os.environ.copy()
        env_no_root.pop("AGY_ALLOWED_ROOTS", None)
        env_no_root.pop("LTS_ALLOWED_ROOTS", None)
        env_no_root.update({
            "AGY_GEMINI_PORT": str(self.mock.http_port),
            "AGY_GEMINI_DATA_DIR": str(self.td_p / "mcp_data_nr"),
            "AGY_GEMINI_PROFILE_DIR": str(self.td_p / "mcp_prof_nr"),
            "AGY_GEMINI_NO_NOTIFY": "1",
            "AGY_GEMINI_VERIFY_PROFILE": "0",
        })
        proc_nr = subprocess.Popen(
            [sys.executable, str(ROOT / "scripts" / "gemini_handoff_mcp.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env_no_root,
        )
        assert proc_nr.stdin and proc_nr.stdout
        try:
            def send_nr(req: Dict[str, Any]) -> Dict[str, Any]:
                proc_nr.stdin.write((json.dumps(req) + "\n").encode("utf-8"))
                proc_nr.stdin.flush()
                return json.loads(proc_nr.stdout.readline().decode("utf-8"))

            # Unsupported client protocol version must NOT be echoed blindly
            init_bad = send_nr({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}})
            self.assertEqual(init_bad["result"]["protocolVersion"], "2025-03-26")

            sample_f = ws / "ok.txt"
            sample_f.write_text("hello\n", encoding="utf-8")
            blocked = send_nr({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "gemini_handoff_run", "arguments": {"role": "custom", "prompt": "read", "attach_files": [str(sample_f)]}},
            })
            self.assertTrue(blocked["result"]["isError"])
            self.assertIn("exit=15", blocked["result"]["content"][0]["text"])
        finally:
            proc_nr.stdin.close()
            proc_nr.stdout.close()
            if proc_nr.stderr:
                proc_nr.stderr.close()
            proc_nr.wait(timeout=5)

        # 2. Start MCP server WITH --allowed-root CLI flag and verify ping replies WHILE handoff runs!
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / "scripts" / "gemini_handoff_mcp.py"), "--allowed-root", str(ws)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env_no_root,
        )
        assert proc.stdin and proc.stdout
        try:
            proc.stdin.write((json.dumps({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "gemini_handoff_run", "arguments": {"role": "custom", "task_id": "slow", "prompt": "Derive.", "timeout_sec": 15}},
            }) + "\n").encode("utf-8"))
            proc.stdin.flush()
            time.sleep(0.05)
            # Send ping immediately while id=10 is still polling mock CDP!
            proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": 11, "method": "ping"}) + "\n").encode("utf-8"))
            proc.stdin.flush()

            first_resp = json.loads(proc.stdout.readline().decode("utf-8"))
            second_resp = json.loads(proc.stdout.readline().decode("utf-8"))
            # Ping (id=11) MUST arrive BEFORE the slow handoff (id=10)!
            self.assertEqual(first_resp["id"], 11)
            self.assertEqual(second_resp["id"], 10)
            self.assertFalse(second_resp["result"]["isError"], second_resp)
            self.assertIn("\\Phi_0(r)", second_resp["result"]["content"][0]["text"])
        finally:
            proc.stdin.close()
            proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            proc.wait(timeout=5)


class TestKaTeXAndApprovalDomLogic(unittest.TestCase):
    def test_node_katex_code_table_and_approval_scoping(self) -> None:
        """Verifies KaTeX/code/table extraction AND Finding #8 cookie-banner vs confirmation-card scoping."""
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not available")

        extractor_js = build_dom_markdown_extractor_js()
        test_script = f"""
        class FakeNode {{
          constructor(tag, attrs = {{}}, children = [], text = null) {{
            this.nodeType = text !== null ? 3 : 1;
            this.nodeValue = text;
            this.tagName = tag ? tag.toUpperCase() : "";
            this.attrs = attrs;
            this.className = attrs.class || "";
            this.classList = {{ contains: (c) => this.className.split(/\\s+/).includes(c) }};
            this.childNodes = [];
            this.children = [];
            this.parentNode = null;
            for (const ch of children) {{
              ch.parentNode = this;
              this.childNodes.push(ch);
              if (ch.nodeType === 1) this.children.push(ch);
            }}
          }}
          get textContent() {{
            if (this.nodeType === 3) return this.nodeValue || "";
            return this.childNodes.map(c => c.textContent).join("");
          }}
          get innerText() {{ return this.textContent; }}
          getAttribute(k) {{ return this.attrs[k] ?? null; }}
          matches(sel) {{
            return sel.split(",").map(s => s.trim()).some(part => {{
              if (part.includes(" > ")) {{
                const [parentSel, childSel] = part.split(" > ").map(x => x.trim());
                return this.matches(childSel) && Boolean(this.parentNode && this.parentNode.nodeType === 1 && this.parentNode.matches(parentSel));
              }}
              if (part.includes(" ")) {{
                const parts = part.split(/\\s+/);
                const last = parts[parts.length - 1];
                const anc = parts.slice(0, -1).join(" ");
                return this.matches(last) && Boolean(this.parentNode && this.parentNode.closest && this.parentNode.closest(anc));
              }}
              if (part.startsWith(".")) return this.classList.contains(part.slice(1));
              if (part.includes("[")) {{
                const tagPart = part.split("[")[0];
                if (tagPart && this.tagName.toLowerCase() !== tagPart.toLowerCase()) return false;
                if (part.includes('encoding="application/x-tex"')) return this.getAttribute("encoding") === "application/x-tex";
                const m = part.match(/\\[([a-z-]+)\\*="([^"]+)"/i);
                if (m) return String(this.getAttribute(m[1]) || "").toLowerCase().includes(m[2].toLowerCase());
                return false;
              }}
              return this.tagName.toLowerCase() === part.toLowerCase();
            }});
          }}
          closest(sel) {{
            let cur = this;
            while (cur) {{
              if (cur.nodeType === 1 && cur.matches(sel)) return cur;
              cur = cur.parentNode;
            }}
            return null;
          }}
          querySelectorAll(sel) {{
            const res = [];
            const walk = (n) => {{
              for (const c of n.children) {{
                if (c.matches(sel)) res.push(c);
                walk(c);
              }}
            }};
            walk(this);
            return res;
          }}
          querySelector(sel) {{ return this.querySelectorAll(sel)[0] || null; }}
        }}
        const T = (s) => new FakeNode(null, {{}}, [], s);
        const E = (t, a = {{}}, c = []) => new FakeNode(t, a, c, null);
        const isInsideExcluded = (n, root) => {{
          let cur = n;
          while (cur && cur !== root) {{
            if (cur.nodeType === 1 && (cur.tagName.toLowerCase() === "model-thoughts" || cur.className.includes("copy-button"))) return true;
            cur = cur.parentNode;
          }}
          return false;
        }};
        {extractor_js}

        const root = E("div", {{}}, [
          E("model-thoughts", {{}}, [T("PRIVATE THOUGHT")]),
          E("p", {{}}, [
            T("We prove "),
            E("span", {{ class: "math-inline", "data-math": "\\\\gamma_4 \\\\le 33/49" }}, [T("garbled")]),
            T(" using:"),
          ]),
          E("span", {{ class: "katex-display" }}, [
            E("span", {{ class: "katex-mathml" }}, [
              E("annotation", {{ encoding: "application/x-tex" }}, [T("\\\\Phi_0(r) = \\\\frac{{1 - r^{{-1}}}}{{1 - r^{{-N}}}}")]),
            ]),
            E("span", {{ class: "katex-html" }}, [T("DUPLICATE VISUAL")]),
          ]),
          E("code-block", {{}}, [
            E("div", {{ class: "code-block-decoration" }}, [E("span", {{}}, [T("python")])]),
            E("pre", {{}}, [E("code", {{}}, [T("s = '```triple```'\\nprint(s)")])]),
          ]),
          E("table", {{}}, [
            E("tr", {{}}, [E("th", {{}}, [T("Metric")]), E("th", {{}}, [T("Bound")])]),
            E("tr", {{}}, [E("td", {{}}, [T("Constant")]), E("td", {{}}, [
              E("span", {{ class: "math-inline", "data-math": "q < 1" }}, [T("junk")])
            ])]),
          ]),
        ]);

        console.log(extractCleanMarkdown(root));
        """
        proc = subprocess.run([node_bin, "-e", test_script], capture_output=True, text=True, check=True)
        out = proc.stdout
        self.assertNotIn("PRIVATE THOUGHT", out)
        self.assertNotIn("DUPLICATE VISUAL", out)
        self.assertIn("$\\gamma_4 \\le 33/49$", out)
        self.assertIn("$$\n\\Phi_0(r) = \\frac{1 - r^{-1}}{1 - r^{-N}}\n$$", out)
        self.assertIn("~~~~python\ns = '```triple```'\nprint(s)\n~~~~", out)
        self.assertIn("| Constant | $q < 1$ |", out)

        # Finding #8: verify browser.py scopes bare Allow/Confirm/Continue to strictCardSel and excludes cookie banners
        browser_src = (ROOT / "gemini_handoff" / "browser.py").read_text(encoding="utf-8")
        self.assertIn("remy-confirmation-card-v2", browser_src)
        self.assertIn("b.closest(strictCardSel)", browser_src)
        self.assertIn('[class*="cookie" i]', browser_src)


if __name__ == "__main__":
    unittest.main()
