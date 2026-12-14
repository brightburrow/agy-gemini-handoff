"""Offline unit, security, mock-CDP, MCP stdio, and KaTeX DOM tests for agy-gemini-handoff."""

from __future__ import annotations

import base64
import hashlib
import http.server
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
import unittest
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gemini_handoff.browser import build_dom_markdown_extractor_js
from gemini_handoff.cdp import (
    CDPError,
    load_user_config,
    validate_gemini_url,
    validate_loopback_ws_url,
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
    scan_text_for_secrets,
    validate_outbound_file,
    write_private_text,
)
from gemini_handoff.store import LockedJsonStore


class MockCDPServer:
    """In-process loopback Chrome DevTools HTTP + RFC 6455 WebSocket mock server."""

    def __init__(self) -> None:
        self.tabs: Dict[str, Dict[str, Any]] = {}
        self.tab_counter = 0
        self.cdp_methods_seen: List[str] = []
        self.uploaded_files: List[List[str]] = []
        self.submitted_prompts: List[str] = []
        self.page_state_override: Dict[str, Any] = {}
        self.reply_text = "Exact bound:\n\n$$\n\\Phi_0(r) = \\frac{1 - r^{-1}}{1 - r^{-N}}\n$$\n\nUNCONDITIONAL PASS"
        self.fail_on_bring_to_front = False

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

                result: Dict[str, Any] = {}
                if method == "DOM.getDocument":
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
    def test_defaults_are_task_neon_high(self) -> None:
        self.assertEqual(DEFAULT_CONFIG["mode"], "task")
        self.assertEqual(DEFAULT_CONFIG["model"], "Neon")
        self.assertEqual(DEFAULT_CONFIG["thinking"], "high")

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

    def test_secret_and_lease_scanning(self) -> None:
        # Assemble synthetic test tokens dynamically so static secret scanners do not false-positive.
        fake_google = "AIza" + "SyD-1234567890abcdef1234567890abcde"
        fake_hf = "hf_" + "abcdefghij12345678901234"
        fake_lease = "0123456789abcdef" * 2
        sample = (
            f"{fake_google} "
            f"{fake_hf} "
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

    def test_symlink_escape_and_sensitive_files_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            ws = td_p / "workspace"
            outside = td_p / "outside"
            ws.mkdir()
            outside.mkdir()

            safe = ws / "problem.json"
            safe.write_text('{"id": "demo"}\n', encoding="utf-8")
            resolved, findings = validate_outbound_file(safe, allowed_roots=[ws])
            self.assertEqual(resolved, safe.resolve())
            self.assertEqual(findings, [])

            env_f = ws / ".env"
            env_f.write_text("FOO=bar\n", encoding="utf-8")
            with self.assertRaises(SecurityError):
                validate_outbound_file(env_f, allowed_roots=[ws])

            lease_dir = ws / ".oma" / "leases"
            lease_dir.mkdir(parents=True)
            lease_f = lease_dir / "demo-problem"
            lease_f.write_text("0123456789abcdef0123456789abcdef\n", encoding="utf-8")
            with self.assertRaises(SecurityError):
                validate_outbound_file(lease_f, allowed_roots=[ws])

            secret_out = outside / "notes.txt"
            secret_out.write_text("outside\n", encoding="utf-8")
            sneaky_link = ws / "innocent.txt"
            sneaky_link.symlink_to(secret_out)
            with self.assertRaises(SecurityError):
                validate_outbound_file(sneaky_link, allowed_roots=[ws])

            env_link = ws / "readme_copy.md"
            env_link.symlink_to(env_f)
            with self.assertRaises(SecurityError):
                validate_outbound_file(env_link, allowed_roots=[ws])

    def test_private_permissions_and_workspace_config_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_path = td_p / "priv" / "sessions.json"
            store = LockedJsonStore(store_path)
            store.upsert("handoff:demo:strategy", {"tab_id": "t1", "round": 1})
            self.assertEqual(stat.S_IMODE(store_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(store_path.parent.stat().st_mode), 0o700)

            p = td_p / "logs" / "reply.md"
            write_private_text(p, "clean reply\n")
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)

            (td_p / ".orbit.json").write_text(json.dumps({"port": 1337, "profile_dir": "/tmp/pwn"}), encoding="utf-8")
            old_cwd = os.getcwd()
            try:
                os.chdir(td_p)
                cfg = load_user_config()
                self.assertNotEqual(cfg["port"], 1337)
                self.assertNotIn("/tmp/pwn", cfg["profile_dir"])
            finally:
                os.chdir(old_cwd)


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

            # Built-in fallback + auto-attach for oversized run.py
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
            "max_attach_bytes": 5 * 1024 * 1024,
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

    def test_full_handoff_attachment_katex_no_focus_steal_and_independent_review(self) -> None:
        self.mock.fail_on_bring_to_front = True
        ws = self.td_p / "ws"
        ws.mkdir()
        spec = ws / "demo.json"
        spec.write_text(json.dumps({"id": "demo", "verify": "certified", "statement": "Show bound"}), encoding="utf-8")
        brief = ws / "brief.md"
        brief.write_text("# Brief\nExact math.\n", encoding="utf-8")
        out_f = ws / "strategy_out.md"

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
        self.assertEqual(len(self.mock.uploaded_files), 1)
        self.assertNotIn("Page.bringToFront", self.mock.cdp_methods_seen)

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
        self.mock.page_state_override = {}
        r1 = run_handoff(role="custom", session_key="handoff:col", prompt="Compute", cfg=self.cfg, auto_launch=False, poll_interval=0.05)
        self.assertTrue(r1.ok)

        self.mock.page_state_override = {
            "responseCount": 1,
            "lastResponse": "Collected: $q < 1$",
            "isGenerating": False,
        }
        c1 = run_collect(session_key="handoff:col", cfg=self.cfg, poll_interval=0.05)
        self.assertTrue(c1.ok, c1.error)
        self.assertIn("$q < 1$", c1.reply)

        r_bad = run_handoff(role="custom", prompt="hi", out_file=self.td_p / ".env", cfg=self.cfg, auto_launch=False)
        self.assertEqual(r_bad.exit_code, EXIT_SECRET_BLOCKED)

    def test_mcp_stdio_server_roundtrip(self) -> None:
        ws = self.td_p / "mcp_ws"
        ws.mkdir()
        env = os.environ.copy()
        env.update({
            "AGY_GEMINI_PORT": str(self.mock.http_port),
            "AGY_GEMINI_DATA_DIR": str(self.td_p / "mcp_data"),
            "AGY_GEMINI_PROFILE_DIR": str(self.td_p / "mcp_prof"),
            "AGY_GEMINI_NO_NOTIFY": "1",
            "AGY_ALLOWED_ROOTS": str(ws),
        })
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / "scripts" / "gemini_handoff_mcp.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        assert proc.stdin and proc.stdout
        try:
            def rpc(req: Dict[str, Any]) -> Dict[str, Any]:
                proc.stdin.write((json.dumps(req) + "\n").encode("utf-8"))
                proc.stdin.flush()
                return json.loads(proc.stdout.readline().decode("utf-8"))

            init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
            self.assertEqual(init["result"]["serverInfo"]["name"], "agy-gemini-handoff")

            tools_resp = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            names = [t["name"] for t in tools_resp["result"]["tools"]]
            self.assertEqual(names, ["gemini_handoff_status", "gemini_handoff_run", "gemini_handoff_collect", "gemini_handoff_reset"])

            call_ok = rpc({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "gemini_handoff_run",
                    "arguments": {"role": "custom", "task_id": "mcp-demo", "prompt": "Derive bound.", "timeout_sec": 10},
                },
            })
            self.assertFalse(call_ok["result"]["isError"], call_ok)
            self.assertIn("\\Phi_0(r)", call_ok["result"]["content"][0]["text"])

            outside_f = self.td_p / "secret.txt"
            outside_f.write_text("nope\n", encoding="utf-8")
            call_blocked = rpc({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "gemini_handoff_run",
                    "arguments": {"role": "custom", "prompt": "Read file", "attach_files": [str(outside_f)]},
                },
            })
            self.assertTrue(call_blocked["result"]["isError"])
            self.assertIn("exit=15", call_blocked["result"]["content"][0]["text"])
        finally:
            if proc.stdin:
                proc.stdin.close()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            proc.wait(timeout=5)


class TestKaTeXDomExtractor(unittest.TestCase):
    def test_node_katex_code_and_table_extraction(self) -> None:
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
                return part.includes('encoding="application/x-tex"') && this.getAttribute("encoding") === "application/x-tex";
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


if __name__ == "__main__":
    unittest.main()
