"""Hardened pure-stdlib macOS Chrome DevTools Protocol (HTTP + RFC 6455 WS) client.

Adapted from vimday/agy-orbit (MIT License) with strict loopback WebSocket validation,
explicit 127.0.0.1 Chrome binding, user-only config loading, and safe macOS alerts.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .constants import (
    DEFAULT_CDP_PORT,
    DEFAULT_CONFIG,
    DEFAULT_CONFIG_PATH,
    DEFAULT_DATA_DIR,
    DEFAULT_PROFILE_DIR,
    GEMINI_APP_URL,
    THREAD_URL_RE,
)
from .security import ensure_private_dir

NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class CDPError(RuntimeError):
    """Raised when Chrome DevTools Protocol communication fails."""


def validate_loopback_ws_url(ws_url: str) -> Tuple[str, int, str]:
    """Validate that a CDP WebSocket URL is strictly ws:// on loopback without userinfo."""
    if any(ch in ws_url for ch in ("\r", "\n", "\x00")):
        raise CDPError("Refusing CDP WebSocket URL containing CR/LF/NUL")
    parsed = urllib.parse.urlparse(ws_url)
    if parsed.scheme != "ws":
        raise CDPError(f"Only ws:// local CDP endpoints are supported, got: {ws_url!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise CDPError(f"Refusing CDP WebSocket URL with userinfo: {ws_url!r}")
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_LOOPBACK_HOSTS:
        raise CDPError(f"Refusing non-loopback CDP WebSocket host {host!r} in {ws_url!r}")
    port = parsed.port or 80
    if not (1 <= port <= 65535):
        raise CDPError(f"Invalid CDP WebSocket port: {port}")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    if "\r" in path or "\n" in path:
        raise CDPError("Refusing CDP WebSocket path containing CR/LF")
    return host, port, path


def validate_gemini_url(url: str) -> str:
    """Allow only https://gemini.google.com/app or a valid /app/<thread_id> URL."""
    cleaned = url.strip()
    if cleaned == GEMINI_APP_URL or THREAD_URL_RE.match(cleaned):
        return cleaned
    raise CDPError(f"Refusing non-Gemini URL navigation: {url!r}")


def _first_env(*names: str) -> str:
    for name in names:
        val = os.environ.get(name, "").strip()
        if val:
            return val
    return ""


def load_user_config() -> Dict[str, Any]:
    """Load config from defaults < ~/.config/agy-gemini-handoff/config.json < AGY_GEMINI_* env.

    Intentionally NEVER reads untrusted workspace/repo config files for profile_dir,
    data_dir, or port so a cloned repository cannot hijack browser profiles or local ports.
    """
    cfg: Dict[str, Any] = dict(DEFAULT_CONFIG)
    cfg["profile_dir"] = str(DEFAULT_PROFILE_DIR)
    cfg["data_dir"] = str(DEFAULT_DATA_DIR)

    if DEFAULT_CONFIG_PATH.is_file():
        with contextlib.suppress(OSError, json.JSONDecodeError):
            user_data = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(user_data, dict):
                for key in (
                    "mode",
                    "model",
                    "thinking",
                    "timeout",
                    "port",
                    "focus_steal",
                    "notify_on_human_gate",
                    "profile_dir",
                    "data_dir",
                    "max_attach_bytes",
                    "max_inline_bytes",
                ):
                    if key in user_data and user_data[key] is not None:
                        cfg[key] = user_data[key]

    env_specs = [
        (("AGY_GEMINI_MODE", "LTS_GEMINI_MODE"), "mode", str),
        (("AGY_GEMINI_MODEL", "LTS_GEMINI_MODEL"), "model", str),
        (("AGY_GEMINI_THINKING", "LTS_GEMINI_THINKING"), "thinking", str),
        (("AGY_GEMINI_TIMEOUT", "LTS_GEMINI_TIMEOUT"), "timeout", float),
        (("AGY_GEMINI_PORT", "LTS_GEMINI_PORT"), "port", int),
        (("AGY_GEMINI_PROFILE_DIR", "LTS_GEMINI_PROFILE_DIR"), "profile_dir", str),
        (("AGY_GEMINI_DATA_DIR", "LTS_GEMINI_DATA_DIR"), "data_dir", str),
    ]
    for env_keys, cfg_key, cast in env_specs:
        val = _first_env(*env_keys)
        if val:
            with contextlib.suppress(ValueError):
                cfg[cfg_key] = cast(val)

    if _first_env("AGY_GEMINI_FOCUS_STEAL", "LTS_GEMINI_FOCUS_STEAL").lower() in ("1", "true", "yes"):
        cfg["focus_steal"] = True
    if _first_env("AGY_GEMINI_NO_NOTIFY", "LTS_GEMINI_NO_NOTIFY").lower() in ("1", "true", "yes"):
        cfg["notify_on_human_gate"] = False
    if _first_env("AGY_GEMINI_VERIFY_PROFILE", "LTS_GEMINI_VERIFY_PROFILE").lower() in ("0", "false", "no"):
        cfg["verify_cdp_profile"] = False

    cfg["port"] = int(cfg.get("port", DEFAULT_CDP_PORT))
    cfg["timeout"] = float(cfg.get("timeout", 900.0))
    cfg["profile_dir"] = str(Path(os.path.expanduser(str(cfg["profile_dir"]))).resolve())
    cfg["data_dir"] = str(Path(os.path.expanduser(str(cfg["data_dir"]))).resolve())
    return cfg


def notify_macos(title: str, message: str) -> None:
    """Send a best-effort macOS notification via osascript argv (injection-safe)."""
    if platform.system() != "Darwin":
        return
    osascript = shutil.which("osascript")
    if not osascript:
        return
    script = "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run"
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(
            [osascript, "-e", script, title[:80], message[:200]],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
            check=False,
        )


class WebSocketConnection:
    """Pure-stdlib RFC 6455 loopback WebSocket client bypassing all system proxies."""

    def __init__(self, ws_url: str, timeout: float = 30.0) -> None:
        host, port, path = validate_loopback_ws_url(ws_url)
        try:
            self._sock = socket.create_connection((host, port), timeout=timeout)
            self._buffer = bytearray()
            self._handshake(host, port, path)
        except CDPError:
            raise
        except OSError as exc:
            raise CDPError(f"Failed to connect to CDP WebSocket {ws_url}: {exc}") from exc

    def _handshake(self, host: str, port: int, path: str) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self._sock.sendall(request.encode("ascii"))

        header_bytes = b""
        while b"\r\n\r\n" not in header_bytes:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise CDPError("EOF during WebSocket HTTP upgrade handshake")
            header_bytes += chunk

        header_text, leftover = header_bytes.split(b"\r\n\r\n", 1)
        self._buffer = bytearray(leftover)
        status_line = header_text.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
        if "101" not in status_line:
            raise CDPError(f"WebSocket upgrade rejected: {status_line}")

        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept.lower() not in header_text.decode("latin1", errors="replace").lower():
            raise CDPError("Invalid Sec-WebSocket-Accept header from CDP server")

    def _read_exact(self, n: int) -> bytes:
        while len(self._buffer) < n:
            try:
                chunk = self._sock.recv(max(4096, n - len(self._buffer)))
            except socket.timeout:
                raise
            except OSError as exc:
                raise CDPError(f"WebSocket read failed: {exc}") from exc
            if not chunk:
                raise CDPError("WebSocket connection closed unexpectedly")
            self._buffer.extend(chunk)
        out = bytes(self._buffer[:n])
        del self._buffer[:n]
        return out

    def set_timeout(self, timeout: Optional[float]) -> None:
        self._sock.settimeout(timeout)

    def get_timeout(self) -> Optional[float]:
        return self._sock.gettimeout()

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask_key = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        try:
            self._sock.sendall(bytes(header) + masked)
        except OSError as exc:
            raise CDPError(f"WebSocket send failed: {exc}") from exc

    def _send_control(self, opcode: int, payload: bytes = b"") -> None:
        mask_key = os.urandom(4)
        header = bytearray([0x80 | (opcode & 0x0F), 0x80 | min(len(payload), 125)])
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload[:125]))
        try:
            self._sock.sendall(bytes(header) + masked)
        except OSError as exc:
            raise CDPError(f"WebSocket control frame send failed: {exc}") from exc

    def recv_text(self) -> str:
        fragments: List[bytes] = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8))
            mask_key = self._read_exact(4) if masked else b""
            payload = self._read_exact(length)
            if masked:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))

            if opcode == 0x8:
                raise CDPError("CDP WebSocket closed by browser")
            if opcode == 0x9:
                self._send_control(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x1, 0x0):
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8", errors="replace")

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._send_control(0x8)
        with contextlib.suppress(Exception):
            self._sock.close()


class CDPSession:
    """JSON-RPC session over a loopback Chrome DevTools WebSocket with event buffering."""

    def __init__(self, ws_url: str, timeout: float = 30.0) -> None:
        self._ws = WebSocketConnection(ws_url, timeout=timeout)
        self._next_id = 1
        self._events: List[Dict[str, Any]] = []

    def _push_event(self, data: Dict[str, Any]) -> None:
        self._events.append(data)
        if len(self._events) > 200:
            self._events = self._events[-200:]

    def call(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        message: Dict[str, Any] = {"id": req_id, "method": method}
        if params:
            message["params"] = params
        self._ws.send_text(json.dumps(message))

        while True:
            try:
                raw = self._ws.recv_text()
            except socket.timeout as exc:
                raise CDPError(f"CDP {method} timed out waiting for browser response") from exc
            data = json.loads(raw)
            if not isinstance(data, dict):
                continue
            if "method" in data and "id" not in data:
                self._push_event(data)
                continue
            if data.get("id") == req_id:
                if "error" in data:
                    raise CDPError(f"CDP {method} error: {data['error']}")
                result = data.get("result", {})
                return result if isinstance(result, dict) else {}

    def wait_for_event(self, method: str, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
        for idx, ev in enumerate(self._events):
            if ev.get("method") == method:
                self._events.pop(idx)
                params = ev.get("params", {})
                return params if isinstance(params, dict) else {}

        deadline = time.monotonic() + timeout
        orig_timeout = self._ws.get_timeout()
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._ws.set_timeout(min(remaining, 0.5))
                try:
                    raw = self._ws.recv_text()
                except socket.timeout:
                    continue
                data = json.loads(raw)
                if isinstance(data, dict) and "method" in data and "id" not in data:
                    if data.get("method") == method:
                        params = data.get("params", {})
                        return params if isinstance(params, dict) else {}
                    self._push_event(data)
        finally:
            self._ws.set_timeout(orig_timeout)

    def eval_js(self, expression: str) -> Any:
        res = self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": True,
            },
        )
        if "exceptionDetails" in res:
            details = res["exceptionDetails"]
            raise CDPError(f"JS evaluation exception: {details.get('text', details)}")
        result_obj = res.get("result", {})
        return result_obj.get("value") if isinstance(result_obj, dict) else None

    def set_focus_emulation(self, enabled: bool = True) -> None:
        with contextlib.suppress(CDPError):
            self.call("Emulation.setFocusEmulationEnabled", {"enabled": enabled})

    def close(self) -> None:
        self._ws.close()

    def __enter__(self) -> CDPSession:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def cdp_http_json(port: int, path: str, method: str = "GET", timeout: float = 5.0) -> Any:
    """Perform a direct loopback HTTP call to 127.0.0.1 bypassing all environment proxies."""
    url = f"http://127.0.0.1:{port}{path}"
    req = urllib.request.Request(url, method=method)
    try:
        with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return json.loads(body) if body.strip() else {}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        raise CDPError(f"Unable to reach Chrome CDP at {url}: {exc}") from exc


def find_chrome_binary() -> Optional[str]:
    """Locate Chrome/Chromium binary (macOS-first, with Linux fallback)."""
    env_bin = _first_env("AGY_GEMINI_CHROME_BIN", "LTS_GEMINI_CHROME_BIN")
    if env_bin and Path(env_bin).exists():
        return env_bin

    candidates: List[str] = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ]
    if platform.system() != "Darwin":
        for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
            found = shutil.which(name)
            if found:
                candidates.append(found)

    for path in candidates:
        if path and Path(path).exists():
            return path
    return None


def parse_user_data_dir_from_cmdline(cmdline: str) -> Optional[str]:
    """Extract --user-data-dir value from a Chrome process command line."""
    m = re.search(r'--user-data-dir=(?:"([^"]+)"|\'([^\']+)\'|(.+?)(?=\s+--|\s+https?://|\s*$))', cmdline)
    if not m:
        return None
    val = m.group(1) or m.group(2) or m.group(3) or ""
    cleaned = val.strip()
    return cleaned or None


def inspect_cdp_listener_profile(port: int) -> Tuple[Optional[str], Optional[str]]:
    """Return ``(cmdline, user_data_dir)`` for the local process listening on TCP ``port``."""
    pids: List[str] = []
    lsof_bin = shutil.which("lsof")
    if lsof_bin:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            proc = subprocess.run(
                [lsof_bin, "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-t"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            pids = [line.strip() for line in proc.stdout.splitlines() if line.strip().isdigit()]

    for pid in pids:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            ps_proc = subprocess.run(
                ["ps", "-p", pid, "-o", "command="],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            cmd = ps_proc.stdout.strip()
            if cmd:
                return cmd, parse_user_data_dir_from_cmdline(cmd)

    # Fallback: scan process table for --remote-debugging-port=<port>
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        ps_all = subprocess.run(
            ["ps", "-ax", "-o", "command="],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        needle = f"--remote-debugging-port={port}"
        for line in ps_all.stdout.splitlines():
            if needle in line:
                cmd = line.strip()
                return cmd, parse_user_data_dir_from_cmdline(cmd)
    return None, None


def verify_cdp_profile(port: int, expected_profile_dir: Path) -> None:
    """Verify the process listening on ``127.0.0.1:<port>`` is Chrome using ``expected_profile_dir``."""
    cmdline, found_dir = inspect_cdp_listener_profile(port)
    expected_real = os.path.realpath(str(expected_profile_dir.expanduser()))
    if not cmdline:
        raise CDPError(
            f"Could not verify which browser profile owns CDP port 127.0.0.1:{port}; "
            f"refusing to drive an unverified listener (expected profile '{expected_real}')."
        )
    if not found_dir:
        raise CDPError(
            f"Refusing to drive listener on 127.0.0.1:{port}: process has no --user-data-dir "
            f"(may be your daily browser or another service; expected '{expected_real}')."
        )
    found_real = os.path.realpath(os.path.expanduser(found_dir))
    if found_real != expected_real:
        raise CDPError(
            f"Refusing to drive Chrome on 127.0.0.1:{port}: running with profile '{found_real}', "
            f"expected isolated profile '{expected_real}'."
        )


def _macos_app_bundle_for_binary(chrome_bin: str) -> Optional[str]:
    """Return the enclosing `.app` bundle path if ``chrome_bin`` lives inside a macOS app bundle."""
    resolved = Path(chrome_bin).resolve()
    for parent in resolved.parents:
        if parent.suffix == ".app" and parent.is_dir():
            return str(parent)
    return None


def minimize_chrome_window(port: int, *, target_id: Optional[str] = None) -> bool:
    """Best-effort minimize the isolated Chrome window over CDP without raising it."""
    try:
        version_info = cdp_http_json(port, "/json/version", timeout=2.0)
        browser_ws = version_info.get("webSocketDebuggerUrl") if isinstance(version_info, dict) else None
        if not isinstance(browser_ws, str) or not browser_ws:
            return False
        tid = (target_id or "").strip()
        if not tid:
            raw_targets = cdp_http_json(port, "/json/list", timeout=2.0)
            pages = [
                t
                for t in (raw_targets if isinstance(raw_targets, list) else [])
                if isinstance(t, dict) and t.get("type") == "page"
            ]
            if not pages:
                return False
            tid = str(pages[0].get("id") or "").strip()
        if not tid:
            return False
        with CDPSession(browser_ws, timeout=5.0) as browser_cdp:
            win = browser_cdp.call("Browser.getWindowForTarget", {"targetId": tid})
            wid = win.get("windowId")
            if wid is None:
                return False
            browser_cdp.call(
                "Browser.setWindowBounds",
                {"windowId": wid, "bounds": {"windowState": "minimized"}},
            )
            return True
    except CDPError:
        return False


def ensure_isolated_chrome(
    port: int,
    profile_dir: Path,
    *,
    auto_launch: bool = True,
    verify_profile: bool = True,
    background: bool = True,
) -> Dict[str, Any]:
    """Verify isolated Chrome CDP is listening on 127.0.0.1:<port>, or launch it cleanly."""
    try:
        info = cdp_http_json(port, "/json/version", timeout=2.0)
        if verify_profile:
            verify_cdp_profile(port, profile_dir)
        return info if isinstance(info, dict) else {}
    except CDPError as exc:
        if "Refusing to drive" in str(exc) or "Could not verify" in str(exc):
            raise
        if not auto_launch:
            raise

    chrome_bin = find_chrome_binary()
    if not chrome_bin:
        raise CDPError(
            f"CDP port {port} is not listening and no Chrome/Chromium binary was found. "
            "Install Google Chrome or set AGY_GEMINI_CHROME_BIN."
        )

    ensure_private_dir(profile_dir)
    chrome_args = [
        "--remote-debugging-address=127.0.0.1",
        f"--remote-debugging-port={port}",
        f"--user-data-dir={profile_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        GEMINI_APP_URL,
    ]
    cmd = [chrome_bin, *chrome_args]
    if background and platform.system() == "Darwin":
        open_bin = shutil.which("open")
        app_bundle = _macos_app_bundle_for_binary(chrome_bin)
        if open_bin and app_bundle:
            cmd = [open_bin, "-g", "-n", "-a", app_bundle, "--args", *chrome_args]

    subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )

    deadline = time.monotonic() + 15.0
    last_err: Optional[Exception] = None
    while time.monotonic() < deadline:
        time.sleep(0.4)
        try:
            info = cdp_http_json(port, "/json/version", timeout=2.0)
            if background:
                minimize_chrome_window(port)
            return info if isinstance(info, dict) else {}
        except CDPError as exc:
            last_err = exc
    raise CDPError(f"Launched isolated Chrome, but CDP port {port} did not become ready: {last_err}")


def extract_thread_id(url: str) -> Optional[str]:
    match = THREAD_URL_RE.match(url.strip())
    return match.group(1) if match else None


def _find_target_in_list(port: int, target_id: str, *, wait_sec: float = 1.5) -> Optional[Dict[str, Any]]:
    deadline = time.monotonic() + wait_sec
    while True:
        targets = cdp_http_json(port, "/json/list", timeout=3.0)
        if isinstance(targets, list):
            for page in targets:
                if isinstance(page, dict) and page.get("id") == target_id:
                    return page
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.08)


def create_new_tab(
    port: int,
    url: str = GEMINI_APP_URL,
    *,
    background: bool = True,
) -> Dict[str, Any]:
    """Open a new Gemini tab, defaulting to background Target.createTarget so Chrome never steals focus."""
    safe_url = validate_gemini_url(url)

    # Prefer browser-level CDP Target.createTarget(background=True) because HTTP PUT /json/new
    # unconditionally creates a foreground tab and raises/un-minimizes Chrome on macOS.
    try:
        version_info = cdp_http_json(port, "/json/version", timeout=3.0)
        browser_ws = version_info.get("webSocketDebuggerUrl") if isinstance(version_info, dict) else None
        if isinstance(browser_ws, str) and browser_ws:
            with CDPSession(browser_ws, timeout=10.0) as browser_cdp:
                params: Dict[str, Any] = {"url": safe_url}
                if background:
                    params["background"] = True
                try:
                    res = browser_cdp.call("Target.createTarget", params)
                except CDPError:
                    if not background:
                        raise
                    res = browser_cdp.call("Target.createTarget", {"url": safe_url})
                target_id = str(res.get("targetId") or "")
            if target_id:
                found = _find_target_in_list(port, target_id)
                if found is not None:
                    return found
                raise CDPError(f"Created target {target_id!r} via browser CDP, but target was not found in /json/list")
    except CDPError as exc:
        if "was not found in /json/list" in str(exc):
            raise

    encoded = urllib.parse.quote(safe_url, safe=":/?&=#")
    created = cdp_http_json(port, f"/json/new?{encoded}", method="PUT")
    if isinstance(created, dict) and created.get("webSocketDebuggerUrl"):
        return created
    raise CDPError("Unable to open new Chrome tab via browser WebSocket Target.createTarget or /json/new")


def _is_generic_gemini_title(title: str) -> bool:
    return title.strip().lower() in ("", "google gemini", "gemini")


def _select_best_matching_tab(
    pages: List[Dict[str, Any]],
    saved_tid: str,
    saved_tab_id: Optional[str],
) -> Optional[Dict[str, Any]]:
    matching = [p for p in pages if extract_thread_id(str(p.get("url", ""))) == saved_tid]
    if not matching:
        return None
    if len(matching) == 1:
        return matching[0]

    def _rank(item: Tuple[int, Dict[str, Any]]) -> Tuple[int, int, int]:
        idx, page = item
        hydrated = 0 if not _is_generic_gemini_title(str(page.get("title") or "")) else 1
        same_id = 0 if (saved_tab_id and page.get("id") == saved_tab_id) else 1
        return (hydrated, same_id, idx)

    return min(enumerate(matching), key=_rank)[1]


def close_tab(port: int, tab_id: str) -> bool:
    clean_id = tab_id.strip()
    if not clean_id:
        return False
    url = f"http://127.0.0.1:{port}/json/close/{urllib.parse.quote(clean_id, safe='')}"
    req = urllib.request.Request(url, method="GET")
    try:
        with NO_PROXY_OPENER.open(req, timeout=3.0) as resp:
            if 200 <= int(getattr(resp, "status", 200)) < 300:
                return True
    except (urllib.error.URLError, TimeoutError, OSError):
        pass

    try:
        version_info = cdp_http_json(port, "/json/version", timeout=3.0)
        browser_ws = version_info.get("webSocketDebuggerUrl") if isinstance(version_info, dict) else None
        if isinstance(browser_ws, str) and browser_ws:
            with CDPSession(browser_ws, timeout=5.0) as browser_cdp:
                res = browser_cdp.call("Target.closeTarget", {"targetId": clean_id})
                return bool(res.get("success", True))
    except CDPError:
        return False
    return False


def prune_duplicate_zombie_tabs(
    port: int,
    thread_url: Optional[str],
    keep_tab_id: Optional[str],
) -> int:
    tid = extract_thread_id(thread_url or "")
    if not tid:
        return 0
    try:
        raw_targets = cdp_http_json(port, "/json/list", timeout=3.0)
    except CDPError:
        return 0
    if not isinstance(raw_targets, list):
        return 0
    matching = [
        t
        for t in raw_targets
        if isinstance(t, dict) and t.get("type") == "page" and extract_thread_id(str(t.get("url", ""))) == tid
    ]
    if len(matching) <= 1:
        return 0

    kept = next((p for p in matching if keep_tab_id and p.get("id") == keep_tab_id), None)
    if kept is None:
        kept = _select_best_matching_tab(matching, tid, keep_tab_id)
    if kept is None:
        return 0
    kept_id = str(kept.get("id") or "")

    closed = 0
    for page in matching:
        pid = str(page.get("id") or "")
        if not pid or pid == kept_id:
            continue
        if _is_generic_gemini_title(str(page.get("title") or "")) and close_tab(port, pid):
            closed += 1
    return closed


def find_bound_tab_ws_url(
    port: int,
    saved_tab_id: Optional[str],
    thread_url: Optional[str],
) -> Optional[str]:
    try:
        raw_targets = cdp_http_json(port, "/json/list", timeout=5.0)
    except CDPError:
        return None
    if not isinstance(raw_targets, list):
        return None
    pages = [t for t in raw_targets if isinstance(t, dict) and t.get("type") == "page"]
    saved_tid = extract_thread_id(thread_url or "")
    if saved_tid:
        best = _select_best_matching_tab(pages, saved_tid, saved_tab_id)
        if best and isinstance(best.get("webSocketDebuggerUrl"), str):
            return str(best["webSocketDebuggerUrl"])
    if saved_tab_id:
        for page in pages:
            if page.get("id") == saved_tab_id and isinstance(page.get("webSocketDebuggerUrl"), str):
                return str(page["webSocketDebuggerUrl"])
    return None


def open_or_reuse_tab(
    port: int,
    existing_record: Optional[Dict[str, Any]],
    *,
    force_new: bool = False,
    reuse_any_gemini: bool = False,
    background: bool = True,
) -> Tuple[Dict[str, Any], bool, Optional[str]]:
    """Return ``(target_dict, is_new_conversation, expected_thread_url)``."""
    raw_targets = cdp_http_json(port, "/json/list")
    pages = [t for t in raw_targets if isinstance(t, dict) and t.get("type") == "page"]

    def _spawn(target_url: str) -> Dict[str, Any]:
        tab = create_new_tab(port, target_url, background=background)
        if background and not pages:
            minimize_chrome_window(port, target_id=str(tab.get("id") or ""))
        return tab

    if not force_new and existing_record:
        saved_tab_id = existing_record.get("tab_id")
        saved_url = str(existing_record.get("thread_url") or "")
        saved_tid = extract_thread_id(saved_url)

        if saved_tid:
            best = _select_best_matching_tab(
                pages,
                saved_tid,
                str(saved_tab_id) if isinstance(saved_tab_id, str) else None,
            )
            if best is not None:
                return best, False, saved_url
            for page in pages:
                if page.get("id") == saved_tab_id and "gemini.google.com" in str(page.get("url", "")):
                    return page, False, saved_url
            return _spawn(saved_url), False, saved_url

    if not force_new and reuse_any_gemini:
        gemini_pages = [p for p in pages if "gemini.google.com" in str(p.get("url", ""))]
        if gemini_pages:
            gemini_pages.sort(
                key=lambda p: 0 if not _is_generic_gemini_title(str(p.get("title") or "")) else 1
            )
            return gemini_pages[0], False, None

    return _spawn(GEMINI_APP_URL), True, None
