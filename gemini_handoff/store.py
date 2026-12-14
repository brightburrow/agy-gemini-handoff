"""Crash-safe POSIX flock JSON session store with 0700/0600 permissions."""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, Optional, TypeVar

from .security import ensure_private_dir

_T = TypeVar("_T")


class LockedJsonStore:
    """Crash-safe atomic JSON dictionary store with POSIX flock serialization and 0600 perms."""

    def __init__(self, path: Path) -> None:
        self.path = path
        ensure_private_dir(self.path.parent)
        self._lock_path = self.path.with_suffix(self.path.suffix + ".lock")

    def _with_lock(self, fn: Callable[[], _T]) -> _T:
        ensure_private_dir(self.path.parent)
        fd = os.open(str(self._lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                return fn()
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _read_unlocked(self) -> Dict[str, Any]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _write_unlocked(self, data: Dict[str, Any]) -> None:
        fd, tmp_name = tempfile.mkstemp(dir=str(self.path.parent), prefix=f".{self.path.stem}_")
        try:
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
                json.dump(data, tmp_file, indent=2, ensure_ascii=False, sort_keys=True)
                tmp_file.write("\n")
            os.replace(tmp_name, self.path)
            with contextlib.suppress(OSError):
                os.chmod(self.path, 0o600)
        finally:
            if os.path.exists(tmp_name):
                with contextlib.suppress(OSError):
                    os.unlink(tmp_name)

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        def _op() -> Optional[Dict[str, Any]]:
            val = self._read_unlocked().get(key)
            return dict(val) if isinstance(val, dict) else None

        return self._with_lock(_op)

    def upsert(self, key: str, record: Dict[str, Any]) -> Dict[str, Any]:
        def _op() -> Dict[str, Any]:
            all_data = self._read_unlocked()
            existing = all_data.get(key)
            base = existing if isinstance(existing, dict) else {}
            merged = {
                **base,
                **record,
                "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            }
            all_data[key] = merged
            self._write_unlocked(all_data)
            return merged

        return self._with_lock(_op)

    def delete(self, key: str) -> bool:
        def _op() -> bool:
            all_data = self._read_unlocked()
            if key in all_data:
                del all_data[key]
                self._write_unlocked(all_data)
                return True
            return False

        return self._with_lock(_op)

    def list_all(self) -> Dict[str, Any]:
        return self._with_lock(self._read_unlocked)


def resolve_session_key(
    *,
    explicit_session: Optional[str] = None,
    task_id: Optional[str] = None,
    role: Optional[str] = None,
) -> str:
    """Resolve a deterministic 1-to-1 session key for tab isolation."""
    if explicit_session and explicit_session.strip():
        return explicit_session.strip()
    if task_id:
        role_part = (role or "general").strip()
        return f"handoff:{task_id.strip()}:{role_part}"
    env_conv = (
        os.environ.get("ANTIGRAVITY_CONVERSATION_ID")
        or os.environ.get("AGY_GEMINI_SESSION")
        or os.environ.get("LTS_GEMINI_SESSION")
    )
    if env_conv:
        return f"conv:{env_conv.strip()}"
    return "handoff:default"


def safe_slug(session_key: str) -> str:
    """Convert a session key into a filesystem-safe slug."""
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", session_key).strip("_")[:80] or "default"


class SessionExecutionLock:
    """Per-session-key POSIX flock preventing concurrent CLI/MCP calls from racing on one tab."""

    def __init__(self, locks_dir: Path, session_key: str) -> None:
        ensure_private_dir(locks_dir)
        self._lock_path = locks_dir / f"{safe_slug(session_key)}.lock"
        self._fd: Optional[int] = None

    def __enter__(self) -> SessionExecutionLock:
        fd = os.open(str(self._lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except Exception:
            os.close(fd)
            raise
        self._fd = fd
        return self

    def __exit__(self, *_: Any) -> None:
        if self._fd is not None:
            try:
                with contextlib.suppress(OSError):
                    fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None
