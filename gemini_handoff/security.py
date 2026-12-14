"""Pre-flight security scanner, symlink-safe path containment, and private file I/O."""

from __future__ import annotations

import contextlib
import fnmatch
import os
import tempfile
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

from .constants import (
    DEFAULT_SENSITIVE_GLOBS,
    DEFAULT_SENSITIVE_PATH_FRAGMENTS,
    SECRET_PATTERNS,
)


class SecurityError(RuntimeError):
    """Raised when an outbound file or prompt violates security policy."""


def ensure_private_dir(path: Path) -> Path:
    """Create a directory and enforce owner-only 0700 POSIX permissions."""
    path.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o700)
    return path


def write_private_text(path: Path, content: str) -> Path:
    """Atomically write UTF-8 text with 0600 permissions inside a 0700 parent dir."""
    ensure_private_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_name, path)
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    finally:
        if os.path.exists(tmp_name):
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
    return path


def _normalize_for_match(path_str: str) -> str:
    return path_str.replace("\\", "/")


def is_sensitive_path(path: Path, extra_globs: Sequence[str] = ()) -> Optional[str]:
    """Return a human-readable reason if path or its realpath matches a blocked secret pattern."""
    globs = list(DEFAULT_SENSITIVE_GLOBS) + [g.strip() for g in extra_globs if g.strip()]
    candidates: List[Path] = [path]
    try:
        resolved = Path(os.path.realpath(path))
        if resolved != path:
            candidates.append(resolved)
    except OSError:
        pass

    for cand in candidates:
        norm = _normalize_for_match(str(cand))
        low_norm = norm.lower()
        base = cand.name
        low_base = base.lower()

        for frag in DEFAULT_SENSITIVE_PATH_FRAGMENTS:
            frag_low = frag.lower()
            if frag_low in low_norm or low_norm.endswith(frag_low.rstrip("/")):
                return f"Blocked sensitive path '{cand}' (matched fragment '{frag}')"

        for pat in globs:
            pat_low = pat.lower()
            if (
                fnmatch.fnmatch(low_base, pat_low)
                or fnmatch.fnmatch(low_norm, pat_low)
                or fnmatch.fnmatch(low_norm, f"*/{pat_low}")
            ):
                return f"Blocked sensitive file '{cand}' (matched pattern '{pat}')"
    return None


def check_workspace_containment(
    path: Path,
    allowed_roots: Optional[Sequence[Path]] = None,
) -> Path:
    """Resolve symlinks via realpath and verify containment inside allowed_roots if specified."""
    resolved = Path(os.path.realpath(path))
    if not allowed_roots:
        return resolved

    for root in allowed_roots:
        real_root = Path(os.path.realpath(root))
        try:
            resolved.relative_to(real_root)
            return resolved
        except ValueError:
            continue

    roots_str = ", ".join(str(Path(os.path.realpath(r))) for r in allowed_roots)
    raise SecurityError(
        f"Path '{path}' (resolved: '{resolved}') escapes allowed workspace roots: [{roots_str}]"
    )


def scan_text_for_secrets(text: str, *, redact: bool = False) -> Tuple[str, List[str]]:
    """Scan text for secrets/leases; optionally redact matches in place."""
    findings: List[str] = []
    updated = text
    for label, regex in SECRET_PATTERNS:
        matches = list(regex.finditer(updated))
        if matches:
            findings.append(f"Detected {label} ({len(matches)} match(es))")
            if redact:
                tag = label.upper().replace(" ", "_").replace("/", "_")
                updated = regex.sub(f"[REDACTED:{tag}]", updated)
    return updated, findings


def validate_outbound_file(
    raw_path: Path,
    *,
    allowed_roots: Optional[Sequence[Path]] = None,
    max_bytes: int = 15 * 1024 * 1024,
    scan_contents: bool = True,
    redact: bool = False,
    extra_globs: Sequence[str] = (),
) -> Tuple[Path, List[str]]:
    """Validate a file for outbound upload/inline: existence, realpath, containment, size, secrets.

    Returns ``(resolved_path, findings)``. Raises ``SecurityError`` on policy violation
    (or returns non-empty findings when ``scan_contents=True`` and ``redact=False`` so caller
    can block cleanly with EXIT_SECRET_BLOCKED).
    """
    reason = is_sensitive_path(raw_path, extra_globs=extra_globs)
    if reason:
        raise SecurityError(reason)

    resolved = check_workspace_containment(raw_path, allowed_roots=allowed_roots)

    reason_resolved = is_sensitive_path(resolved, extra_globs=extra_globs)
    if reason_resolved:
        raise SecurityError(reason_resolved)

    if not resolved.exists():
        raise SecurityError(f"File not found: '{raw_path}'")
    if not resolved.is_file():
        raise SecurityError(f"Not a regular file: '{raw_path}'")

    size = resolved.stat().st_size
    if size > max_bytes:
        raise SecurityError(
            f"File '{raw_path}' ({size} bytes) exceeds limit ({max_bytes} bytes)"
        )

    findings: List[str] = []
    if scan_contents:
        raw_bytes = resolved.read_bytes()
        # Only inspect text-like files for inline secret strings (skip binary PDFs/PNGs cleanly).
        if b"\x00" not in raw_bytes[:8192]:
            text = raw_bytes.decode("utf-8", errors="replace")
            _, text_findings = scan_text_for_secrets(text, redact=redact)
            for f in text_findings:
                findings.append(f"{raw_path.name}: {f}")
    return resolved, findings


def load_allowed_roots_from_env() -> List[Path]:
    """Parse colon-separated ``AGY_ALLOWED_ROOTS`` (or ``LTS_ALLOWED_ROOTS``) into resolved Paths."""
    raw = (os.environ.get("AGY_ALLOWED_ROOTS") or os.environ.get("LTS_ALLOWED_ROOTS") or "").strip()
    if not raw:
        return []
    roots: List[Path] = []
    for part in raw.split(":"):
        p = part.strip()
        if p:
            roots.append(Path(os.path.realpath(os.path.expanduser(p))))
    return roots


def scan_outbound_bundle(
    *,
    prompt: str,
    attach_paths: Iterable[Path] = (),
    allowed_roots: Optional[Sequence[Path]] = None,
    max_attach_bytes: int = 15 * 1024 * 1024,
    redact: bool = False,
) -> Tuple[str, List[Path], List[str]]:
    """Run full pre-flight security check across prompt text and all attached files.

    Raises ``SecurityError`` for hard path/containment/sensitive-filename violations.
    Returns ``(sanitized_prompt, validated_paths, secret_findings)``.
    When ``redact=False`` and ``secret_findings`` is non-empty, callers MUST abort with
    ``EXIT_SECRET_BLOCKED``.
    """
    sanitized_prompt, findings = scan_text_for_secrets(prompt, redact=redact)
    validated: List[Path] = []
    for raw_p in attach_paths:
        resolved, file_findings = validate_outbound_file(
            raw_p,
            allowed_roots=allowed_roots,
            max_bytes=max_attach_bytes,
            scan_contents=True,
            redact=False,  # Never silently mutate user files on disk; block binary/attached secrets!
        )
        findings.extend(file_findings)
        validated.append(resolved)
    return sanitized_prompt, validated, findings
