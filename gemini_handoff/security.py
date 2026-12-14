"""Pre-flight security scanner, fail-closed path containment, binary scanning, and private I/O."""

from __future__ import annotations

import contextlib
import fnmatch
import io
import os
import re
import tempfile
import zipfile
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

from .constants import (
    DEFAULT_SENSITIVE_GLOBS,
    DEFAULT_SENSITIVE_PATH_FRAGMENTS,
    SECRET_PATTERNS,
)

_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e\t\r\n]{12,}")


class SecurityError(RuntimeError):
    """Raised when an outbound file, prompt, or output path violates security policy."""


def ensure_private_dir(path: Path) -> Path:
    """Create a directory and enforce owner-only 0700 POSIX permissions."""
    path.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o700)
    return path


def write_private_text(path: Path, content: str) -> Path:
    """Atomically write UTF-8 text with 0600 permissions inside a 0700 parent dir.

    Refuses to write through an existing symlink.
    """
    if path.is_symlink():
        raise SecurityError(f"Refusing to write through symlink: '{path}'")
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
        expanded = path.expanduser()
        if expanded != path:
            candidates.append(expanded)
        resolved = Path(os.path.realpath(expanded))
        if resolved not in candidates:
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
    *,
    require_roots: bool = True,
) -> Path:
    """Resolve symlinks via realpath and verify containment inside allowed_roots.

    Fail-closed by default: when ``require_roots=True`` and ``allowed_roots`` is empty,
    raises ``SecurityError`` instead of allowing arbitrary filesystem access.
    """
    resolved = Path(os.path.realpath(path.expanduser()))
    if not allowed_roots:
        if require_roots:
            raise SecurityError(
                f"Refusing file access to '{path}': no allowed workspace root configured. "
                "Pass --allowed-root or set AGY_ALLOWED_ROOTS."
            )
        return resolved

    for root in allowed_roots:
        real_root = Path(os.path.realpath(root.expanduser()))
        try:
            resolved.relative_to(real_root)
            return resolved
        except ValueError:
            continue

    roots_str = ", ".join(str(Path(os.path.realpath(r.expanduser()))) for r in allowed_roots)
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


def scan_bytes_for_secrets(
    raw_bytes: bytes,
    label_prefix: str,
    *,
    max_zip_uncompressed: int = 32 * 1024 * 1024,
) -> List[str]:
    """Scan BOTH text and binary bytes (including ZIP entries) for embedded secrets."""
    findings: List[str] = []
    if b"\x00" not in raw_bytes[:8192]:
        text = raw_bytes.decode("utf-8", errors="replace")
        _, text_findings = scan_text_for_secrets(text, redact=False)
        findings.extend(f"{label_prefix}: {f}" for f in text_findings)
    else:
        # Binary file: extract printable ASCII/UTF-8 runs so packed tokens cannot hide behind NUL bytes.
        chunks = _PRINTABLE_ASCII_RE.findall(raw_bytes)
        if chunks:
            extracted = b"\n".join(chunks).decode("ascii", errors="ignore")
            _, bin_findings = scan_text_for_secrets(extracted, redact=False)
            findings.extend(f"{label_prefix} (binary): {f}" for f in bin_findings)

    # Also inspect ZIP archives (entry names + bounded uncompressed payload bytes)
    if raw_bytes[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                total_read = 0
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    member_reason = is_sensitive_path(Path(info.filename))
                    if member_reason:
                        findings.append(f"{label_prefix} zip member '{info.filename}': {member_reason}")
                        continue
                    if info.file_size <= 0 or total_read + info.file_size > max_zip_uncompressed:
                        continue
                    total_read += info.file_size
                    try:
                        member_bytes = zf.read(info)
                    except (OSError, RuntimeError, zipfile.BadZipFile):
                        continue
                    chunks = _PRINTABLE_ASCII_RE.findall(member_bytes)
                    if chunks:
                        extracted = b"\n".join(chunks).decode("ascii", errors="ignore")
                        _, mf = scan_text_for_secrets(extracted, redact=False)
                        findings.extend(f"{label_prefix}!{info.filename}: {f}" for f in mf)
        except (zipfile.BadZipFile, OSError):
            pass

    return findings


def validate_outbound_file(
    raw_path: Path,
    *,
    allowed_roots: Optional[Sequence[Path]] = None,
    require_roots: bool = True,
    max_bytes: int = 15 * 1024 * 1024,
    scan_contents: bool = True,
    extra_globs: Sequence[str] = (),
) -> Tuple[Path, List[str]]:
    """Validate a file for outbound upload/inline: sensitivity, realpath containment, size, secrets."""
    reason = is_sensitive_path(raw_path, extra_globs=extra_globs)
    if reason:
        raise SecurityError(reason)

    resolved = check_workspace_containment(
        raw_path,
        allowed_roots=allowed_roots,
        require_roots=require_roots,
    )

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
        findings.extend(scan_bytes_for_secrets(raw_bytes, raw_path.name))
    return resolved, findings


def validate_output_file(
    out_file: Path,
    allowed_roots: Optional[Sequence[Path]] = None,
    *,
    require_roots: bool = True,
) -> Path:
    """Validate an --out-file destination against symlinks, sensitive paths, and root escapes."""
    expanded = out_file.expanduser()
    if expanded.is_symlink():
        raise SecurityError(f"Refusing to write out_file through symlink: '{out_file}'")

    reason_raw = is_sensitive_path(expanded)
    if reason_raw:
        raise SecurityError(f"Refusing to write out_file: {reason_raw}")

    resolved_parent = check_workspace_containment(
        expanded.parent,
        allowed_roots=allowed_roots,
        require_roots=require_roots,
    )
    resolved_target = check_workspace_containment(
        expanded,
        allowed_roots=allowed_roots,
        require_roots=require_roots,
    )

    reason_resolved = is_sensitive_path(resolved_target)
    if reason_resolved:
        raise SecurityError(f"Refusing to write out_file: {reason_resolved}")

    # Double-check target name inside resolved parent (guards against non-existent leaf under symlinked dir)
    final_path = resolved_parent / expanded.name
    if final_path.is_symlink():
        raise SecurityError(f"Refusing to write out_file through symlink: '{final_path}'")
    reason_final = is_sensitive_path(final_path)
    if reason_final:
        raise SecurityError(f"Refusing to write out_file: {reason_final}")
    check_workspace_containment(final_path, allowed_roots=allowed_roots, require_roots=require_roots)
    return final_path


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
    require_roots: bool = True,
    max_attach_bytes: int = 15 * 1024 * 1024,
    redact: bool = False,
) -> Tuple[str, List[Path], List[str], List[str]]:
    """Run full pre-flight security check across prompt text and all attached files.

    Returns ``(sanitized_prompt, validated_paths, prompt_findings, attachment_findings)``.
    IMPORTANT: Attached files are NEVER mutated on disk, so non-empty ``attachment_findings``
    MUST ALWAYS block the send even when ``redact=True``.
    """
    sanitized_prompt, prompt_findings = scan_text_for_secrets(prompt, redact=redact)
    validated: List[Path] = []
    attachment_findings: List[str] = []
    for raw_p in attach_paths:
        resolved, file_findings = validate_outbound_file(
            raw_p,
            allowed_roots=allowed_roots,
            require_roots=require_roots,
            max_bytes=max_attach_bytes,
            scan_contents=True,
        )
        attachment_findings.extend(file_findings)
        validated.append(resolved)
    return sanitized_prompt, validated, prompt_findings, attachment_findings
