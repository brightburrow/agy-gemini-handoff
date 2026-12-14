"""Zero-dependency pure-stdlib macOS Gemini Web handoff library for Antigravity."""

from .cdp import CDPError, CDPSession, ensure_isolated_chrome, load_user_config
from .constants import (
    DEFAULT_CDP_PORT,
    DEFAULT_DATA_DIR,
    DEFAULT_PROFILE_DIR,
    EXIT_AUTH_OR_CAPTCHA,
    EXIT_ERROR,
    EXIT_NEEDS_APPROVAL,
    EXIT_OK,
    EXIT_QUOTA_LIMIT,
    EXIT_SECRET_BLOCKED,
    VALID_ROLES,
)
from .security import SecurityError, scan_outbound_bundle, scan_text_for_secrets

__all__ = [
    "CDPError",
    "CDPSession",
    "DEFAULT_CDP_PORT",
    "DEFAULT_DATA_DIR",
    "DEFAULT_PROFILE_DIR",
    "EXIT_AUTH_OR_CAPTCHA",
    "EXIT_ERROR",
    "EXIT_NEEDS_APPROVAL",
    "EXIT_OK",
    "EXIT_QUOTA_LIMIT",
    "EXIT_SECRET_BLOCKED",
    "SecurityError",
    "VALID_ROLES",
    "ensure_isolated_chrome",
    "load_user_config",
    "scan_outbound_bundle",
    "scan_text_for_secrets",
]
