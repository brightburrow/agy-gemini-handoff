"""Constants, exit codes, security patterns, and Gemini Web selectors for agy-gemini-handoff.

CDP transport and DOM selector primitives are adapted from vimday/agy-orbit (MIT License)
and hardened for macOS-only Antigravity agent workflows.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Pattern, Tuple

# Structured exit codes so Antigravity / calling agents can branch cleanly.
EXIT_OK = 0
EXIT_ERROR = 2
EXIT_AUTH_OR_CAPTCHA = 10   # Sign-in required or CAPTCHA/bot challenge (human needed)
EXIT_NEEDS_APPROVAL = 11    # Gemini Task confirmation card appeared (never auto-clicked)
EXIT_QUOTA_LIMIT = 12       # Gemini Web usage/rate limit hit (fallback cleanly)
EXIT_SECRET_BLOCKED = 15    # Pre-flight secret/lease/path-containment scanner blocked send

DEFAULT_CDP_PORT = 9223
DEFAULT_PROFILE_DIR = Path.home() / ".gemini-handoff-chrome"
DEFAULT_DATA_DIR = Path.home() / ".local" / "share" / "agy-gemini-handoff"
DEFAULT_CONFIG_PATH = Path.home() / ".config" / "agy-gemini-handoff" / "config.json"

GEMINI_APP_URL = "https://gemini.google.com/app"
THREAD_URL_RE: Pattern[str] = re.compile(
    r"^https://gemini\.google\.com/app/([a-zA-Z0-9_-]{8,})(?:[/?#].*)?$"
)

VALID_MODES: Tuple[str, ...] = ("task", "chat")

# General-purpose + research/proof presets.
VALID_ROLES: Tuple[str, ...] = (
    "custom",
    "research",
    "strategy",
    "code_review",
    "redteam",
    "dead_end_escape",
    "scout",
    "formalize_draft",
    "redteam_certified",
    "redteam_lean",
)

# Roles that default to a brand-new independent Gemini tab so the reviewer
# never shares reasoning context with the author/strategy conversation.
INDEPENDENT_ROLES: Tuple[str, ...] = (
    "code_review",
    "redteam",
    "redteam_certified",
    "redteam_lean",
)

DEFAULT_CONFIG: Dict[str, Any] = {
    "mode": "task",
    "model": "Neon",
    "thinking": "high",
    "timeout": 900.0,
    "port": DEFAULT_CDP_PORT,
    "focus_steal": False,
    "notify_on_human_gate": True,
    "verify_cdp_profile": True,
    "max_attach_bytes": 15 * 1024 * 1024,   # 15 MiB per attachment
    "max_inline_bytes": 45 * 1024,          # 45 KiB inline threshold (larger files auto-attach)
}

ROLE_DEFAULT_MODELS: Dict[str, str] = {role: "Neon" for role in VALID_ROLES if role != "custom"}

TASK_SANDBOX_HYGIENE_RULE = (
    "Sandbox hygiene: in Task mode, prefer read-only checks or work inside a fresh "
    "subdirectory; never run destructive `rm -rf`/`mv` commands that trigger browser confirmation popups."
)

STOP_BUTTON_KEYWORDS: Tuple[str, ...] = (
    "stop",
    "stop generating",
    "stop response",
    "停止",
    "中止",
    "回答を停止",
)

INLINE_APPROVAL_PHRASES: Tuple[str, ...] = (
    "this action has been flagged as potentially unsafe",
    "flagged as potentially unsafe",
    "are you sure you want to continue",
    "confirm and continue",
)

EXACT_APPROVAL_KEYWORDS: Tuple[str, ...] = (
    "Allow",
    "Confirm",
    "Continue",
)

FAILED_UPLOAD_KEYWORDS: Tuple[str, ...] = (
    "failed upload",
    "remove failed",
    "couldn't upload",
    "could not upload",
    "unable to upload",
    "upload failed",
    "upload error",
    "file type not supported",
)

CAPTCHA_PHRASES: Tuple[str, ...] = (
    "unusual traffic",
    "verify it's you",
    "verify that it's you",
    "i'm not a robot",
    "not a robot",
    "security check",
    "complete the captcha",
    "confirm you're human",
    "confirm you are human",
)

QUOTA_LIMIT_PHRASES: Tuple[str, ...] = (
    "reached your usage limit",
    "you've reached your limit",
    "you have reached your limit",
    "limit resets",
    "too many requests",
    "temporarily reached your limit",
    "quota exceeded",
)

THINKING_LEVEL_ALIASES: Dict[str, List[str]] = {
    "off": ["Off", "Instant", "Fast"],
    "low": ["Low", "Fast", "Minimal"],
    "medium": ["Medium", "Balanced"],
    "high": ["High", "Thinking", "Pro"],
    "deep": ["Deep Think", "Deep", "High", "Thinking"],
}

# Sensitive filename globs blocked before any file read/upload/write.
DEFAULT_SENSITIVE_GLOBS: List[str] = [
    ".env",
    ".env.*",
    "key",
    "*.key",
    "*_key",
    "*_key.*",
    "privkey*",
    "privatekey*",
    "*.pem",
    "*.p8",
    "*.p12",
    "*.pfx",
    "*.der",
    "*.crt",
    "*.secret",
    "*.keystore",
    "*.jks",
    "*.kdbx",
    "*id_rsa*",
    "*id_ed25519*",
    "*id_ecdsa*",
    "*id_dsa*",
    "*oauth*",
    "*creds*",
    "*credential*",
    "*secrets.json",
    "*secrets.yaml",
    "*secrets.yml",
    "*secrets.toml",
    "*secret*.json",
    "*secret*.yaml",
    "*secret*.yml",
    "*secret*.toml",
    "secret.key",
    "*.token",
    "*token*.json",
    "hub.token",
    "hub.json",
    "hosts.yml",
    "hosts.yaml",
    "account.json",
    "accounts.json",
    "auth.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".zsh_history",
    ".bash_history",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".login",
    ".cshrc",
    ".tcshrc",
]

# Sensitive directory/path fragments checked against normalized input and realpath.
# Note: ~/.gemini/antigravity/scratch/ is intentionally NOT blocked so scratch workspaces work,
# while ~/.gemini credential/config/daemon/conversation paths ARE blocked.
DEFAULT_SENSITIVE_PATH_FRAGMENTS: Tuple[str, ...] = (
    "/.ssh/",
    "/.aws/",
    "/.kube/",
    "/.gnupg/",
    "/.docker/",
    "/.opengoat/",
    "/.pnp/",
    "/.config/gh/",
    "/.config/gcloud/",
    "/.config/fish/",
    "/.config/agy-gemini-handoff/",
    "/.local/share/agy-gemini-handoff/",
    "/.claude/",
    "/.codex/",
    "/.cursor/",
    "/.gemini/oauth_creds",
    "/.gemini/google_accounts",
    "/.gemini/settings.json",
    "/.gemini/config/",
    "/.gemini/antigravity/daemon/",
    "/.gemini/antigravity/conversations/",
    "/.gemini/antigravity/antigravity_state",
    "/.gemini/antigravity/mcp/",
    "/.gemini/antigravity/plugin_data/",
    "/.gemini-handoff-chrome/",
    "/.gemini-lts-chrome/",
    "/.oma/leases/",
    "/.oma/env.sh",
    "/.oma/me",
    "/Library/Keychains/",
    "/Library/Application Support/Google/Chrome/",
    "/keys/",
    "/.git/",
)

# Inline secret & lease patterns scanned on every outbound prompt and text attachment.
SECRET_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    ("PEM Private Key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA |ENCRYPTED )?PRIVATE KEY-----")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("OpenAI / Standard Secret Key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{24,}\b")),
    ("Anthropic API Key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{24,}\b")),
    ("Hugging Face Token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("GitHub Token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{20,}\b")),
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    (
        "Database URI With Credentials",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]+:[^@\s/]+@"),
    ),
    (
        "Full Desk Lease Token",
        re.compile(r"(?i)\b(?:OMA_LEASE|lease[_-]?token)\s*[:=]\s*['\"]?[0-9a-f]{16,}['\"]?"),
    ),
    (
        "Generic Secret Assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?secret|secret[_-]?key|private[_-]?key|access[_-]?token|auth[_-]?token|mnemonic)"
            r"\s*[:=]\s*['\"]?[A-Za-z0-9+/=_\-]{20,}['\"]?"
        ),
    ),
]

DEFAULT_SELECTORS: Dict[str, Any] = {
    "composer": [
        'rich-textarea div.ql-editor[contenteditable="true"]',
        'div.ql-editor.textarea[contenteditable="true"]',
        'div[role="textbox"][contenteditable="true"]',
        'div[contenteditable="true"][aria-label*="prompt" i]',
        'div[contenteditable="true"]',
    ],
    "send_button": [
        "button.send-button",
        'button[data-testid="send-button"]',
        '[data-test-id="send-button-container"] button',
        "gem-icon-button.send-button button",
        'button[aria-label*="Send" i]',
    ],
    "stop_button": [
        'button[aria-label*="Stop" i]',
        'button[data-testid="stop-button"]',
    ],
    "progress_indicators": [
        "mat-progress-bar",
        "mat-spinner",
        '[role="progressbar"]',
        ".thinking-progress",
        '[data-test-id*="progress" i]',
    ],
    "response_containers": [
        "model-response message-content",
        "model-response .model-response-text",
        '[data-message-author-role="model"] message-content',
        '[data-message-author-role="model"]',
        "model-response",
        "message-content",
    ],
    "deep_research_panels": [
        "deep-research-immersive-panel",
        "extended-response-panel",
        ".deep-research-panel",
        '[data-test-id*="deep-research-panel" i]',
    ],
    "thought_containers": [
        "model-thoughts",
        ".thought-container",
        ".thoughts-container",
        ".thoughts-content",
        '[data-test-id*="thought" i]',
        ".thoughts-wrapper",
    ],
    "upload_menu_triggers": [
        'button[aria-label*="Upload" i]',
        'button[aria-label*="Add files" i]',
        'button[aria-label*="Add" i]',
    ],
    "upload_menu_items": [
        "Upload files",
        "Upload file",
    ],
    "model_selector": [
        '[data-test-id="bard-mode-menu-button"]',
        'button[data-test-id*="model" i]',
        "button.logo-pill-btn",
        'button[aria-label*="model" i]',
    ],
    "model_menu_items": [
        "gem-menu-item[role='menuitemradio']",
        "gem-menu-item[role='menuitem']",
        'button[role="menuitem"]',
        'button[role="menuitemradio"]',
        '[role="menuitem"]',
        '[role="menuitemradio"]',
        '[role="option"]',
        ".mat-mdc-menu-item",
        ".cdk-overlay-pane button",
    ],
    "thinking_selector": [
        'button[data-test-id*="thinking" i]',
        'button[data-test-id*="reasoning" i]',
        'button[aria-label*="thinking" i]',
        'button[aria-label*="reasoning" i]',
    ],
    "thinking_submenu_keywords": [
        "Thinking level",
        "Thinking effort",
        "Reasoning level",
    ],
    "thinking_menu_items": [
        "gem-menu-item[role='menuitemradio']",
        "gem-menu-item[role='menuitem']",
        'button[role="menuitem"]',
        'button[role="menuitemradio"]',
        '[role="menuitem"]',
        '[role="menuitemradio"]',
        '[role="option"]',
        ".mat-mdc-menu-item",
        ".cdk-overlay-pane button",
    ],
    "tool_pill_selectors": [
        'button[aria-label*="Deep Research" i]',
        'button[aria-label*="Deep Think" i]',
        'button[data-test-id*="toolbox" i]',
        "toolbox-drawer button",
        "input-area-v2 button",
    ],
    "task_toggle_keywords": ["Task", "Tasks"],
    "chat_toggle_keywords": ["Chat"],
    "approval_keywords": [
        "Allow once",
        "Always allow",
        "Approve",
        "Confirm and continue",
        "Take over browser",
    ],
    "error_banners": [
        "Something went wrong",
        "reached your usage limit",
        "You've reached your limit",
        "You have reached your limit",
        "try again later",
        "quota exceeded",
    ],
}
