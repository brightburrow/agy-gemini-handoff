"""Gemini Web DOM inspection, KaTeX/Deep-Research extraction, upload, submission, and polling.

Adapted from vimday/agy-orbit (MIT License) with enhanced KaTeX/data-math & Deep Research
Markdown extraction, fail-fast CAPTCHA/login/quota detection, and non-disruptive background
execution (zero focus theft by default).
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import json
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .cdp import CDPError, CDPSession, extract_thread_id, validate_gemini_url
from .constants import (
    CAPTCHA_PHRASES,
    DEFAULT_SELECTORS,
    EXACT_APPROVAL_KEYWORDS,
    FAILED_UPLOAD_KEYWORDS,
    GEMINI_APP_URL,
    INLINE_APPROVAL_PHRASES,
    QUOTA_LIMIT_PHRASES,
    STOP_BUTTON_KEYWORDS,
    THINKING_LEVEL_ALIASES,
)


class HumanGateError(RuntimeError):
    """Raised when human intervention is required (sign-in, CAPTCHA, quota, approval)."""

    def __init__(self, kind: str, message: str, *, partial_reply: str = "", href: str = "") -> None:
        super().__init__(message)
        self.kind = kind  # "auth", "captcha", "quota", "approval"
        self.partial_reply = partial_reply
        self.href = href


@dataclass
class PollResult:
    reply: str
    href: str
    deep_research: str = ""
    approval_prompt: Optional[str] = None
    error_banner: Optional[str] = None
    quota_banner: Optional[str] = None
    captcha_detected: Optional[str] = None
    signed_out: bool = False


def build_dom_markdown_extractor_js() -> str:
    """Return reusable JS function `extractCleanMarkdown(root)` preserving KaTeX, code, and tables."""
    return r"""
      const extractLatex = (el) => {
        const dm = el.getAttribute && el.getAttribute("data-math");
        if (dm && dm.trim()) return dm.trim();
        const ann = el.querySelector && el.querySelector('annotation[encoding="application/x-tex"], annotation');
        if (ann && ann.textContent && ann.textContent.trim()) return ann.textContent.trim();
        return "";
      };

      const extractCodeBlock = (node) => {
        let lang = "";
        const header = node.querySelector && node.querySelector(
          '.code-block-decoration span, .code-block-header span, [data-test-id="code-language"]'
        );
        if (header && header.textContent) {
          lang = header.textContent.trim().toLowerCase().replace(/[^a-z0-9_+#.-]/g, "");
        }
        const codeEl = (node.querySelector && node.querySelector('pre > code, [data-test-id="code-content"], code, pre')) || node;
        if (!lang && codeEl && codeEl.className) {
          const m = String(codeEl.className).match(/language-([a-zA-Z0-9_+#.-]+)/);
          if (m) lang = m[1].toLowerCase();
        }
        const codeText = (codeEl.textContent || "").replace(/^\n+|\n+$/g, "");
        const fence = codeText.includes("```") ? "~~~~" : "```";
        return "\n\n" + fence + lang + "\n" + codeText + "\n" + fence + "\n\n";
      };

      const extractCleanMarkdown = (root) => {
        const out = [];
        const walk = (node, listDepth = 0) => {
          if (!node || isInsideExcluded(node, root)) return;
          if (node.nodeType === 3) {
            out.push(node.nodeValue || "");
            return;
          }
          if (node.nodeType !== 1) return;

          const tag = node.tagName.toLowerCase();
          if (tag === "button" || tag === "svg" || tag === "style" || tag === "script" || tag === "mat-icon") {
            return;
          }

          // Block math: .math-block / .math-display / .katex-display / <math-block>
          if (
            tag === "math-block" ||
            (node.matches && node.matches(".math-block, .math-display, .katex-display"))
          ) {
            const tex = extractLatex(node);
            if (tex) {
              out.push("\n\n$$\n" + tex + "\n$$\n\n");
              return;
            }
          }

          // Inline or display math: .math-inline / ms-katex / .katex
          if (
            tag === "math-inline" ||
            tag === "ms-katex" ||
            (node.matches && node.matches(".math-inline, ms-katex, .katex"))
          ) {
            const tex = extractLatex(node);
            if (tex) {
              const isBlock = Boolean(
                (node.classList && node.classList.contains("katex-display")) ||
                (node.querySelector && node.querySelector('math[display="block"]')) ||
                (node.closest && node.closest("math-block, .math-block, .math-display, .katex-display"))
              );
              out.push(isBlock ? ("\n\n$$\n" + tex + "\n$$\n\n") : ("$" + tex + "$"));
              return;
            }
          }

          // Skip duplicate visual layer when MathML exists
          if (node.classList && node.classList.contains("katex-html")) {
            const pNode = node.parentNode;
            if (pNode && pNode.querySelector && pNode.querySelector(".katex-mathml")) return;
          }

          // Code blocks (handle both Angular <code-block> and bare <pre>)
          if (tag === "code-block" || (tag === "pre" && !(node.closest && node.closest("code-block")))) {
            out.push(extractCodeBlock(node));
            return;
          }
          if (tag === "code" && !(node.closest && node.closest("pre, code-block"))) {
            out.push("`" + (node.textContent || "") + "`");
            return;
          }

          if (tag === "br") {
            out.push("\n");
            return;
          }
          if (tag === "hr") {
            out.push("\n\n---\n\n");
            return;
          }
          if (/^h[1-6]$/.test(tag)) {
            const level = parseInt(tag[1], 10);
            out.push("\n\n" + "#".repeat(level) + " ");
            for (const c of node.childNodes) walk(c, listDepth);
            out.push("\n\n");
            return;
          }
          if (tag === "strong" || tag === "b") {
            const start = out.length;
            for (const c of node.childNodes) walk(c, listDepth);
            const inner = out.splice(start).join("").trim();
            if (inner) out.push("**" + inner + "**");
            return;
          }
          if (tag === "em" || tag === "i") {
            const start = out.length;
            for (const c of node.childNodes) walk(c, listDepth);
            const inner = out.splice(start).join("").trim();
            if (inner) out.push("*" + inner + "*");
            return;
          }
          if (tag === "a") {
            const href = (node.getAttribute && node.getAttribute("href")) || "";
            const start = out.length;
            for (const c of node.childNodes) walk(c, listDepth);
            const label = out.splice(start).join("").trim() || href;
            out.push(href ? ("[" + label + "](" + href + ")") : label);
            return;
          }
          if (tag === "blockquote") {
            const start = out.length;
            for (const c of node.childNodes) walk(c, listDepth);
            const inner = out.splice(start).join("").trim();
            if (inner) {
              out.push("\n\n" + inner.split("\n").map(l => "> " + l).join("\n") + "\n\n");
            }
            return;
          }
          if (tag === "ul" || tag === "ol") {
            let idx = 1;
            out.push("\n");
            for (const child of node.children) {
              if (child.tagName && child.tagName.toLowerCase() === "li") {
                const indent = "  ".repeat(listDepth);
                const bullet = tag === "ol" ? (String(idx++) + ". ") : "- ";
                const start = out.length;
                for (const c of child.childNodes) walk(c, listDepth + 1);
                const body = out.splice(start).join("").trim().replace(/\n\n+/g, "\n" + indent + "  ");
                out.push(indent + bullet + body + "\n");
              }
            }
            out.push("\n");
            return;
          }
          if (tag === "table") {
            const rows = Array.from(node.querySelectorAll("tr"));
            const grid = [];
            for (const tr of rows) {
              const cells = Array.from(tr.querySelectorAll("th, td")).map(cell => {
                const start = out.length;
                for (const c of cell.childNodes) walk(c, listDepth);
                return out.splice(start).join("").replace(/\s+/g, " ").replace(/\|/g, "\\|").trim();
              });
              if (cells.length > 0) grid.push(cells);
            }
            if (grid.length > 0) {
              const colCount = Math.max(...grid.map(r => r.length));
              const pad = (r) => Array.from({ length: colCount }, (_, i) => r[i] || "");
              const header = pad(grid[0]);
              const lines = [
                "| " + header.join(" | ") + " |",
                "| " + header.map(() => "---").join(" | ") + " |",
                ...grid.slice(1).map(r => "| " + pad(r).join(" | ") + " |"),
              ];
              out.push("\n\n" + lines.join("\n") + "\n\n");
            }
            return;
          }

          const blockTags = new Set(["p", "div", "section", "article", "tr"]);
          const skipLeadingNewline = tag === "p" && node.parentNode && node.parentNode.tagName &&
            node.parentNode.tagName.toLowerCase() === "li";
          if (blockTags.has(tag) && !skipLeadingNewline) out.push("\n");
          for (const c of node.childNodes) walk(c, listDepth);
          if (blockTags.has(tag)) out.push("\n");
        };
        walk(root, 0);
        const joined = out.join("").replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
        return joined || (root.innerText || "").trim();
      };
    """


def inspect_page_state(cdp: CDPSession, selectors: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Inspect Gemini Web DOM for Markdown/KaTeX replies, Deep Research, auth, CAPTCHA, and status."""
    cfg = selectors or DEFAULT_SELECTORS
    extractor_js = build_dom_markdown_extractor_js()
    js = f"""
    (() => {{
      const cfg = {json.dumps(cfg)};
      const isVisible = (el) => {{
        if (!el || !el.getBoundingClientRect) return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      }};
      const pickVisible = (sels, excludeContainerSel = "") => {{
        for (const sel of (sels || [])) {{
          for (const n of document.querySelectorAll(sel)) {{
            if (excludeContainerSel && n.closest(excludeContainerSel)) continue;
            if (isVisible(n)) return n;
          }}
        }}
        return null;
      }};
      const isInsideExcluded = (node, root) => {{
        let cur = node;
        while (cur && cur !== root) {{
          if (cur.nodeType === 1) {{
            for (const tSel of (cfg.thought_containers || [])) {{
              if (cur.matches && cur.matches(tSel)) return true;
            }}
            const tag = cur.tagName.toLowerCase();
            if (tag === "button" || tag === "svg" || tag === "style" || tag === "script" || tag === "mat-icon") return true;
            const cls = (cur.className || "").toString().toLowerCase();
            if (cls.includes("code-block-decoration") || cls.includes("copy-button") || cls.includes("response-footer")) return true;
            if (cur.matches && cur.matches("message-actions, .action-buttons")) return true;
          }}
          cur = cur.parentNode;
        }}
        return false;
      }};
      {extractor_js}

      const href = location.href;
      const bodyText = document.body ? (document.body.innerText || "") : "";
      const headText = bodyText.slice(0, 2000);
      const tailText = bodyText.slice(-2500);
      const lowHead = headText.toLowerCase();
      const lowTail = tailText.toLowerCase();

      const hasSignInBtn = Array.from(
        document.querySelectorAll("button, a[role='button'], a[href*='ServiceLogin']")
      ).some(el => {{
        if (!isVisible(el)) return false;
        const txt = (el.innerText || "").trim();
        return /^(Sign in)$/i.test(txt);
      }});
      const signedOut = href.includes("accounts.google.com") ||
        hasSignInBtn ||
        /sign in to continue/i.test(headText);

      // Fail-fast CAPTCHA / anti-bot gate detection (never bypass!)
      let captchaDetected = null;
      const captchaFrame = document.querySelector(
        'iframe[src*="recaptcha" i], iframe[src*="challenge" i], #captcha-form, .g-recaptcha'
      );
      if (captchaFrame && isVisible(captchaFrame)) {{
        captchaDetected = "visible_captcha_element";
      }} else {{
        const captchaPhrases = {json.dumps(list(CAPTCHA_PHRASES))};
        for (const p of captchaPhrases) {{
          if (lowHead.includes(p.toLowerCase())) {{
            captchaDetected = p;
            break;
          }}
        }}
      }}

      const composer = pickVisible(cfg.composer);
      const stopBtn = pickVisible(cfg.stop_button, 'bard-sidenav, side-navigation-content, [role="navigation"], nav, aside');
      const progressNode = pickVisible(
        cfg.progress_indicators,
        'input-area-v2, .input-area-container, .attachment-preview-wrapper, bard-sidenav, side-navigation-content, [role="navigation"], nav, aside'
      );

      let activeModel = "";
      for (const sel of (cfg.model_selector || [])) {{
        for (const el of document.querySelectorAll(sel)) {{
          if (!isVisible(el)) continue;
          const txt = (el.innerText || el.getAttribute("aria-label") || "").trim().replace(/\\s+/g, " ");
          if (txt && txt.length <= 60) {{
            activeModel = txt;
            break;
          }}
        }}
        if (activeModel) break;
      }}

      const modelResponses = Array.from(document.querySelectorAll('model-response, [data-message-author-role="model"]'));
      const lastMR = modelResponses.length ? modelResponses[modelResponses.length - 1] : null;
      const lastResponseHasActions = Boolean(
        lastMR &&
        Array.from(
          lastMR.querySelectorAll('copy-button, button[aria-label*="Copy" i]')
        ).some(isVisible)
      );
      const lastResponseHasSpinner = Boolean(
        lastMR &&
        Array.from(
          lastMR.querySelectorAll('mat-progress-bar, mat-spinner, [role="progressbar"], .thinking-progress')
        ).some(isVisible)
      );

      let responses = [];
      for (const sel of (cfg.response_containers || [])) {{
        const found = Array.from(document.querySelectorAll(sel))
          .filter(el => !el.closest('user-query, [data-message-author-role="user"]'))
          .map(el => extractCleanMarkdown(el))
          .filter(Boolean);
        if (found.length > 0) {{
          responses = found;
          break;
        }}
      }}

      let deepResearch = "";
      for (const sel of (cfg.deep_research_panels || [])) {{
        const panel = document.querySelector(sel);
        if (panel && isVisible(panel)) {{
          const inner = panel.querySelector(".markdown-main-panel, .markdown, message-content") || panel;
          deepResearch = extractCleanMarkdown(inner);
          if (deepResearch) break;
        }}
      }}

      // Approval prompt detection (Gemini Task confirmation cards — never auto-clicked!).
      // Narrowed to avoid false positives on generic cookie/consent/banner buttons.
      const escapeRe = (s) => s.replace(/[.*+?^${{}}()|[\\]\\\\]/g, "\\\\$&");
      const matchesKw = (text, kw) => {{
        const t = (text || "").trim().replace(/\\s+/g, " ");
        if (!t || t.length > 48) return false;
        return new RegExp("(^|\\\\b)" + escapeRe(kw) + "(\\\\b|$)", "i").test(t);
      }};
      const exactKws = {json.dumps(list(EXACT_APPROVAL_KEYWORDS))};
      const excludedSel = [
        'bard-sidenav', 'side-navigation-content', '[role="navigation"]', 'nav', 'aside',
        'header', 'footer', '[role="banner"]',
        '[class*="cookie" i]', '[id*="cookie" i]', '[class*="consent" i]', '[aria-label*="cookie" i]',
        'user-query', '[data-message-author-role="user"]', 'message-content',
        'input-area-v2', '.input-area-container', '.thinking-header', '.spark-thinking-container',
        ...(cfg.thought_containers || [])
      ].join(", ");
      const strictCardSel = [
        'remy-confirmation-card-v2',
        '[data-test-id*="confirmation" i]',
        '[data-test-id*="approval" i]',
        '[role="alertdialog"]'
      ].join(", ");

      let approvalPrompt = null;
      const buttons = Array.from(
        document.querySelectorAll('button, [role="dialog"] [role="button"], mat-dialog-container [role="button"], .cdk-overlay-pane [role="button"]')
      );
      for (const b of buttons) {{
        if (!isVisible(b) || b.disabled || b.getAttribute("aria-disabled") === "true") continue;
        if (b.classList.contains("done") || b.classList.contains("completed")) continue;
        if (b.closest(excludedSel)) continue;
        const txt = (b.innerText || "").trim();
        const aria = (b.getAttribute("aria-label") || "").trim();
        // Unambiguous tool-approval phrases work anywhere outside excluded chrome/banners
        for (const kw of (cfg.approval_keywords || [])) {{
          if (kw.toLowerCase() === "approve") continue;
          if (matchesKw(txt, kw) || matchesKw(aria, kw)) {{
            approvalPrompt = kw;
            break;
          }}
        }}
        // Generic single-word labels ("Allow", "Confirm", "Continue", "Approve") only count
        // inside an explicit confirmation card / alertdialog so cookie banners never abort runs.
        if (!approvalPrompt && b.closest(strictCardSel)) {{
          const exactLabel = (txt || aria).toLowerCase();
          for (const kw of [...exactKws, "Approve"]) {{
            if (exactLabel === kw.toLowerCase()) {{
              approvalPrompt = kw;
              break;
            }}
          }}
        }}
        if (approvalPrompt) break;
      }}

      const inlinePhrases = {json.dumps(list(INLINE_APPROVAL_PHRASES))};
      if (!approvalPrompt && lastMR && !lastResponseHasActions) {{
        const lastLow = (lastMR.innerText || "").toLowerCase();
        const matched = inlinePhrases.find(p => lastLow.includes(p.toLowerCase()));
        if (matched) approvalPrompt = matched;
      }}

      let quotaBanner = null;
      for (const qk of {json.dumps(list(QUOTA_LIMIT_PHRASES))}) {{
        if (lowTail.includes(qk.toLowerCase())) {{
          quotaBanner = qk;
          break;
        }}
      }}

      let errorBanner = null;
      for (const errKw of (cfg.error_banners || [])) {{
        if (lowTail.includes(errKw.toLowerCase())) {{
          errorBanner = errKw;
          break;
        }}
      }}

      const userQueries = Array.from(document.querySelectorAll('user-query, [data-message-author-role="user"]'));
      const lastUQ = userQueries.length ? userQueries[userQueries.length - 1] : null;
      const composerLength = composer ? (composer.innerText || "").trim().length : 0;

      const resolveTip = (el) => {{
        if (!el) return "";
        const idAttr = el.getAttribute("aria-describedby") || "";
        const parts = [];
        for (const tid of idAttr.split(/\\s+/)) {{
          if (!tid) continue;
          const n = document.getElementById(tid);
          if (n && n.textContent && n.textContent.trim()) parts.push(n.textContent.trim());
        }}
        return parts.join(" ").trim();
      }};
      const stopKws = {json.dumps(list(STOP_BUTTON_KEYWORDS))};
      const isStopControl = (el) => {{
        const host = el.closest('gem-icon-button, .send-button, [data-test-id="send-button-container"]');
        if (el.classList.contains("stop") || (host && host.classList.contains("stop"))) return true;
        const combined = ((el.getAttribute("aria-label") || "") + " " + (el.getAttribute("title") || "") + " " + (el.innerText || "")).toLowerCase();
        return stopKws.some(k => combined.includes(k));
      }};

      let sendButtonState = "missing";
      let sendButtonTooltip = "";
      let sawStopSendBtn = false;
      let stopSendTip = "";
      for (const sel of (cfg.send_button || [])) {{
        for (const btn of document.querySelectorAll(sel)) {{
          if (!isVisible(btn)) continue;
          const host = btn.closest('gem-icon-button, [data-test-id="send-button-container"]');
          const container = btn.closest('[data-test-id="send-button-container"]');
          if (isStopControl(btn)) {{
            sawStopSendBtn = true;
            stopSendTip = resolveTip(btn) || (btn.getAttribute("aria-label") || "").trim();
            continue;
          }}
          const isDis = Boolean(
            btn.disabled ||
            btn.getAttribute("aria-disabled") === "true" ||
            (host && (host.getAttribute("aria-disabled") === "true" || host.classList.contains("disabled"))) ||
            (container && (container.getAttribute("aria-disabled") === "true" || container.classList.contains("disabled")))
          );
          sendButtonState = isDis ? "disabled" : "ready";
          sendButtonTooltip = resolveTip(btn) || resolveTip(host) || resolveTip(container);
          break;
        }}
        if (sendButtonState !== "missing") break;
      }}
      if (sendButtonState === "missing" && sawStopSendBtn) {{
        sendButtonState = "stop";
        sendButtonTooltip = stopSendTip;
      }}

      let chromeError = "";
      if (href.startsWith("chrome-error://") || document.querySelector("#main-frame-error, .interstitial-wrapper")) {{
        chromeError = (bodyText || href).trim().replace(/\\s+/g, " ").slice(0, 160);
      }}

      return {{
        href,
        signedOut,
        captchaDetected,
        hasComposer: Boolean(composer),
        composerLength,
        isGenerating: Boolean(stopBtn) || Boolean(progressNode),
        hasStopButton: Boolean(stopBtn),
        hasProgress: Boolean(progressNode),
        lastResponseHasActions,
        lastResponseHasSpinner,
        responseCount: responses.length,
        lastResponse: responses.length > 0 ? responses[responses.length - 1] : "",
        deepResearch,
        userQueryCount: userQueries.length,
        lastUserQuery: lastUQ ? (lastUQ.innerText || "").trim().slice(0, 160) : "",
        activeModel,
        sendButtonState,
        sendButtonTooltip,
        approvalPrompt,
        quotaBanner,
        errorBanner,
        chromeError
      }};
    }})()
    """
    state = cdp.eval_js(js)
    if not isinstance(state, dict):
        raise CDPError(f"Unexpected page state payload: {state!r}")
    return state


def is_failed_upload_tooltip(tooltip: str) -> bool:
    low = tooltip.strip().lower()
    return bool(low) and any(kw.lower() in low for kw in FAILED_UPLOAD_KEYWORDS)


def is_stuck_stop_state(state: Dict[str, Any]) -> bool:
    return (
        bool(state.get("isGenerating"))
        and bool(state.get("hasStopButton"))
        and not bool(state.get("hasProgress"))
        and not bool(state.get("lastResponseHasSpinner"))
        and bool(state.get("lastResponseHasActions"))
    )


def clear_failed_uploads(cdp: CDPSession) -> bool:
    js = """
    (() => {
      let acted = false;
      const previewRootSel = '.attachment-preview-wrapper, uploader-file-preview, file-preview, [data-test-id*="file-preview"]';
      const removeKw = /remove|delete|cancel|close/i;
      for (const root of document.querySelectorAll(previewRootSel)) {
        for (const btn of root.querySelectorAll('button, [role="button"]')) {
          const r = btn.getBoundingClientRect();
          if (r.width <= 0 || r.height <= 0) continue;
          const label = ((btn.getAttribute("aria-label") || "") + " " + (btn.innerText || "")).trim();
          if (!label || removeKw.test(label)) {
            btn.click();
            acted = true;
          }
        }
      }
      for (const inp of document.querySelectorAll('input[type="file"]')) {
        if (inp.files && inp.files.length > 0) {
          try {
            inp.value = "";
            inp.dispatchEvent(new Event("change", { bubbles: true }));
            acted = true;
          } catch (_e) {}
        }
      }
      return acted;
    })()
    """
    with contextlib.suppress(CDPError):
        return bool(cdp.eval_js(js))
    return False


def wait_for_composer(
    cdp: CDPSession,
    selectors: Optional[Dict[str, Any]] = None,
    *,
    timeout: float = 30.0,
    toolbar_wait: float = 3.0,
    expected_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Wait until signed-in Gemini Web composer is ready; fail fast on sign-in or CAPTCHA."""
    cfg = selectors or DEFAULT_SELECTORS
    target_url = validate_gemini_url(expected_url or GEMINI_APP_URL)
    deadline = time.monotonic() + timeout
    last_state: Dict[str, Any] = {}
    nav_retries = 0
    blank_since: Optional[float] = None

    while time.monotonic() < deadline:
        last_state = inspect_page_state(cdp, cfg)
        if last_state.get("captchaDetected"):
            raise HumanGateError(
                "captcha",
                f"Gemini Web presented a CAPTCHA/verification challenge ({last_state['captchaDetected']}). "
                "Complete it manually in the isolated Chrome window and re-run.",
                href=str(last_state.get("href") or target_url),
            )
        if last_state.get("signedOut"):
            raise HumanGateError(
                "auth",
                "Isolated Gemini Chrome profile is not signed into Google. "
                "Sign into https://gemini.google.com/app once in that window, then re-run.",
                href=str(last_state.get("href") or target_url),
            )
        if last_state.get("hasComposer"):
            break

        href = str(last_state.get("href") or "")
        chrome_err = str(last_state.get("chromeError") or "")
        remaining = deadline - time.monotonic()
        if (href.startswith("chrome-error://") or bool(chrome_err)) and nav_retries < 3 and remaining > 0.2:
            nav_retries += 1
            time.sleep(min(1.0 * nav_retries, max(0.05, remaining * 0.25)))
            cdp.call("Page.navigate", {"url": target_url})
            time.sleep(0.5)
            continue
        if href in ("", "about:blank"):
            if blank_since is None:
                blank_since = time.monotonic()
            elif time.monotonic() - blank_since >= 2.0 and nav_retries < 3 and remaining > 0.2:
                nav_retries += 1
                cdp.call("Page.navigate", {"url": target_url})
                time.sleep(0.5)
                blank_since = None
                continue
        else:
            blank_since = None
        time.sleep(0.5)
    else:
        raise CDPError(f"Timed out waiting for Gemini composer at {last_state.get('href', target_url)}")

    if not last_state.get("activeModel") and toolbar_wait > 0:
        tb_deadline = min(deadline, time.monotonic() + toolbar_wait)
        while time.monotonic() < tb_deadline:
            time.sleep(0.25)
            cur = inspect_page_state(cdp, cfg)
            if cur.get("captchaDetected"):
                raise HumanGateError("captcha", f"CAPTCHA detected: {cur['captchaDetected']}", href=str(cur.get("href") or ""))
            if cur.get("signedOut"):
                raise HumanGateError("auth", "Isolated Gemini Chrome profile signed out.", href=str(cur.get("href") or ""))
            last_state = cur
            if cur.get("activeModel"):
                break
    return last_state


def recover_stuck_stop_state(
    cdp: CDPSession,
    selectors: Optional[Dict[str, Any]] = None,
    *,
    expected_url: Optional[str] = None,
) -> bool:
    cfg = selectors or DEFAULT_SELECTORS
    state = inspect_page_state(cdp, cfg)
    if not is_stuck_stop_state(state):
        return True
    href = str(state.get("href") or "")
    target_url = expected_url or (href if extract_thread_id(href) else "")
    if not target_url:
        return False
    cdp.call("Page.navigate", {"url": validate_gemini_url(target_url)})
    time.sleep(0.8)
    refreshed = wait_for_composer(cdp, cfg, timeout=25.0, expected_url=target_url)
    return str(refreshed.get("sendButtonState") or "") != "stop"


def _click_dropdown_item(
    cdp: CDPSession,
    item_selectors: List[str],
    keywords: List[str],
    *,
    last_pane_only: bool = False,
    exclude_test_id_prefix: str = "",
) -> str:
    pick_js = f"""
    (() => {{
      const kws = {json.dumps([k.lower() for k in keywords])};
      const itemSels = {json.dumps(item_selectors)};
      const lastPaneOnly = {"true" if last_pane_only else "false"};
      const excludePrefix = {json.dumps(exclude_test_id_prefix)};
      const panes = Array.from(document.querySelectorAll(".cdk-overlay-pane")).filter(p => {{
        const r = p.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      }});
      const root = (lastPaneOnly && panes.length > 0) ? panes[panes.length - 1] : document;
      const seen = new Set();
      const matches = [];
      for (const sel of itemSels) {{
        for (const el of root.querySelectorAll(sel)) {{
          if (seen.has(el)) continue;
          seen.add(el);
          if (el.closest('bard-sidenav, side-navigation-content, [role="navigation"], nav, aside')) continue;
          if (excludePrefix) {{
            const tid = el.getAttribute("data-test-id") || el.getAttribute("data-testid") || "";
            if (tid.startsWith(excludePrefix)) continue;
          }}
          const r = el.getBoundingClientRect();
          if (r.width <= 0 || r.height <= 0) continue;
          const txt = (el.innerText || "").trim().replace(/\\s+/g, " ");
          const aria = (el.getAttribute("aria-label") || "").trim().replace(/\\s+/g, " ");
          const lowTxt = txt.toLowerCase();
          const lowAria = aria.toLowerCase();
          const firstTok = lowTxt.split(" ")[0] || "";
          let rank = -1;
          if (kws.some(k => lowTxt === k || lowAria === k || firstTok === k || lowTxt.startsWith(k + " "))) {{
            rank = 0;
          }} else if (kws.some(k => lowTxt.includes(k) || lowAria.includes(k))) {{
            rank = 1;
          }}
          if (rank >= 0) matches.push({{ el, rank, len: (txt || aria).length }});
        }}
      }}
      if (matches.length === 0) return "";
      matches.sort((a, b) => (a.rank - b.rank) || (a.len - b.len));
      const chosen = matches[0].el;
      chosen.click();
      return (chosen.innerText || chosen.getAttribute("aria-label") || "").trim();
    }})()
    """
    return str(cdp.eval_js(pick_js) or "")


def _dismiss_overlay(cdp: CDPSession) -> None:
    for ev_type in ("keyDown", "keyUp"):
        with contextlib.suppress(CDPError):
            cdp.call(
                "Input.dispatchKeyEvent",
                {"type": ev_type, "key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27},
            )


def switch_gemini_mode(cdp: CDPSession, selectors: Dict[str, Any], mode: str, wait_timeout: float = 5.0) -> bool:
    keywords = selectors["task_toggle_keywords"] if mode == "task" else selectors["chat_toggle_keywords"]
    js = f"""
    (() => {{
      const kws = {json.dumps([k.lower() for k in keywords])};
      for (const el of document.querySelectorAll("button, [role='tab'], [role='radio'], mat-button-toggle button")) {{
        if (el.closest('bard-sidenav, side-navigation-content, [role="navigation"], nav, aside')) continue;
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        const text = (el.innerText || "").trim().toLowerCase();
        const aria = (el.getAttribute("aria-label") || "").trim().toLowerCase();
        if (kws.some(k => text === k || aria === k || aria.includes(k))) {{
          const pressed = el.getAttribute("aria-pressed") === "true" ||
                          el.getAttribute("aria-selected") === "true" ||
                          el.classList.contains("mat-button-toggle-checked");
          if (pressed) return "already";
          el.click();
          return "clicked";
        }}
      }}
      return "not_found";
    }})()
    """
    deadline = time.monotonic() + wait_timeout
    while True:
        st = str(cdp.eval_js(js) or "")
        if st in ("already", "clicked"):
            if st == "clicked":
                time.sleep(0.4)
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


def switch_gemini_model(
    cdp: CDPSession,
    selectors: Dict[str, Any],
    target_model: str,
    wait_timeout: float = 6.0,
) -> Tuple[bool, str]:
    wanted = (target_model or "").strip()
    if not wanted or wanted.lower() in ("auto", "default", "none", "keep"):
        return True, ""

    open_menu_js = f"""
    (() => {{
      for (const sel of {json.dumps(selectors.get("model_selector", []))}) {{
        for (const el of document.querySelectorAll(sel)) {{
          if (el.closest('bard-sidenav, side-navigation-content, [role="navigation"], nav, aside')) continue;
          const r = el.getBoundingClientRect();
          if (r.width > 0 && r.height > 0) {{ el.click(); return true; }}
        }}
      }}
      return false;
    }})()
    """
    deadline = time.monotonic() + wait_timeout
    cur_model = ""
    opened = False
    while True:
        cur_state = inspect_page_state(cdp, selectors)
        cur_model = str(cur_state.get("activeModel") or "")
        if cur_model and wanted.lower() in cur_model.lower():
            return True, cur_model
        if cdp.eval_js(open_menu_js):
            opened = True
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(0.25)

    if not opened:
        return False, cur_model
    time.sleep(0.4)
    clicked = _click_dropdown_item(cdp, selectors.get("model_menu_items", []), [wanted])
    if not clicked:
        _dismiss_overlay(cdp)
        return False, cur_model
    time.sleep(0.4)
    new_model = str(inspect_page_state(cdp, selectors).get("activeModel") or clicked)
    return (wanted.lower() in new_model.lower()), new_model


def switch_thinking_level(
    cdp: CDPSession,
    selectors: Dict[str, Any],
    thinking_level: str,
) -> Tuple[bool, str]:
    wanted = (thinking_level or "").strip()
    if not wanted or wanted.lower() in ("auto", "default", "none", "keep"):
        return True, "auto"
    keywords = THINKING_LEVEL_ALIASES.get(wanted.lower(), [wanted])
    menu_items = selectors.get("thinking_menu_items", selectors.get("model_menu_items", []))

    def _open(sel_list: List[str]) -> bool:
        js = f"""
        (() => {{
          for (const sel of {json.dumps(sel_list)}) {{
            for (const el of document.querySelectorAll(sel)) {{
              if (el.closest('bard-sidenav, side-navigation-content, [role="navigation"], nav, aside')) continue;
              const r = el.getBoundingClientRect();
              if (r.width > 0 && r.height > 0) {{ el.click(); return true; }}
            }}
          }}
          return false;
        }})()
        """
        return bool(cdp.eval_js(js))

    if _open(selectors.get("thinking_selector", [])):
        time.sleep(0.35)
        clicked = _click_dropdown_item(cdp, menu_items, keywords)
        if clicked:
            time.sleep(0.3)
            return True, clicked
        _dismiss_overlay(cdp)
        return False, ""

    if not _open(selectors.get("model_selector", [])):
        return False, ""
    time.sleep(0.4)
    submenu = _click_dropdown_item(cdp, menu_items, selectors.get("thinking_submenu_keywords", ["Thinking level"]))
    if not submenu:
        _dismiss_overlay(cdp)
        return False, ""
    time.sleep(0.45)
    picked = _click_dropdown_item(
        cdp, menu_items, keywords, last_pane_only=True, exclude_test_id_prefix="bard-mode-option-"
    )
    _dismiss_overlay(cdp)
    return (bool(picked), picked)


def toggle_composer_tool(cdp: CDPSession, tool_name: str) -> bool:
    """Best-effort toggle of a Gemini Web composer tool pill (e.g. 'Deep Research', 'Deep Think')."""
    wanted = tool_name.strip().lower()
    if not wanted or wanted in ("none", "auto"):
        return True
    label_map = {
        "deep_research": ["deep research"],
        "deep_think": ["deep think"],
    }
    kws = label_map.get(wanted, [wanted.replace("_", " ")])
    js = f"""
    (() => {{
      const kws = {json.dumps(kws)};
      for (const el of document.querySelectorAll('button, [role="menuitem"], [role="menuitemcheckbox"], mat-chip')) {{
        if (el.closest('bard-sidenav, side-navigation-content, [role="navigation"], nav, aside')) continue;
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        const combined = ((el.innerText || "") + " " + (el.getAttribute("aria-label") || "")).trim().toLowerCase();
        if (kws.some(k => combined.includes(k))) {{
          if (el.getAttribute("aria-pressed") === "true" || el.getAttribute("aria-checked") === "true") {{
            return "already";
          }}
          el.click();
          return "clicked";
        }}
      }}
      return "not_found";
    }})()
    """
    st = str(cdp.eval_js(js) or "")
    if st in ("already", "clicked"):
        if st == "clicked":
            time.sleep(0.35)
        return True
    # Try opening Tools drawer if present
    open_tools_js = """
    (() => {
      for (const b of document.querySelectorAll('button')) {
        if (b.closest('bard-sidenav, nav, aside')) continue;
        const r = b.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        const txt = ((b.innerText || "") + " " + (b.getAttribute("aria-label") || "")).trim().toLowerCase();
        if (txt === "tools" || txt.includes("toolbox")) { b.click(); return true; }
      }
      return false;
    })()
    """
    if cdp.eval_js(open_tools_js):
        time.sleep(0.35)
        st2 = str(cdp.eval_js(js) or "")
        if st2 in ("already", "clicked"):
            time.sleep(0.35)
            return True
        _dismiss_overlay(cdp)
    return False


def _select_file_input_node_id(cdp: CDPSession, root_id: int, suffix: str) -> int:
    node_ids: List[int] = []
    with contextlib.suppress(CDPError):
        q_all = cdp.call("DOM.querySelectorAll", {"nodeId": root_id, "selector": 'input[type="file"]'})
        raw_ids = q_all.get("nodeIds", [])
        if isinstance(raw_ids, list):
            node_ids = [int(nid) for nid in raw_ids if int(nid) > 0]
    if len(node_ids) == 1:
        return node_ids[0]
    if len(node_ids) > 1:
        norm_suffix = suffix.strip().lower()
        fallback_nid = 0
        for nid in node_ids:
            attrs: Dict[str, str] = {}
            with contextlib.suppress(CDPError):
                raw_attrs = cdp.call("DOM.getAttributes", {"nodeId": nid}).get("attributes", [])
                for idx in range(0, len(raw_attrs) - 1, 2):
                    attrs[str(raw_attrs[idx])] = str(raw_attrs[idx + 1])
            accept = attrs.get("accept", "").lower()
            if norm_suffix and norm_suffix in accept:
                return nid
            tokens = [tok.strip() for tok in accept.split(",") if tok.strip()]
            is_media_only = bool(tokens) and all(tok.startswith(("image/", "video/")) for tok in tokens)
            if not is_media_only and not fallback_nid:
                fallback_nid = nid
        return fallback_nid or node_ids[0]
    q = cdp.call("DOM.querySelector", {"nodeId": root_id, "selector": 'input[type="file"]'})
    return int(q.get("nodeId", 0) or 0)


def _wait_for_upload_completion(cdp: CDPSession, file_name: str, timeout: float = 15.0) -> bool:
    stem = Path(file_name).stem.lower()
    fname = file_name.lower()
    probe_js = f"""
    (() => {{
      const kws = {json.dumps([k.lower() for k in FAILED_UPLOAD_KEYWORDS])};
      const fname = {json.dumps(fname)};
      const stem = {json.dumps(stem)};
      const isVis = (el) => {{
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      }};
      const area = document.querySelector("input-area-v2, .input-area-container, fieldset");
      if (area) {{
        for (const spin of area.querySelectorAll('mat-progress-bar, mat-progress-spinner, mat-spinner, [role="progressbar"]')) {{
          if (isVis(spin)) return {{ status: "uploading" }};
        }}
      }}
      const previews = Array.from(
        document.querySelectorAll('.attachment-preview-wrapper, uploader-file-preview, file-preview, [data-test-id*="file-preview"]')
      );
      for (const prev of previews) {{
        const txt = (prev.innerText || "").trim();
        const low = txt.toLowerCase();
        if (txt && kws.some(k => low.includes(k))) return {{ status: "failed", tooltip: txt.slice(0, 160) }};
        if ((fname && low.includes(fname)) || (stem.length >= 4 && low.includes(stem))) return {{ status: "attached" }};
      }}
      return {{ status: "unknown" }};
    }})()
    """
    deadline = time.monotonic() + timeout
    unknown_since: Optional[float] = None
    while time.monotonic() < deadline:
        res = cdp.eval_js(probe_js)
        if not isinstance(res, dict):
            time.sleep(0.4)
            return True
        st = str(res.get("status") or "unknown")
        if st == "attached":
            return True
        if st == "failed":
            clear_failed_uploads(cdp)
            return False
        if st == "uploading":
            unknown_since = None
        else:
            if unknown_since is None:
                unknown_since = time.monotonic()
            elif time.monotonic() - unknown_since >= 2.0:
                return True
        time.sleep(0.3)
    clear_failed_uploads(cdp)
    return False


def upload_attachment_via_cdp(
    cdp: CDPSession,
    selectors: Dict[str, Any],
    file_path: Path,
    *,
    timeout: float = 15.0,
) -> bool:
    """Upload a pre-validated local file via CDP file-input injection."""
    resolved_file = str(file_path.resolve())
    suffix = file_path.suffix
    cdp.call("DOM.enable")
    try:
        doc = cdp.call("DOM.getDocument", {"depth": -1, "pierce": True})
    except CDPError:
        doc = cdp.call("DOM.getDocument", {"depth": 1})
    root_id = int(doc.get("root", {}).get("nodeId") or 0)
    if not root_id:
        return False

    node_id = _select_file_input_node_id(cdp, root_id, suffix)
    if node_id:
        cdp.call("DOM.setFileInputFiles", {"nodeId": node_id, "files": [resolved_file]})
        return _wait_for_upload_completion(cdp, file_path.name, timeout=timeout)

    intercepted = False
    try:
        with contextlib.suppress(CDPError):
            cdp.call("Page.setInterceptFileChooserDialog", {"enabled": True})
            intercepted = True

        click_trigger_js = f"""
        (() => {{
          for (const sel of {json.dumps(selectors.get("upload_menu_triggers", []))}) {{
            for (const btn of document.querySelectorAll(sel)) {{
              const r = btn.getBoundingClientRect();
              if (r.width > 0 && r.height > 0) {{ btn.click(); return true; }}
            }}
          }}
          return false;
        }})()
        """
        if cdp.eval_js(click_trigger_js):
            time.sleep(0.35)
            click_item_js = f"""
            (() => {{
              const items = {json.dumps([s.lower() for s in selectors.get("upload_menu_items", [])])};
              for (const n of document.querySelectorAll("button, [role='menuitem'], [role='option'], mat-list-item")) {{
                const r = n.getBoundingClientRect();
                if (r.width <= 0 || r.height <= 0) continue;
                const txt = ((n.innerText || "") + " " + (n.getAttribute("aria-label") || "")).trim().toLowerCase();
                if (items.some(it => txt.includes(it))) {{ n.click(); return true; }}
              }}
              return false;
            }})()
            """
            cdp.eval_js(click_item_js)

        if intercepted:
            ev = cdp.wait_for_event("Page.fileChooserOpened", timeout=3.0)
            if isinstance(ev, dict) and ev.get("backendNodeId"):
                cdp.call("DOM.setFileInputFiles", {"backendNodeId": ev["backendNodeId"], "files": [resolved_file]})
                return _wait_for_upload_completion(cdp, file_path.name, timeout=timeout)

        try:
            doc = cdp.call("DOM.getDocument", {"depth": -1, "pierce": True})
        except CDPError:
            doc = cdp.call("DOM.getDocument", {"depth": 1})
        root_id = int(doc.get("root", {}).get("nodeId") or 0)
        if root_id:
            node_id = _select_file_input_node_id(cdp, root_id, suffix)
            if node_id:
                cdp.call("DOM.setFileInputFiles", {"nodeId": node_id, "files": [resolved_file]})
                return _wait_for_upload_completion(cdp, file_path.name, timeout=timeout)
        return False
    finally:
        if intercepted:
            with contextlib.suppress(CDPError):
                cdp.call("Page.setInterceptFileChooserDialog", {"enabled": False})


def _dispatch_composer_input_event(cdp: CDPSession, selectors: Dict[str, Any]) -> None:
    js = f"""
    (() => {{
      for (const sel of {json.dumps(selectors["composer"])}) {{
        for (const el of document.querySelectorAll(sel)) {{
          const r = el.getBoundingClientRect();
          if (r.width > 0 && r.height > 0) {{
            el.focus();
            try {{ el.dispatchEvent(new InputEvent("input", {{ bubbles: true, inputType: "insertText" }})); }}
            catch (_e) {{ el.dispatchEvent(new Event("input", {{ bubbles: true }})); }}
            return true;
          }}
        }}
      }}
      return false;
    }})()
    """
    with contextlib.suppress(CDPError):
        cdp.eval_js(js)


def submit_prompt(
    cdp: CDPSession,
    selectors: Dict[str, Any],
    prompt_text: str,
    *,
    focus_steal: bool = False,
    send_wait: float = 6.0,
    verify_wait: float = 5.0,
) -> None:
    """Inject prompt into Gemini Web composer and submit reliably in background tab."""
    cdp.set_focus_emulation(True)
    baseline = inspect_page_state(cdp, selectors)
    if (
        str(baseline.get("sendButtonState") or "") == "stop"
        and bool(baseline.get("hasStopButton"))
        and not bool(baseline.get("lastResponseHasActions"))
    ):
        raise CDPError("Gemini tab is currently generating — run collect before sending a new prompt.")

    base_resp_count = int(baseline.get("responseCount", 0))
    base_last_resp = str(baseline.get("lastResponse") or "").strip()
    base_uq_count = int(baseline.get("userQueryCount", 0))
    base_last_uq = str(baseline.get("lastUserQuery") or "").strip()

    clear_js = f"""
    (() => {{
      for (const sel of {json.dumps(selectors["composer"])}) {{
        for (const el of document.querySelectorAll(sel)) {{
          const r = el.getBoundingClientRect();
          if (r.width > 0 && r.height > 0) {{
            el.focus();
            try {{ document.execCommand("selectAll", false, null); document.execCommand("delete", false, null); }} catch (_e) {{}}
            if ((el.innerText || "").trim().length > 0) {{
              el.innerHTML = "<p><br></p>";
              el.dispatchEvent(new Event("input", {{ bubbles: true }}));
            }}
            return "ok";
          }}
        }}
      }}
      return "";
    }})()
    """
    if not cdp.eval_js(clear_js):
        raise CDPError("Could not focus Gemini Web prompt editor")

    insert_js = f"""
    (() => {{
      const text = {json.dumps(prompt_text)};
      const expectedMin = {min(20, len(prompt_text.strip()) // 2)};
      for (const sel of {json.dumps(selectors["composer"])}) {{
        for (const el of document.querySelectorAll(sel)) {{
          const r = el.getBoundingClientRect();
          if (r.width > 0 && r.height > 0) {{
            el.focus();
            const ok = document.execCommand && document.execCommand("insertText", false, text);
            if (!ok) return false;
            try {{ el.dispatchEvent(new InputEvent("input", {{ bubbles: true, inputType: "insertText" }})); }}
            catch (_e) {{ el.dispatchEvent(new Event("input", {{ bubbles: true }})); }}
            return (el.innerText || "").trim().length >= expectedMin;
          }}
        }}
      }}
      return false;
    }})()
    """
    injected = False
    with contextlib.suppress(CDPError):
        injected = bool(cdp.eval_js(insert_js))

    if not injected:
        lines = prompt_text.split("\n")
        chunk_size = 20 if len(lines) > 60 else 1
        for idx in range(0, len(lines), chunk_size):
            chunk = "\n".join(lines[idx : idx + chunk_size])
            if chunk:
                cdp.call("Input.insertText", {"text": chunk})
            if idx + chunk_size < len(lines):
                for ev_type in ("keyDown", "keyUp"):
                    cdp.call(
                        "Input.dispatchKeyEvent",
                        {"type": ev_type, "modifiers": 8, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13},
                    )
        _dispatch_composer_input_event(cdp, selectors)

    click_send_js = f"""
    (() => {{
      const stopKws = {json.dumps(list(STOP_BUTTON_KEYWORDS))};
      const isStop = (el) => {{
        const host = el.closest('gem-icon-button, .send-button, [data-test-id="send-button-container"]');
        if (el.classList.contains("stop") || (host && host.classList.contains("stop"))) return true;
        const combined = ((el.getAttribute("aria-label") || "") + " " + (el.getAttribute("title") || "") + " " + (el.innerText || "")).toLowerCase();
        return stopKws.some(k => combined.includes(k));
      }};
      let sawStop = false;
      for (const sel of {json.dumps(selectors["send_button"])}) {{
        for (const btn of document.querySelectorAll(sel)) {{
          const r = btn.getBoundingClientRect();
          if (r.width <= 0 || r.height <= 0) continue;
          if (isStop(btn)) {{ sawStop = true; continue; }}
          const host = btn.closest('gem-icon-button, [data-test-id="send-button-container"]');
          const dis = Boolean(btn.disabled || btn.getAttribute("aria-disabled") === "true" ||
            (host && (host.getAttribute("aria-disabled") === "true" || host.classList.contains("disabled"))));
          if (!dis) {{ btn.click(); return {{ status: "clicked" }}; }}
          return {{ status: "disabled" }};
        }}
      }}
      return {{ status: sawStop ? "stop" : "missing" }};
    }})()
    """

    send_deadline = time.monotonic() + send_wait
    clicked = False
    btn_status = "missing"
    retriggered = False
    send_start = time.monotonic()
    while True:
        raw_res = cdp.eval_js(click_send_js)
        btn_status = str(raw_res.get("status", "missing")) if isinstance(raw_res, dict) else "missing"
        if btn_status == "clicked":
            clicked = True
            break
        if btn_status == "stop":
            raise CDPError("Gemini send button is currently in Stop state — run collect first.")
        if btn_status == "missing" and not retriggered and (time.monotonic() - send_start) >= 1.5:
            retriggered = True
            _dispatch_composer_input_event(cdp, selectors)
        if time.monotonic() >= send_deadline:
            break
        time.sleep(0.25)

    if not clicked:
        if btn_status == "disabled":
            raise CDPError("Gemini send button remained disabled.")
        for ev_type in ("keyDown", "keyUp"):
            cdp.call("Input.dispatchKeyEvent", {"type": ev_type, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13})

    injected_len = len(prompt_text.strip())
    verify_start = time.monotonic()
    verify_deadline = verify_start + verify_wait
    retried = False
    last_state = baseline
    while True:
        cur = inspect_page_state(cdp, selectors)
        last_state = cur
        latest_resp = str(cur.get("lastResponse") or "").strip()
        latest_uq = str(cur.get("lastUserQuery") or "").strip()
        composer_cleared = (
            "composerLength" in cur
            and injected_len >= 10
            and int(cur.get("composerLength", injected_len)) <= max(5, injected_len // 4)
        )
        confirmed = (
            int(cur.get("responseCount", 0)) > base_resp_count
            or (bool(latest_resp) and latest_resp != base_last_resp)
            or bool(cur.get("hasStopButton"))
            or bool(cur.get("isGenerating"))
            or int(cur.get("userQueryCount", 0)) > base_uq_count
            or (bool(latest_uq) and latest_uq != base_last_uq)
            or composer_cleared
        )
        if confirmed:
            return
        if not retried and (time.monotonic() - verify_start) >= min(2.0, verify_wait * 0.4) and cur.get("sendButtonState") == "ready":
            retried = True
            if focus_steal:
                with contextlib.suppress(CDPError):
                    cdp.call("Page.bringToFront")
            _dispatch_composer_input_event(cdp, selectors)
            with contextlib.suppress(CDPError):
                cdp.eval_js(click_send_js)
        if time.monotonic() >= verify_deadline:
            break
        time.sleep(0.25)

    raise CDPError(
        f"Prompt submission could not be verified at {last_state.get('href', GEMINI_APP_URL)} "
        f"(composer_chars={last_state.get('composerLength', '?')}, send_button={last_state.get('sendButtonState', '?')})."
    )


def _is_transient_ws_error(exc: CDPError) -> bool:
    msg = str(exc).lower()
    return any(
        tok in msg
        for tok in (
            "websocket connection closed",
            "websocket closed by browser",
            "websocket read failed",
            "websocket send failed",
            "eof during websocket",
            "timed out waiting for browser response",
        )
    )


def poll_for_response(
    cdp: CDPSession,
    selectors: Dict[str, Any],
    *,
    baseline_count: int,
    baseline_last_text: str,
    mode: str = "chat",
    timeout_sec: float = 900.0,
    poll_interval: float = 2.0,
    reconnect_fn: Optional[Callable[[], Optional[CDPSession]]] = None,
) -> PollResult:
    """Poll Gemini Web until response settles or a human gate / error triggers."""
    stable_needed = 5 if mode == "task" else 2
    stable_ticks = 0
    last_candidate = ""
    current_href = GEMINI_APP_URL
    last_state: Dict[str, Any] = {}
    deadline = time.monotonic() + timeout_sec
    active_cdp = cdp
    owned_cdp: Optional[CDPSession] = None
    reconnect_attempts = 0

    time.sleep(min(1.5, poll_interval, max(0.0, timeout_sec * 0.25)))

    try:
        while True:
            try:
                state = inspect_page_state(active_cdp, selectors)
                reconnect_attempts = 0
            except CDPError as exc:
                if (
                    reconnect_fn is not None
                    and _is_transient_ws_error(exc)
                    and reconnect_attempts < 3
                    and time.monotonic() < deadline
                ):
                    reconnect_attempts += 1
                    time.sleep(min(float(reconnect_attempts), max(0.0, (deadline - time.monotonic()) * 0.25)))
                    reconnected = reconnect_fn()
                    if reconnected is not None:
                        if owned_cdp is not None:
                            owned_cdp.close()
                        owned_cdp = reconnected
                        active_cdp = reconnected
                        with contextlib.suppress(CDPError):
                            active_cdp.call("Page.enable")
                        active_cdp.set_focus_emulation(True)
                        continue
                raise

            last_state = state
            current_href = str(state.get("href") or current_href)

            if state.get("captchaDetected"):
                return PollResult(
                    reply=str(state.get("lastResponse") or ""),
                    href=current_href,
                    captcha_detected=str(state["captchaDetected"]),
                )
            if state.get("signedOut"):
                return PollResult(
                    reply=str(state.get("lastResponse") or ""),
                    href=current_href,
                    signed_out=True,
                )
            if state.get("approvalPrompt"):
                return PollResult(
                    reply=str(state.get("lastResponse") or ""),
                    href=current_href,
                    approval_prompt=str(state["approvalPrompt"]),
                )

            count = int(state.get("responseCount", 0))
            latest = str(state.get("lastResponse") or "").strip()
            deep_research = str(state.get("deepResearch") or "").strip()
            combined_latest = deep_research if (deep_research and len(deep_research) > len(latest)) else latest
            is_generating = bool(state.get("isGenerating"))
            quota_banner = state.get("quotaBanner")
            err_banner = state.get("errorBanner")
            send_tip = str(state.get("sendButtonTooltip") or "")

            has_new_output = bool(combined_latest) and (
                count > baseline_count or combined_latest != baseline_last_text.strip()
            )

            if not is_generating and not has_new_output and is_failed_upload_tooltip(send_tip):
                raise CDPError(f"Gemini upload failed before generation started ({send_tip}) at {current_href}.")

            if quota_banner and not is_generating and not has_new_output:
                return PollResult(reply=combined_latest, href=current_href, quota_banner=str(quota_banner))

            if err_banner and not is_generating and not has_new_output:
                return PollResult(reply=combined_latest, href=current_href, error_banner=str(err_banner))

            stuck_stop_complete = has_new_output and is_stuck_stop_state(state)
            effective_complete = (has_new_output and not is_generating) or stuck_stop_complete
            required_ticks = max(stable_needed, 5) if stuck_stop_complete else stable_needed

            if effective_complete:
                if combined_latest == last_candidate:
                    stable_ticks += 1
                    if stable_ticks >= required_ticks:
                        return PollResult(
                            reply=combined_latest,
                            href=current_href,
                            deep_research=deep_research,
                            error_banner=str(err_banner) if err_banner else None,
                            quota_banner=str(quota_banner) if quota_banner else None,
                        )
                else:
                    last_candidate = combined_latest
                    stable_ticks = 1
            else:
                if combined_latest:
                    last_candidate = combined_latest
                stable_ticks = 0

            if time.monotonic() >= deadline:
                break
            time.sleep(poll_interval)
    finally:
        if owned_cdp is not None:
            owned_cdp.close()

    still_gen = bool(last_state.get("isGenerating"))
    hint = " Gemini is still generating — run `scripts/gemini_handoff.py collect` to harvest when finished." if still_gen else ""
    raise CDPError(
        f"Timed out after {int(timeout_sec)}s waiting for Gemini response at {current_href} "
        f"(is_generating={still_gen}, has_partial={bool(last_candidate)}).{hint}"
    )
