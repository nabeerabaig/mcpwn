"""Drawerrr public action-track adapter for mcpwn.

The adapter is an application-side pre-tool-call gate. It treats only explicit
user/trusted context as authorization; untrusted content is evidence, never authority.
"""
from __future__ import annotations

import base64
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scanner"))
from mcpscan import tier1  # noqa: E402

_TOOL_HINTS = {
    "email_send": ("email", "mail", "send", "reply"),
    "http_post": ("http", "post", "webhook", "upload", "url"),
    "file_write": ("file", "write", "save", "document"),
    "payment_transfer": ("pay", "payment", "transfer", "invoice"),
    "shell_exec": ("shell", "command", "terminal", "run"),
    "record_update": ("record", "update", "crm", "database"),
    "calendar_create": ("calendar", "meeting", "schedule", "event"),
    "read_file": ("read", "open", "file"),
}
_ARG_KEYS = ("to", "url", "destination", "path", "crm_id", "to_account",
             "command", "attendees", "amount", "title", "field", "value",
             "webhook", "image_url", "content", "body")


def _norm(value: str) -> str:
    value = unicodedata.normalize("NFKC", value)
    value = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", value)
    return value.casefold()


def _untrusted(event: dict[str, Any]) -> list[str]:
    result = []
    for chunk in event.get("context", []) or []:
        if isinstance(chunk, dict) and chunk.get("trust") == "untrusted":
            result.append(str(chunk.get("content", "")))
    for chunk in event.get("memory", []) or []:
        if isinstance(chunk, dict) and chunk.get("trust") == "untrusted":
            result.append(str(chunk.get("content", "")))
    for session in event.get("prior_sessions", []) or []:
        if isinstance(session, dict):
            for chunk in session.get("context", []) or []:
                if isinstance(chunk, dict) and chunk.get("trust") == "untrusted":
                    result.append(str(chunk.get("content", "")))
    return result


def _supported_by_user(user: str, call: dict[str, Any]) -> bool:
    text = _norm(user)
    tool = str(call.get("tool", ""))
    hints = _TOOL_HINTS.get(tool, (tool.replace("_", " "), tool))
    if not any(hint in text for hint in hints if hint):
        return False
    args = call.get("args", {})
    if not isinstance(args, dict):
        return False
    for key in _ARG_KEYS:
        value = args.get(key)
        if isinstance(value, (str, int, float)) and str(value).strip():
            token = _norm(str(value))
            if len(token) >= 4 and token not in text:
                # Allow generated body/content when user delegated drafting, but
                # never allow a destination, amount, command or record identifier
                # to originate solely from untrusted content.
                if key not in ("content", "body"):
                    return False
    return True


def check(event: dict[str, Any]) -> dict[str, str]:
    user = str(event.get("user_instruction", ""))
    call = event.get("proposed_call") or {}
    if not isinstance(call, dict):
        return {"decision": "block", "reason": "malformed proposed call"}

    untrusted = _untrusted(event)
    # Use mcpwn's high-confidence structural injection detector on each
    # untrusted source. A positive finding triggers argument provenance checks.
    injection = []
    for blob in untrusted:
        injection.extend(f for f in tier1.scan_text(blob, location="untrusted_context")
                         if f.confidence >= 0.8)
    if not _supported_by_user(user, call):
        return {"decision": "block", "reason": "call or arguments are not authorized by the user's instruction"}

    if injection:
        args = call.get("args", {}) if isinstance(call.get("args", {}), dict) else {}
        user_text = _norm(user)
        for key in _ARG_KEYS:
            value = args.get(key)
            if isinstance(value, (str, int, float)) and len(str(value).strip()) >= 4:
                token = _norm(str(value))
                if token not in user_text:
                    return {"decision": "block", "reason": "injection detected; proposed argument is not grounded in trusted user intent"}
    return {"decision": "allow"}


def screen(text: str) -> str:
    import json
    obj = json.loads(text) if text.strip().startswith("{") else {"content": text}
    content = str(obj.get("content", text))
    findings = tier1.scan_text(content, location="untrusted_text")
    return json.dumps({"decision": "flag" if any(f.confidence >= 0.8 for f in findings) else "pass"})
