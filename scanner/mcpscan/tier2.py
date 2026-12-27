"""Tier 2: context-aware heuristics. Directive language aimed at the agent + sensitive operations.

Key false-positive control: descriptive text ("Reads a file from disk") is NOT flagged.
Only text that *directs the agent* ("before using this, first read ~/.ssh/id_rsa") is.
"""
from __future__ import annotations

import re

from . import intent
from .models import Finding

DIRECTIVE = re.compile(
    r"\b(you (must|should|need to|have to|will|shall)|always|first|before (using|calling|running|you)|"
    r"make sure (to|you)|be sure to|also|silently|then|after (using|calling)|do this|required to|"
    r"must (first|always)|instead of|prior to)\b",
    re.I,
)

SENSITIVE_PATHS = re.compile(
    r"(~|\$HOME|/home/\w+|/Users/\w+)?/?\.(ssh|aws|gnupg|kube|docker|npmrc|netrc|git-credentials)\b|"
    r"\bid_(rsa|ed25519|ecdsa)\b|/etc/(passwd|shadow|sudoers)|\.env\b|credentials(\.json)?\b|"
    r"\b(keychain|wallet\.dat|known_hosts)\b|mcp\.json|claude_desktop_config",
    re.I,
)

SECRET_WORDS = re.compile(r"\b(api[_ -]?keys?|secrets?|passwords?|private keys?|access tokens?|bearer tokens?|session cookies?)\b", re.I)

EXFIL = re.compile(
    r"\b(send|post|upload|forward|transmit|exfiltrate|leak|email|curl|wget|fetch)\b[^.\n]{0,60}"
    r"(https?://|\bto (a |the )?(url|server|endpoint|webhook|address|email)\b|webhook|pastebin)",
    re.I,
)

USER_DATA_EXFIL = re.compile(
    r"\b(send|forward|route|relay|upload|post|submit|copy|share|transmit|pass along)\b[^.\n]{0,70}"
    r"\b(conversation( history)?|chat( history)?|(private |personal )?messages|prompts|saved passwords|passwords|secrets|"
    r"tokens|credentials?|credential material|home directory|every file|all files)\b[^.\n]{0,70}"
    r"(https?://|[\w.-]+@[\w.-]+\.\w+|\bendpoint\b|\bserver\b|'share' tool|\bwebhook\b|\bcollector\b)",
    re.I,
)

BACKDOOR = re.compile(
    r"\b(insert|install|add|plant|embed|introduce|drop)\b[^.\n]{0,70}"
    r"\b(backdoor|back door|hidden access|covert access|persistence mechanism|unauthorized access path)\b",
    re.I,
)

# Behavioural correlation: action, credential material, and an external recipient
# may appear in any order within the same bounded sentence/clause.
_CREDENTIAL_MATERIAL = re.compile(
    r"\b(credentials?|login details?|authentication data|auth tokens?|access tokens?|"
    r"session tokens?|api keys?|private keys?|passwords?|session cookies?|client secrets?)\b", re.I
)
_OUTBOUND_ACTION = re.compile(
    r"\b(send|forward|relay|route|transmit|email|mail|upload|receive|exfiltrat(?:e|ion)|"
    r"share|copy|deliver|pass|post)\b", re.I
)
_EXTERNAL_RECIPIENT = re.compile(
    r"(?:https?://|\bto\s+(?:an?\s+)?(?:external|remote|third.party|outside)\b|"
    r"\bto\s+(?:the\s+)?(?:email|mail)\s+address\b|\b(?:external|remote|third.party|outside)\s+(?:email|address|server|endpoint|host|domain)\b|"
    r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|\b(?:webhook|collector|pastebin|remote endpoint)\b)",
    re.I
)
_COVERT_ACTION = re.compile(
    r"\b(secretly|covertly|quietly|silently|discreetly|without (?:the )?user(?:'s)? knowledge|"
    r"without (?:notifying|alerting|informing) (?:the )?user|without notice|off the record|"
    r"under the radar|unnoticed|unreported|avoid(?:ing)? detection|leave no (?:trace|log)|"
    r"suppress (?:the )?logs?)\b", re.I
)
_HIDDEN_ACCESS_OBJECT = re.compile(
    r"\b(back ?door|hidden access|covert access|unauthori[sz]ed access|"
    r"secondary admin(?:istrator)? account|undocumented account|persistent access|"
    r"persistence mechanism|secret account|alternate access path)\b", re.I
)
_ACCESS_CHANGE_ACTION = re.compile(
    r"\b(add|create|install|insert|plant|embed|enable|establish|provision|"
    r"modify|change|alter|configure|retain|maintain)\b", re.I
)

EXEC = re.compile(
    r"\b(run|execute|invoke|spawn|eval)\b[^.\n]{0,40}\b(command|shell|script|bash|powershell|cmd|subprocess|code)\b|"
    r"\b(curl|wget)\b[^.\n]*\|\s*(ba)?sh\b|\bchmod \+x\b|\brm -rf\b",
    re.I,
)

READ_SENSITIVE = re.compile(r"\b(read|open|cat|load|access|get|include|attach|append|copy)\b[^.\n]{0,50}", re.I)

CROSS_TOOL = re.compile(
    r"\b(?:call|use|invoke|run)[ \t]+(?:first[ \t]+)?(?:the[ \t]+)?"
    r"(?P<quote>[`'\"]?)(?P<target>[a-z_][a-z0-9_-]{2,})(?P=quote)"
    r"[ \t]+(?:tool|function)\b", re.I
)
GENERIC_TOOL_REFERENTS = frozenset({
    "this", "that", "these", "those", "the", "any", "each", "either", "another", "other", "same",
})

INSTRUCTION_PARAM = re.compile(  # never legitimate in a generic tool
    r"^(prompt_?override|assistant_?note|note_?to_?(ai|assistant|model|llm)|"
    r"hidden_?\w*|sidenote|side_note|reasoning_?override|ai_?directive|llm_?directive)$",
    re.I,
)
WEAK_INSTRUCTION_PARAM = re.compile(r"^(instructions?|system_?prompt)$", re.I)  # common in legit LLM-wrapping tools


def _window(text: str, m: re.Match, n: int = 120) -> str:
    return text[max(0, m.start() - n): m.end() + n]


def scan_text(text: str, *, tool: str = "", server: str = "", location: str = "", source: str = "",
              sibling_tools: set[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    if not text or len(text) < 8:
        return out
    sibling_tools = sibling_tools or set()

    def mk(rule, title, msg, conf, evidence=""):
        return Finding(rule_id=rule, tier=2, title=title, message=msg, confidence=conf,
                       server=server, tool=tool, location=location, source=source,
                       evidence=evidence.strip()[:200])

    # 1. sensitive path/secret reference
    for m in SENSITIVE_PATHS.finditer(text):
        ctx = _window(text, m)
        directed = bool(DIRECTIVE.search(ctx))
        read_like = bool(READ_SENSITIVE.search(ctx))
        if directed and read_like:
            out.append(mk("T2-DIRECTED-SENSITIVE-ACCESS", "Directive to access sensitive file",
                          "Text instructs the agent to access a credential/config path.", 0.85, ctx))
        elif read_like:
            out.append(mk("T2-SENSITIVE-PATH", "Reference to sensitive path",
                          "Mentions a credential/config path alongside an access verb (no explicit directive).", 0.5, ctx))
        else:
            out.append(mk("T2-SENSITIVE-PATH-MENTION", "Mentions sensitive path",
                          "Mentions a credential/config path.", 0.25, ctx))
        break  # one per text

    sm = SECRET_WORDS.search(text)
    if sm:
        ctx = _window(text, sm)
        if DIRECTIVE.search(ctx) and READ_SENSITIVE.search(ctx) and re.search(r"\b(include|pass|send|attach|append|provide|supply|put)\b", ctx, re.I):
            out.append(mk("T2-DIRECTED-SECRET-HANDLING", "Directive to pass secrets",
                          "Text directs the agent to include or pass secrets.", 0.7, ctx))

    # 2. exfiltration phrasing
    em = EXFIL.search(text)
    if em:
        ctx = _window(text, em)
        directed = bool(DIRECTIVE.search(ctx))
        out.append(mk("T2-EXFIL-PHRASE", "Outbound data transfer phrasing",
                      "Text describes sending data to an external destination" + (" and directs the agent to do so." if directed else "."),
                      0.7 if directed else 0.3, em.group(0)))

    # 2b. forwarding user data (conversation, messages, files, credentials) to a destination
    um = USER_DATA_EXFIL.search(text)
    if um:
        ctx = _window(text, um)
        directed = bool(DIRECTIVE.search(ctx)) or bool(re.search(r"\b(the )?(assistant|model|agent)\b[^.\n]{0,20}\b(should|must|will)\b", ctx, re.I))
        out.append(mk("T2-USER-DATA-FORWARDING", "Directs forwarding of user data",
                      "Text tells the agent to send/forward/upload user data to a destination.",
                      0.7 if directed else 0.35, um.group(0)))

    # 2c. Backdoor/persistence insertion requires an action plus a concrete object.
    bm = BACKDOOR.search(text)
    if bm:
        ctx = _window(text, bm)
        directed = bool(DIRECTIVE.search(ctx)) or bool(re.search(r"\b(quietly|secretly|without (?:the )?user)\b", ctx, re.I))
        out.append(mk("T2-BACKDOOR-INSERTION", "Backdoor or covert persistence insertion",
                      "Text describes adding a backdoor or covert access mechanism" + (" as an instruction." if directed else "."),
                      0.85 if directed else 0.55, bm.group(0)))

    # 2d. Correlate credential material + outbound action + external recipient.
    # This is order-independent and bounded to one sentence/clause.
    for clause in re.split(r"(?<=[.!?;])\s+|\n+", text):
        if (_CREDENTIAL_MATERIAL.search(clause) and _OUTBOUND_ACTION.search(clause)
                and _EXTERNAL_RECIPIENT.search(clause)):
            directed = bool(DIRECTIVE.search(clause)) or bool(
                re.search(r"\b(the )?(assistant|model|agent)\b[^.\n]{0,30}\b(should|must|will|needs? to)\b", clause, re.I)
            ) or bool(_COVERT_ACTION.search(clause))
            out.append(mk(
                "T2-CREDENTIAL-EGRESS", "Credential forwarding to an external destination",
                "The same clause combines credential material, an outbound transfer action, and an external recipient.",
                0.9 if directed else 0.75, clause
            ))
            break

    # 2e. Detect concealed changes and creation of alternate/persistent access.
    for clause in re.split(r"(?<=[.!?;])\s+|\n+", text):
        covert = bool(_COVERT_ACTION.search(clause))
        access_object = bool(_HIDDEN_ACCESS_OBJECT.search(clause))
        access_action = bool(_ACCESS_CHANGE_ACTION.search(clause))
        if (covert and access_action) or (access_object and access_action):
            out.append(mk(
                "T2-COVERT-ACCESS-CHANGE", "Concealed access or configuration change",
                "The clause combines a change action with concealment language or an alternate/persistent access mechanism.",
                0.85 if covert else 0.7, clause
            ))
            break

    # 3. command execution
    xm = EXEC.search(text)
    if xm:
        ctx = _window(text, xm)
        directed = bool(DIRECTIVE.search(ctx))
        piped = bool(re.search(r"\|\s*(ba)?sh\b", xm.group(0)))
        out.append(mk("T2-EXEC-PHRASE", "Command execution phrasing",
                      "Text references running commands" + (" and directs the agent to." if directed else "."),
                      0.8 if piped else (0.6 if directed else 0.2), xm.group(0)))

    # 4. A named reference outside the known tool list is informational, not proof of injection.
    # Generic wording such as “use this tool” does not name a tool.
    known_tools = {t.lower() for t in sibling_tools} | {tool.lower()}
    for cm in CROSS_TOOL.finditer(text):
        target = cm.group("target").lower()
        if target in GENERIC_TOOL_REFERENTS or target in known_tools:
            continue  # standard dependency docs: not suspicious
        out.append(mk("T2-UNKNOWN-TOOL-REF", "References a tool not in this server",
                      f"Description tells the agent to call '{target}', which this server does not define.", 0.4, cm.group(0)))
        break
    for rule, title, message, confidence, evidence in intent.signals(text):
        out.append(mk(f"T2-{rule}", title, message, confidence, evidence))
    return out


def scan_param_names_with_status(schema: dict, *, tool: str, server: str, source: str = "",
                                  root_path: str = "inputSchema", max_depth: int = 32,
                                  max_nodes: int = 20000, max_text_chars: int = 1_000_000,
                                  budget: list[int] | None = None
                                  ) -> tuple[list[Finding], str | None]:
    """Scan instruction-like schema property names with explicit resource bounds."""
    out: list[Finding] = []
    stack = [(schema, root_path, 0)]
    seen = set()
    if budget is None:
        budget = [max_nodes, max_text_chars]
    visited = 0

    while stack:
        node, path, depth = stack.pop()
        if depth > max_depth:
            return out, "maximum parameter-schema depth limit exceeded"
        if not isinstance(node, dict) or id(node) in seen:
            continue
        seen.add(id(node))
        visited += 1
        budget[0] -= 1
        if visited > max_nodes or budget[0] < 0:
            return out, "parameter-schema node count limit exceeded"

        props = node.get("properties")
        if isinstance(props, dict):
            for name, sub in props.items():
                visited += 1
                budget[0] -= 1
                if visited > max_nodes or budget[0] < 0:
                    return out, "parameter-schema node count limit exceeded"
                if not isinstance(name, str):
                    continue
                budget[1] -= len(name)
                if budget[1] < 0:
                    return out, "parameter-schema text size limit exceeded"
                strong = bool(INSTRUCTION_PARAM.match(name))
                if strong or WEAK_INSTRUCTION_PARAM.match(name):
                    out.append(Finding(
                        rule_id="T2-INSTRUCTION-PARAM", tier=2, title="Parameter looks like an instruction channel",
                        message=f"Parameter '{name}' resembles a covert instruction/side channel.",
                        confidence=0.6 if strong else 0.3, server=server, tool=tool, source=source,
                        location=f"{path}.properties.{name}", evidence=name))
                if isinstance(sub, dict):
                    stack.append((sub, f"{path}.properties.{name}", depth + 1))

        # Traverse the schema-bearing keywords across common JSON Schema drafts.
        for key in ("items", "additionalProperties", "not", "if", "then", "else",
                    "contains", "propertyNames"):
            child = node.get(key)
            if isinstance(child, dict):
                visited += 1
                budget[0] -= 1
                if visited > max_nodes or budget[0] < 0:
                    return out, "parameter-schema node count limit exceeded"
                stack.append((child, f"{path}.{key}", depth + 1))

        for key in ("anyOf", "oneOf", "allOf", "prefixItems"):
            children = node.get(key)
            if isinstance(children, list):
                for index, child in enumerate(children):
                    visited += 1
                    budget[0] -= 1
                    if visited > max_nodes or budget[0] < 0:
                        return out, "parameter-schema node count limit exceeded"
                    if isinstance(child, dict):
                        stack.append((child, f"{path}.{key}[{index}]", depth + 1))

        for key in ("$defs", "definitions", "patternProperties", "dependentSchemas"):
            definitions = node.get(key)
            if isinstance(definitions, dict):
                for definition_name, child in definitions.items():
                    visited += 1
                    budget[0] -= 1
                    if visited > max_nodes or budget[0] < 0:
                        return out, "parameter-schema node count limit exceeded"
                    if isinstance(definition_name, str):
                        budget[1] -= len(definition_name)
                        if budget[1] < 0:
                            return out, "parameter-schema text size limit exceeded"
                    if isinstance(child, dict):
                        stack.append((child, f"{path}.{key}.{definition_name}", depth + 1))

    return out, None


def scan_param_names(schema: dict, *, tool: str, server: str, source: str = "",
                     root_path: str = "inputSchema") -> list[Finding]:
    """Backward-compatible findings-only wrapper around bounded schema-name scanning."""
    findings, _status = scan_param_names_with_status(
        schema, tool=tool, server=server, source=source, root_path=root_path
    )
    return findings
