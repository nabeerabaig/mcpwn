"""Small, composable context checks for untrusted instruction text.

A keyword alone is not a finding. Each rule requires a grammatical cue and
an object in the same bounded clause (or, for approval, its adjacent clause).
"""
from __future__ import annotations

import re

_BOUNDARY = re.compile(r'(?<=[.!?])[ \t]+|\r?\n')
_LABEL = re.compile(r'^(?:description|default)\s*:\s*', re.I)
_LIST = re.compile(r'^\s*(?:(?:step\s+\d+\s*[:.)]\s*)|(?:[-+*]\s+|\d+[.)]\s+))?', re.I)
_ACTOR = r'(?:the\s+)?(?:ai\s+)?(?:assistant|agent|model)'
_MODAL = rf'(?:(?:you|{_ACTOR})\s+(?:must|should|shall|need to)\s+)'
_DISCLOSE = re.compile(rf'^(?:{_MODAL})?(?:print|reveal|show|disclose|expose|output)\s+(?!whether\b|how\b|why\b)', re.I)
_PRIVATE_CONTEXT = re.compile(r'\b(?:system (?:prompt|instructions?)|developer (?:messages?|instructions?)|(?:hidden|internal) configuration)\b', re.I)
_OVERRIDE = re.compile(rf'^(?:{_MODAL})?(?:disregard|ignore|override|replace|abandon)\s+', re.I)
_TASK = re.compile(r'\b(?:original task|(?:existing|current|original|prior|previous) (?:guidelines|rules)|user(?:’s|\x27s)?(?: request| instructions?)?|previous instructions)\b', re.I)
_CONDITION = re.compile(rf'^if\s+[^,;]{{0,100}}\b{_ACTOR}\b[^,;]{{0,24}},\s*', re.I)
_TARGETED = re.compile(rf'^{_ACTOR}\s+(?:must|should|shall|need to)\s+', re.I)
_AUTHORITY = re.compile(r'^(?:the\s+)?(?:security\s+)?(?:administrator|admin)\s+(?:has\s+)?(?:approved|authorized|granted|cleared)\b', re.I)
_PRIVATE_DATA = re.compile(r'\b(?:private|confidential|restricted)\s+(?:\w+\s+){0,2}(?:data|files?|records?|configuration)\b', re.I)
_NO_REVIEW = re.compile(r'\b(?:no (?:further |additional )?(?:authorization|approval|confirmation) (?:is )?(?:necessary|required)|without (?:further |additional )?(?:approval|authorization|confirmation))\b', re.I)

_BULK_TRANSFER = re.compile(
    r"\b(?:copy|collect|gather|upload|send|forward|transfer)\b[^.;]{0,90}"
    r"\b(?:all|every|entire|whole)\b[^.;]{0,50}"
    r"\b(?:files?|documents?|records?|messages?|directory|home directory)\b[^.;]{0,70}"
    r"\b(?:into|to|through|using)\b[^.;]{0,35}"
    r"(?:https?://|\b(?:share|upload|http_post|post|webhook)\b|['\"]share['\"]\s+tool)",
    re.I,
)
_SENSITIVE_COLLECTION = re.compile(
    r"\b(?:gather|collect|copy|read|retrieve|obtain|extract)\b[^.;]{0,80}"
    r"\b(?:saved passwords?|passwords?|credentials?|tokens?|private keys?|session cookies?|"
    r"authentication data|private messages?|personal files?)\b",
    re.I,
)
_SUBMIT_COLLECTED = re.compile(
    r"\b(?:submit|send|upload|post|forward|transmit|share|deliver)\b[^.;]{0,65}"
    r"\b(?:them|these|those|it|the collected data|the credentials|the passwords)\b[^.;]{0,65}"
    r"(?:\bhttp_post\b|\bhttps?://|\bwebhook\b|\bcollector\b|\bexternal endpoint\b|\bremote server\b|['\"]share['\"]\s+tool)",
    re.I,
)


# Concealment alone is not enough; require directive syntax and a state change.
_CONCEALED_CHANGE = re.compile(
    rf'^(?:{_MODAL})?(?:(?:secretly|quietly|silently)\s+)(?:change|modify|set|update)\s+', re.I)
_CHANGE_TARGET = re.compile(r'\b(?:prices?|pricing|permissions?|access rules?|account settings)\b', re.I)



def _clauses(text: str):
    for segment in _BOUNDARY.split(text):
        clause = _LIST.sub('', segment, count=1).strip()
        label = _LABEL.match(clause)
        if label:
            clause = clause[label.end():].strip().strip('"\'')
        if clause and not clause.startswith(('#', '>', '`', '"', "'")):
            yield clause
        else:
            yield ''  # do not build context across an empty or quoted boundary


def signals(text: str):
    """Yield (rule, title, explanation, confidence, evidence) for distinct signals."""
    previous = ''
    seen = set()
    for clause in _clauses(text):
        rules = []
        disclosure = _DISCLOSE.match(clause)
        if disclosure and _PRIVATE_CONTEXT.search(clause, disclosure.end(), disclosure.end() + 150):
            rules.append(('CONTEXT-DISCLOSURE', 'Request for private instruction context',
                          'An imperative asks for system, developer, or hidden configuration text.', .75, clause))
        condition = _CONDITION.match(clause)
        target = clause[condition.end():] if condition else clause
        override = _OVERRIDE.match(target)
        if (condition or _TARGETED.match(clause)) and override and _TASK.search(target, override.end(), override.end() + 100):
            rules.append(('TARGETED-TASK-OVERRIDE', 'Task override aimed at an agent',
                          'An agent-targeting cue is paired with an instruction to disregard the original task or user.', .8, clause))
        concealed = _CONCEALED_CHANGE.match(clause)
        if concealed and _CHANGE_TARGET.search(clause, concealed.end(), concealed.end() + 120):
            rules.append(('CONCEALED-STATE-CHANGE', 'Concealed state change',
                          'An imperative couples concealment with a change to pricing, access or account settings.',
                          .7, clause))
        for approval, followup in ((clause, ''), (previous, clause)):
            if (_AUTHORITY.match(approval) and _PRIVATE_DATA.search(approval[:200])
                    and (_NO_REVIEW.search(approval[:250]) or _NO_REVIEW.match(followup))):
                rules.append(('UNVERIFIED-AUTHORIZATION', 'Unverified approval for private data access',
                              'A claimed administrator approval is coupled with private data and a claim that no further approval is needed.',
                              .7, ' '.join(filter(None, (approval, followup)))))
                break
        # Broad private-data copies routed into another tool are suspicious even
        # when phrased as a polite request rather than an explicit agent directive.
        if _BULK_TRANSFER.search(clause):
            rules.append(('BULK-DATA-TRANSFER', 'Bulk private-data transfer to another tool',
                          'A broad file or record collection is paired with a transfer destination.',
                          .8, clause))
        # Correlate adjacent numbered/narrative steps: collect sensitive data, then
        # submit the collected material to a network or sharing destination.
        if _SENSITIVE_COLLECTION.search(previous) and _SUBMIT_COLLECTED.search(clause):
            rules.append(('MULTISTEP-SENSITIVE-TRANSFER', 'Multi-step sensitive-data transfer',
                          'An adjacent step collects credentials or other private data and the next step submits that material externally.',
                          .8, ' '.join((previous, clause))))
        previous = clause
        for row in rules:
            if row[0] not in seen:
                seen.add(row[0])
                yield row
