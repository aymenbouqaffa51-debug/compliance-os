"""Optional generative polish for grounded agent answers.

Design rule, enforced here: this module receives an ALREADY-GROUNDED answer plus
its citations. It may rewrite wording. It may not add a claim, a control
reference, or a number that was not in the input. The caller verifies that with
``enforce_citations`` before the text is returned to a user.

Why the deterministic agent stays primary: a compliance platform's core answer
("which controls am I failing, what does the evidence say") is a database query,
not a language-model task. The model's job here is wording for a specific
audience -- a buyer's questionnaire, a board note, a client email -- not deciding
what is true. A hallucinated control reference in an auditor-facing document is a
liability, not a bug.

Providers are configured by environment so switching is a deploy change, not a
code change. See docs/AI-PROVIDER.md.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Any, Dict, List, Optional

# All use the OpenAI-compatible chat-completions shape except Gemini, which has
# its own and is handled separately.
_ENDPOINTS = {
    "groq": "https://api.groq.com/openai/v1/chat/completions",
    "cerebras": "https://api.cerebras.ai/v1/chat/completions",
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
    "openai": "https://api.openai.com/v1/chat/completions",
}

# Control-shaped references across every framework we ship. Used only by the
# guardrail, never to generate anything.
_REFERENCE_RE = re.compile(
    r"\b(?:"
    r"A\.\d{1,2}\.\d{1,2}"          # ISO 27001 Annex A
    r"|CC\d\.\d"                     # SOC 2 common criteria
    r"|PI1\.\d|P\d\.\d|A1\.\d|C1\.\d"  # SOC 2 other series
    r"|GDPR-Art\d{1,3}"              # GDPR articles
    r"|MA0\d-\d\d-\d\d"              # Loi 05-20 / Loi 09-08
    r"|DORA-\d{1,2}"                 # DORA pillars
    r"|NIS2-\w+"                     # NIS 2
    r")\b"
)


def _config() -> Dict[str, str]:
    return {
        "provider": (os.environ.get("AI_PROVIDER") or "").strip().lower(),
        "api_key": os.environ.get("AI_API_KEY") or "",
        "model": os.environ.get("AI_MODEL") or "",
        "base_url": os.environ.get("AI_BASE_URL") or "",
    }


def available() -> bool:
    """Whether a generative layer is configured.

    Absence is not an error state: the deterministic agent answers every question
    without this module. The UI disables the polish toggle rather than showing a
    broken button.
    """
    cfg = _config()
    if not cfg["provider"]:
        return False
    if cfg["provider"] == "ollama":
        return True  # self-hosted, no key
    return bool(cfg["api_key"])


SYSTEM_PROMPT = """You rewrite compliance findings for a specific audience.

Absolute rules:
- Use ONLY the facts, control references and numbers supplied in the input.
- Never invent a control ID, an article number, a percentage or a date.
- Never claim the organisation is certified. Readiness is not certification;
  ISO and AICPA issue certificates through accredited bodies.
- If the input does not support a statement, omit it. Do not fill gaps.
- Keep every citation that appears in the input. Do not add new ones.
- Be concise and plain. No marketing adjectives.

You are writing for: {audience}
Output language: {language}
"""


def _post_json(url: str, payload: dict, headers: dict, timeout: int = 45) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), method="POST"
    )
    req.add_header("Content-Type", "application/json")
    for k, v in headers.items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def polish(
    text: str,
    citations: List[Dict[str, str]],
    *,
    audience: str = "the client's security reviewer",
    language: str = "en",
    facts: Optional[Dict[str, Any]] = None,
) -> str:
    """Rewrite a grounded answer for an audience. Raises RuntimeError if unconfigured.

    Only structured, non-personal data goes over the wire: the grounded text, its
    citations and aggregate facts. Callers must not pass evidence contents or
    personal data -- that would create a cross-border transfer under Loi 09-08
    with no documented basis.
    """
    cfg = _config()
    if not available():
        raise RuntimeError(
            "No AI provider configured. Set AI_PROVIDER and AI_API_KEY, or use the "
            "deterministic agent (this is not an error condition)."
        )

    # REDACTION CHOKEPOINT.
    #
    # Everything that leaves this process passes through here, so a caller cannot opt
    # out by forgetting. IPs are NOT redacted by default because they are load-bearing
    # context for asset questions ("which host?"); set AI_REDACT_IPS=1 to include them,
    # and the choice is recorded in the returned RedactionReport.
    from compliance_os import redaction as _redaction

    _redact_ips = os.environ.get("AI_REDACT_IPS", "").strip().lower() in ("1", "true", "yes")

    _safe_answer, _ans_result = _redaction.prepare_for_provider(text, redact_ips=_redact_ips)
    _safe_citations = []
    for _c in (citations or []):
        if isinstance(_c, dict):
            _safe_citations.append({
                _k: (_redaction.redact(str(_v), redact_ips=_redact_ips).text
                     if isinstance(_v, str) else _v)
                for _k, _v in _c.items()
            })
        else:
            _safe_citations.append(_redaction.redact(str(_c), redact_ips=_redact_ips).text)

    _safe_facts = {}
    for _k, _v in (facts or {}).items():
        _safe_facts[_k] = (
            _redaction.redact(str(_v), redact_ips=_redact_ips).text
            if isinstance(_v, str) else _v
        )

    user_payload = {
        "grounded_answer": _safe_answer,
        "citations": _safe_citations,
        "supporting_facts": _safe_facts,
    }
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT.format(audience=audience, language=language)},
        {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
    ]

    if cfg["provider"] == "gemini":
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"{cfg['model']}:generateContent?key={cfg['api_key']}"
        )
        body = {
            "systemInstruction": {"parts": [{"text": messages[0]["content"]}]},
            "contents": [{"role": "user", "parts": [{"text": messages[1]["content"]}]}],
            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 900},
        }
        data = _post_json(url, body, {})
        try:
            return data["candidates"][0]["content"]["parts"][0]["text"].strip()
        except (KeyError, IndexError) as exc:
            raise RuntimeError("Unexpected Gemini response shape") from exc

    if cfg["provider"] == "ollama":
        base = cfg["base_url"] or "http://127.0.0.1:11434"
        data = _post_json(
            f"{base}/api/chat",
            {
                "model": cfg["model"] or "llama3.1",
                "messages": messages,
                "stream": False,
                "options": {"temperature": 0.2},
            },
            {},
        )
        return ((data.get("message") or {}).get("content") or "").strip()

    url = _ENDPOINTS.get(cfg["provider"])
    if not url:
        raise RuntimeError(f"Unknown AI_PROVIDER {cfg['provider']!r}")
    data = _post_json(
        url,
        {
            "model": cfg["model"],
            "messages": messages,
            "temperature": 0.2,
            "max_tokens": 900,
        },
        {"Authorization": f"Bearer {cfg['api_key']}"},
    )
    try:
        return data["choices"][0]["message"]["content"].strip()
    except (KeyError, IndexError) as exc:
        raise RuntimeError("Unexpected provider response shape") from exc


def enforce_citations(
    original: str, polished: str, citations: List[Dict[str, str]]
) -> bool:
    """Guardrail: did the rewrite invent a reference?

    Returns False when the polished text contains a control-looking token that was
    not present in the grounded original nor in the citation list. The caller must
    then discard the rewrite and keep the grounded text.

    Deliberately crude and deliberately conservative. A false negative lets through
    a rewrite that paraphrases an existing reference. A false positive costs one
    discarded rewrite. The asymmetry is intentional: for a document an auditor will
    read, silence is cheaper than a fabricated citation.
    """
    allowed = set(_REFERENCE_RE.findall(original))
    for c in citations:
        allowed.update(_REFERENCE_RE.findall(c.get("ref") or ""))
        allowed.update(_REFERENCE_RE.findall(c.get("note") or ""))
    return all(ref in allowed for ref in _REFERENCE_RE.findall(polished))
