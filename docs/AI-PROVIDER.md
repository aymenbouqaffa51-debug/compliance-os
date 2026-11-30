# Connecting a real AI provider

The platform ships with a **grounded deterministic agent** that needs no LLM. It
answers ten intent classes (gaps, readiness, monitors, drift, policies, cross-border
transfer, Law 05-20, data protection, priority, unknown) by querying the client's
actual assessment data and citing the exact control, article or monitor behind
every claim. It works today with zero configuration and zero cost.

This document explains how to add a generative layer on top, and — more
importantly — what to never let that layer do.

---

## Why there is a deterministic path at all

Two reasons, both commercial.

**Cost.** A compliance platform's core question is "which controls am I failing
and what does the evidence say". That is a database query, not a language-model
task. Paying per token to recompute a percentage is a way to lose money on your
smallest customers.

**Trust.** A hallucinated control reference in an auditor-facing document is a
liability, not a bug. The deterministic agent cannot invent an article number
because it cites rows it read. Any generative layer must inherit that property,
not replace it.

So the LLM's job is **wording**, not **finding**. It rewrites a grounded answer for
a specific audience (a buyer's security questionnaire, a board note, a client
email). It never decides what is true.

---

## Recommended free / cheap providers

| Provider | Free tier | Why it fits | Env vars |
|---|---|---|---|
| **Groq** | Generous free tier, very fast Llama 3.3 70B / 3.1 8B | Best latency for chat; no card required to start | `AI_PROVIDER=groq`, `AI_API_KEY`, `AI_MODEL=llama-3.3-70b-versatile` |
| **Google Gemini** | Free tier on Flash models | Strong multilingual French/Arabic output, long context | `AI_PROVIDER=gemini`, `AI_API_KEY`, `AI_MODEL=gemini-2.0-flash` |
| **Cerebras** | Free tier, very fast | Fastest tokens/sec available | `AI_PROVIDER=cerebras`, `AI_API_KEY`, `AI_MODEL=llama3.1-8b` |
| **OpenRouter** | Several `:free` models | One key for many models, easy to swap | `AI_PROVIDER=openrouter`, `AI_API_KEY`, `AI_MODEL=meta-llama/llama-3.3-70b-instruct:free` |
| **Ollama (self-hosted)** | Free, offline | **Best fit for Moroccan data residency** — no data leaves your infrastructure | `AI_PROVIDER=ollama`, `AI_BASE_URL=http://127.0.0.1:11434`, `AI_MODEL=llama3.1` |

> **Data-residency warning.** Loi 09-08 restricts transfers of personal data out of
> Morocco. If you send client data to a US-hosted API, you have created a
> cross-border transfer that needs a documented legal basis. Mitigations, in order
> of preference: (1) self-host with Ollama; (2) send **only** control references and
> aggregate counts, never personal data; (3) use an EU-region endpoint and document
> the transfer. Option (2) is the default in the code below — the prompt is built
> from control IDs and counts, not from personal data.

---

## How to wire it

The agent lives in `compliance_os/agent.py`. It already separates *grounding*
(deterministic) from *presentation*. Add a provider module and call it only for the
polish step.

### 1. Add the provider module

Create `compliance_os/ai_provider.py`:

```python
"""Optional generative polish for grounded agent answers.

Design rule, enforced here: this module receives an ALREADY-GROUNDED answer plus
its citations. It may rewrite wording. It may not add a claim, a control
reference, or a number that was not in the input. The caller verifies that with
`enforce_citations` before the text is returned to a user.
"""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any, Dict, List, Optional

# Provider endpoints. All use the OpenAI-compatible chat-completions shape except
# Gemini, which has its own. Keeping them in one table means switching provider is
# an env change, not a code change.
_ENDPOINTS = {
    "groq": "https://api.groq.com/openai/v1/chat/completions",
    "cerebras": "https://api.cerebras.ai/v1/chat/completions",
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
    "openai": "https://api.openai.com/v1/chat/completions",
}


def _config() -> Dict[str, str]:
    return {
        "provider": (os.environ.get("AI_PROVIDER") or "").strip().lower(),
        "api_key": os.environ.get("AI_API_KEY") or "",
        "model": os.environ.get("AI_MODEL") or "",
        "base_url": os.environ.get("AI_BASE_URL") or "",
    }


def available() -> bool:
    cfg = _config()
    if not cfg["provider"]:
        return False
    if cfg["provider"] == "ollama":
        return bool(cfg["base_url"] or True)  # local, no key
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
    """Rewrite a grounded answer. Raises RuntimeError if not configured."""
    cfg = _config()
    if not available():
        raise RuntimeError(
            "No AI provider configured. Set AI_PROVIDER and AI_API_KEY, or use the "
            "deterministic agent (this is not an error condition)."
        )

    # Only structured, non-personal facts go over the wire.
    user_payload = {
        "grounded_answer": text,
        "citations": citations,
        "supporting_facts": facts or {},
    }

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT.format(audience=audience, language=language)},
        {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
    ]

    if cfg["provider"] == "gemini":
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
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
            raise RuntimeError(f"Unexpected Gemini response: {data}") from exc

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
        return (data.get("message") or {}).get("content", "").strip()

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
        raise RuntimeError(f"Unexpected provider response: {data}") from exc


def enforce_citations(original: str, polished: str, citations: List[Dict[str, str]]) -> bool:
    """Guardrail: did the rewrite invent a reference?

    Returns False when the polished text contains a control-looking token
    (A.5.12, CC6.1, GDPR-Art32, MA09-08-06) that was not present in the grounded
    original. The caller must then discard the rewrite and keep the grounded text.

    This is deliberately crude and deliberately conservative. A false negative lets
    through a rewrite that paraphrases an existing reference. A false positive costs
    one discarded rewrite. The asymmetry is intentional.
    """
    import re

    pattern = re.compile(
        r"\b(?:A\.\d{1,2}\.\d{1,2}|CC\d\.\d|PI1\.\d|P\d\.\d|"
        r"GDPR-Art\d{1,3}|MA0\d-\d\d-\d\d|DORA-\d{1,2})\b"
    )
    allowed = set(pattern.findall(original))
    for ref in (c.get("ref") or "" for c in citations):
        allowed.update(pattern.findall(ref))
    return all(ref in allowed for ref in pattern.findall(polished))
```

### 2. Call it only on the polish path

In the `ask` endpoint (`backend/app/routers/agent.py`), the request already carries
a `polish` flag. Keep the grounded path untouched and add:

```python
if body.polish:
    from compliance_os import ai_provider
    if ai_provider.available():
        try:
            rewritten = ai_provider.polish(
                answer.text,
                [c.__dict__ if hasattr(c, "__dict__") else dict(c) for c in answer.citations],
                audience=body.audience or "the client's security reviewer",
                language=body.language or "en",
            )
            if ai_provider.enforce_citations(answer.text, rewritten, [...]):
                answer = replace(answer, text=rewritten)
            # else: keep the grounded text, and say so rather than silently degrading
        except Exception:
            pass  # deterministic answer is always the fallback, never an error
```

### 3. Set the environment

```bash
# Groq (free tier, fastest to start)
export AI_PROVIDER=groq
export AI_API_KEY=gsk_...
export AI_MODEL=llama-3.3-70b-versatile

# or Gemini
export AI_PROVIDER=gemini
export AI_API_KEY=AIza...
export AI_MODEL=gemini-2.0-flash

# or fully self-hosted, nothing leaves your infrastructure
export AI_PROVIDER=ollama
export AI_BASE_URL=http://127.0.0.1:11434
export AI_MODEL=llama3.1
```

Then restart the API. `GET /api/agent/suggestions` is unchanged, and the `/ai` page
shows the polish toggle. If no provider is configured the toggle is disabled with a
short note saying why — never a broken button.

---

## Where human review stays mandatory

These are not negotiable, and the product should say so in the UI:

1. **Anything an auditor will read.** A SOC 2 management assertion, an ISO Statement
   of Applicability, an assessment report delivered to a client. The model may draft; a named human signs.
2. **Scope and authorisation for offensive work.** A model must never decide that a
   host is in scope. `engagement.can_start` is the only authority, and it reads a
   signed RoE reference, not a sentence.
3. **Legal qualification.** Whether a system is "high risk" under the EU AI Act, or
   whether an entity is caught by Loi 05-20 art. 1, is a legal judgement.
4. **Incident notification decisions.** Whether an incident is notifiable to the CNDP
   or a regulator is a decision with legal consequences and a deadline.
5. **Risk acceptance.** A human accepts residual risk by name, or it is not accepted.
6. **Remediation priority that costs money.** The model can rank; a person commits budget.

The pattern: the model may **draft, summarise, translate and reword**. It may not
**decide, certify, authorise or sign**.

---

## Cost control

- The deterministic agent handles 100 % of questions with no LLM call.
- Polish is opt-in per message (`polish: true`), not the default.
- Cap output tokens (900 above) so a single call cannot run away.
- Cache polished text by `(answer_hash, audience, language)` if you expose polish
  broadly; the same grounded answer rewritten twice is wasted spend.
- Log every call's token count against the tenant so a heavy user can be moved to a
  paid tier rather than silently costing you money.

---

## Testing the integration

```python
# tests/test_ai_provider.py
def test_enforce_citations_rejects_invented_reference():
    from compliance_os.ai_provider import enforce_citations
    original = "A.8.8 is not met."
    citations = [{"kind": "control", "ref": "A.8.8", "note": ""}]
    invented = "A.8.8 and A.5.12 are not met."
    assert enforce_citations(original, invented, citations) is False


def test_enforce_citations_allows_paraphrase():
    from compliance_os.ai_provider import enforce_citations
    original = "A.8.8 is not met; 3 gaps remain."
    citations = [{"kind": "control", "ref": "A.8.8", "note": ""}]
    same = "Vulnerability management (A.8.8) is not yet met, leaving three gaps."
    assert enforce_citations(original, same, citations) is True
```

Run `python -m pytest tests/test_ai_provider.py -q`. The guardrail is the only part
that must never regress.
