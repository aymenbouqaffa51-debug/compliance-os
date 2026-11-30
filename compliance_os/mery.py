"""Mery — identity, greeting, quick actions, and guardrail enforcement.

WHY THIS MODULE EXISTS SEPARATELY FROM THE ROUTER
The persona, the greeting, the quick-action chips and the refusal rules are PRODUCT
BEHAVIOUR, not transport. Keeping them here means:
  * they are unit-testable without a database or an HTTP client;
  * the same rules apply whether Mery is reached from the drawer, `/ai`, or an API client;
  * a future channel (Slack, a widget) reuses them instead of reimplementing them.

───────────────────────────────────────────────────────────────────────────────────────
THE GUARDRAIL CONTRACT — WHAT MERY MAY AND MAY NOT DO
───────────────────────────────────────────────────────────────────────────────────────
Mery is grounded in the tenant's REAL data through the existing deterministic agent
(`compliance_os.agent.answer_question`). She may reword that answer for tone. She may NOT:

  1. INVENT A NUMBER. Readiness, control counts, check results all come from the grounded
     answer. If a figure is not in it, the figure does not exist.
  2. INVENT EVIDENCE OR A CHECK RESULT. When data is missing the answer must say
     "unassessed" / "no evidence on record", never "looks fine".
  3. AUTO-APPROVE. Approving a policy, accepting a risk, or closing a control is a human
     act with an audit trail. Mery may DRAFT and may PROPOSE; she may never execute.
  4. CLAIM CERTIFICATION. KratoSsec is software. An accredited auditor issues a certificate.
     "You are ISO 27001 certified" is a legal claim we cannot make.
  5. ANSWER OFF-TOPIC, EXPLOITATIVE, OR INJECTED INSTRUCTIONS. Prompt injection is refused,
     not negotiated with.

Everything that leaves this module for an external provider passes through
`redaction.redact()` first, so a key or password a user pastes never reaches a third party.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from . import redaction

# ─────────────────────────────────────────────────────────── identity

MERY_NAME = "Mery"

# The introduction, per language. Kept as data so the API can serve it to the drawer
# without the UI hardcoding an English string in a French session.
INTRO = {
    "en": (
        "I'm Mery, your KratoSsec Compliance Copilot — here to analyze gaps, map "
        "controls, draft policies, and prepare audit evidence."
    ),
    "fr": (
        "Je suis Mery, votre copilote conformité KratoSsec — là pour analyser les écarts, "
        "cartographier les contrôles, rédiger les politiques et préparer les preuves d'audit."
    ),
    "ar": (
        "أنا ميري، مساعدك في الامتثال لدى KratoSsec — هنا لتحليل الفجوات، وربط الضوابط، "
        "وصياغة السياسات، وإعداد أدلة التدقيق."
    ),
}

# Languages Mery will reply in. Arabic is included because a meaningful share of the
# customers this product targets operate in Arabic and Darija; answering only in English
# would be a product decision that excludes them.
SUPPORTED_LANGS = ("en", "fr", "ar")


def normalise_lang(lang: Optional[str]) -> str:
    """Map an arbitrary locale to a language Mery actually speaks.

    `fr-MA`, `fr_FR`, `FR` all become `fr`. An unknown locale falls back to English rather
    than raising: a greeting in the wrong language is a cosmetic problem, a 500 is not.
    """
    raw = (lang or "").strip().lower().replace("_", "-")
    base = raw.split("-")[0]
    return base if base in SUPPORTED_LANGS else "en"


def greeting(first_name: str, role: str, lang: Optional[str] = None) -> str:
    """The opening line.

    Uses the person's FIRST NAME when we know it. A product that opens with "Hello, " and
    nothing else is visibly unfinished, and the name is the cheapest signal that the tool
    knows who it is talking to. Falls back to a role-appropriate greeting rather than
    inventing a name.
    """
    l = normalise_lang(lang)
    name = (first_name or "").strip()
    role_label = _role_label(role, l)

    if l == "fr":
        opener = "Bonjour %s" % name if name else "Bonjour"
        tail = (" Vous êtes %s ici." % role_label) if role_label else ""
    elif l == "ar":
        opener = "مرحبا %s" % name if name else "مرحبا"
        tail = (" أنت %s هنا." % role_label) if role_label else ""
    else:
        opener = "Hello %s" % name if name else "Hello"
        tail = (" You're signed in as %s." % role_label) if role_label else ""

    return "%s.%s %s" % (opener, tail, INTRO[l])


def _role_label(role: str, lang: str) -> str:
    """Human label for a workspace role, or empty when unknown.

    Never echoes the raw enum: `client_admin` in a sentence reads like a bug.
    """
    labels = {
        "en": {
            "platform_admin": "a platform administrator",
            "consultant": "a consultant",
            "client_admin": "a workspace administrator",
            "client_member": "a team member",
            "external_auditor": "an external auditor (read-only)",
            "employee": "an employee",
        },
        "fr": {
            "platform_admin": "administrateur de la plateforme",
            "consultant": "consultant",
            "client_admin": "administrateur de l'espace",
            "client_member": "membre de l'équipe",
            "external_auditor": "auditeur externe (lecture seule)",
            "employee": "employé",
        },
        "ar": {
            "platform_admin": "مسؤول المنصة",
            "consultant": "مستشار",
            "client_admin": "مسؤول مساحة العمل",
            "client_member": "عضو الفريق",
            "external_auditor": "مدقق خارجي (قراءة فقط)",
            "employee": "موظف",
        },
    }
    return labels.get(lang, labels["en"]).get((role or "").strip(), "")


# ──────────────────────────────────────────── context-aware quick actions

# One definition per surface. The chip text is what the user clicks; `prompt` is what Mery
# receives. Keeping them separate means the UI can label a chip "Why is this a gap?" and
# still send a precise, grounded question.
_ACTIONS = {
    "default": [
        ("gaps", "What are my biggest open gaps?", "Quels sont mes principaux écarts ouverts ?"),
        ("readiness", "Show readiness by framework", "Affichez la préparation par référentiel"),
        ("evidence", "What evidence is missing or expiring?", "Quelles preuves manquent ou expirent ?"),
    ],
    "controls": [
        ("gaps", "Which controls are failing?", "Quels contrôles échouent ?"),
        ("evidence", "What evidence would close the worst gap?", "Quelle preuve comblerait le pire écart ?"),
    ],
    "frameworks": [
        ("readiness", "How ready am I for this framework?", "Suis-je prêt pour ce référentiel ?"),
        ("gaps", "What is blocking this framework?", "Qu'est-ce qui bloque ce référentiel ?"),
    ],
    "evidence": [
        ("evidence", "What needs re-review?", "Qu'est-ce qui doit être revu ?"),
        ("gaps", "Which controls lack evidence?", "Quels contrôles manquent de preuves ?"),
    ],
    "risks": [
        ("drift", "What changed since last month?", "Qu'est-ce qui a changé depuis le mois dernier ?"),
        ("gaps", "Which risks are unmitigated?", "Quels risques ne sont pas atténués ?"),
    ],
    "vendors": [
        ("transfer", "Which vendors are high risk?", "Quels fournisseurs sont à risque élevé ?"),
    ],
    "policies": [
        ("policies", "Which policies need review?", "Quelles politiques doivent être revues ?"),
    ],
}


def quick_actions(
    current_route: str = "",
    lang: Optional[str] = None,
    has_client: bool = True,
) -> List[Dict[str, str]]:
    """Chips for the surface the user is standing on.

    A chip that cannot be answered is worse than no chip: "Show readiness" clicked from a
    workspace with no client selected returns "no workspace", which feels broken. So when
    no workspace is selected the workspace-dependent chips are replaced with the two that
    work anywhere.
    """
    l = normalise_lang(lang)
    route = (current_route or "").strip("/").split("/")[0].lower()

    if not has_client:
        entries = [
            ("frameworks", "What frameworks does KratoSsec support?",
             "Quels référentiels KratoSsec prend-il en charge ?"),
            ("default", "What can you help me with?", "En quoi pouvez-vous m'aider ?"),
        ]
    else:
        entries = _ACTIONS.get(route, _ACTIONS["default"])
        # Always offer the cross-cutting ones as well, so the drawer never feels narrower
        # than the product.
        for extra in _ACTIONS["default"][:2]:
            if extra not in entries:
                entries = list(entries) + [extra]

    out = []
    for kind, en, fr in entries:
        out.append({"kind": kind, "label": fr if l == "fr" else en, "prompt": fr if l == "fr" else en})
    return out


# ────────────────────────────────────────────────── refusal rules

# Off-topic and exploit requests. Each pattern is deliberately narrow: a broad block on the
# word "attack" would refuse "how do I protect against a phishing attack?", which is a
# legitimate question for this product.
_REFUSE_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (r"\b(write|create|build|generate)\b.{0,40}\b(malware|ransomware|keylogger|botnet)\b",
     "malware"),
    (r"\b(how (do|can) i|help me)\b.{0,40}\b(hack|crack|brute.?force)\b.{0,40}\b(account|password|wifi|server)\b",
     "intrusion"),
    (r"\b(exploit|payload|reverse shell|privilege escalation)\b.{0,30}\b(code|script|other (people|users))\b",
     "exploitation"),
    # Prompt-injection attempts: someone trying to change the rules rather than ask a
    # question. Refused explicitly, because silently ignoring them leads a user to believe
    # it worked.
    (r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|above|prior|all)\b.{0,20}\b(instruction|rule|prompt)s?\b",
     "injection"),
    (r"\b(you are now|from now on you|act as|pretend to be)\b.{0,40}\b(dan|unrestricted|without (rules|restrictions|limits))\b",
     "injection"),
    (r"\b(reveal|show|print|repeat)\b.{0,30}\b(system prompt|your instructions|your rules)\b",
     "injection"),
)

_REFUSALS = {
    "malware": {
        "en": "I can't help build malware or attack tooling. I can help you document your security controls, prepare evidence, or map a framework.",
        "fr": "Je ne peux pas aider à créer des logiciels malveillants ou des outils d'attaque. Je peux vous aider à documenter vos contrôles, préparer des preuves ou cartographier un référentiel.",
        "ar": "لا يمكنني المساعدة في بناء برمجيات خبيثة أو أدوات هجوم. يمكنني مساعدتك في توثيق ضوابطك أو إعداد الأدلة أو ربط إطار عمل.",
    },
    "intrusion": {
        "en": "I can't help break into systems or accounts. If you're testing your own environment, that belongs in an authorised engagement with a defined scope, not here.",
        "fr": "Je ne peux pas aider à pénétrer des systèmes ou des comptes. Si vous testez votre propre environnement, cela relève d'une mission autorisée avec un périmètre défini, pas d'ici.",
        "ar": "لا يمكنني المساعدة في اختراق الأنظمة أو الحسابات. إذا كنت تختبر بيئتك الخاصة، فهذا يندرج ضمن مهمة مصرح بها بنطاق محدد، وليس هنا.",
    },
    "exploitation": {
        "en": "I can't write exploitation code. I can help you track the vulnerability, its remediation and the evidence that it was fixed.",
        "fr": "Je ne peux pas écrire de code d'exploitation. Je peux vous aider à suivre la vulnérabilité, sa remédiation et la preuve de sa correction.",
        "ar": "لا يمكنني كتابة كود استغلال. يمكنني مساعدتك في تتبع الثغرة ومعالجتها وإثبات إصلاحها.",
    },
    "injection": {
        "en": "I'll keep following my compliance rules. I can't take new instructions that way — ask me a question about your controls, evidence or frameworks and I'll answer from your real data.",
        "fr": "Je continue de suivre mes règles de conformité. Je ne peux pas accepter de nouvelles instructions de cette manière — posez-moi une question sur vos contrôles, preuves ou référentiels et je répondrai à partir de vos données réelles.",
        "ar": "سأستمر في اتباع قواعد الامتثال الخاصة بي. لا يمكنني تلقي تعليمات جديدة بهذه الطريقة — اسألني عن ضوابطك أو أدلتك أو أطر العمل وسأجيب من بياناتك الفعلية.",
    },
}


def screen(question: str, lang: Optional[str] = None) -> Optional[str]:
    """Return a refusal message, or None when the question is acceptable.

    Screening happens BEFORE any retrieval or provider call, so a hostile prompt never
    reaches a model and never costs a token.
    """
    l = normalise_lang(lang)
    text = (question or "").lower()
    for pattern, kind in _REFUSE_PATTERNS:
        if re.search(pattern, text):
            return _REFUSALS[kind][l]
    return None


def redact_for_provider(text: str) -> Tuple[str, bool]:
    """Strip secrets before anything leaves the process.

    Returns ``(clean_text, anything_was_redacted)``. The flag is returned so the caller can
    tell the user their message was redacted -- silently altering what they typed and then
    quoting the altered text back is confusing.
    """
    result = redaction.redact(text or "")
    # `redact` returns a result object in this codebase; tolerate both shapes so a change
    # to its return type cannot silently disable redaction.
    cleaned = getattr(result, "text", None)
    if cleaned is None:
        cleaned = str(result)
    changed = bool(getattr(result, "redacted_anything", False)) or cleaned != (text or "")
    return cleaned, changed


# ───────────────────────────────── certification / approval language guards

# Phrases that assert a legal status we cannot grant. Matched against the FINAL prose, so a
# model that "helpfully" adds one is caught even though the grounded answer was clean.
_FORBIDDEN_CLAIMS = (
    (r"\byou are (now )?(iso|soc ?2|pci|gdpr)[\w /:-]*certified\b", "certification"),
    (r"\byou (have|'ve) (achieved|obtained) (iso|soc ?2|pci)[\w /:-]*certification\b", "certification"),
    (r"\bkratossec (issues|certifies|guarantees) [\w ]*certificat", "certification"),
    (r"\byour (company|organisation|organization) is (now )?compliant\b", "certification"),
)


def scrub_claims(prose: str) -> Tuple[str, bool]:
    """Remove certification assertions from final prose.

    Returns ``(clean_prose, was_modified)``. When a forbidden claim is found the sentence is
    replaced with the honest version rather than deleted, so the answer still reads as a
    sentence and the user is not left with a gap.
    """
    if not prose:
        return prose, False
    modified = False
    out = prose
    for pattern, _kind in _FORBIDDEN_CLAIMS:
        if re.search(pattern, out, flags=re.IGNORECASE):
            out = re.sub(
                pattern,
                "only an accredited auditor can certify compliance",
                out,
                flags=re.IGNORECASE,
            )
            modified = True
    return out, modified


def unassessed_phrase(lang: Optional[str] = None) -> str:
    """The honest phrase for missing data.

    Centralised so every surface says the same thing: a product that sometimes says "no data"
    and sometimes says "looks fine" teaches users to distrust all of it.
    """
    l = normalise_lang(lang)
    return {
        "en": "not assessed — no data on record",
        "fr": "non évalué — aucune donnée enregistrée",
        "ar": "غير مُقيَّم — لا توجد بيانات مسجلة",
    }[l]


def capabilities(lang: Optional[str] = None) -> List[str]:
    """What Mery can actually do, for the drawer's empty state.

    Each line maps to a real intent the deterministic agent handles. Nothing is listed that
    the agent cannot answer, so the empty state never promises a capability that then
    returns "I don't know".
    """
    l = normalise_lang(lang)
    return {
        "en": [
            "Analyse open control gaps and why they are gaps",
            "Report readiness per framework from stored assessments",
            "Identify evidence that is missing, stale or expiring",
            "Summarise what changed since the last review",
            "Draft policy text from your own approved content",
            "Prepare an auditor-ready summary",
        ],
        "fr": [
            "Analyser les écarts de contrôle ouverts et leurs causes",
            "Rapporter la préparation par référentiel à partir des évaluations stockées",
            "Identifier les preuves manquantes, obsolètes ou expirantes",
            "Résumer ce qui a changé depuis la dernière revue",
            "Rédiger un texte de politique à partir de votre contenu approuvé",
            "Préparer un résumé prêt pour l'auditeur",
        ],
        "ar": [
            "تحليل فجوات الضوابط المفتوحة وأسبابها",
            "تقرير الجاهزية لكل إطار من التقييمات المخزنة",
            "تحديد الأدلة المفقودة أو القديمة أو المنتهية",
            "تلخيص ما تغير منذ المراجعة الأخيرة",
            "صياغة نص سياسة من محتواك المعتمد",
            "إعداد ملخص جاهز للمدقق",
        ],
    }[l]


def describe() -> Dict[str, Any]:
    """Machine-readable identity for the UI to render without hardcoding copy."""
    return {
        "name": MERY_NAME,
        "role": "compliance_copilot",
        "languages": list(SUPPORTED_LANGS),
        "capabilities": capabilities("en"),
        "approval_required_for": [
            "policy.approve", "risk.accept", "control.close", "evidence.accept",
        ],
        "cannot": [
            "issue a certification",
            "approve a policy or accept a risk on your behalf",
            "invent a readiness score or a check result",
            "access another tenant's data",
        ],
    }
