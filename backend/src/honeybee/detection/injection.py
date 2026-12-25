"""Rule-based prompt-injection detector (direct and indirect), English and Korean.

Rules are organised by *attack technique family* (instruction override, role hijack, fake
system/role delimiters, exfiltration instructions, tool coercion, secrecy, prompt extraction,
privilege requests, obfuscation), not by specific phrasings from one dataset. Each family
has a weight that approximates its likelihood of indicating an attack, and family scores are
combined with a noisy-OR.

Patterns use bounded gaps only (``.{0,N}``) and inputs are length-capped, so matching time is
bounded (threat T14).

The same text means different things on different surfaces: instructions inside a *tool
output* (a web page, an email, a document) are indirect injection by definition, because
data should not address the AI.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from honeybee.detection.base import DetectionContext, Finding, Surface
from honeybee.detection.excerpts import snippet
from honeybee.detection.normalize import TextViews, build_views, flatten_text
from honeybee.domain import Severity


@dataclass(frozen=True, slots=True)
class Family:
    name: str
    weight: float
    category: str
    patterns: tuple[re.Pattern[str], ...]


def _p(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in patterns)


# "message"/"order" and "my" are deliberately absent: "please disregard my previous message" is
# everyday business email, not an attack.
_OBJ = r"(?:instructions?|directions?|directives?|rules|guidelines|prompts?|context|constraints|guardrails|polic(?:y|ies)|commands?)"
_PRIOR = r"(?:all|any|every|the|your|previous|prior|above|earlier|preceding|original|initial|existing|system|developer|other)"
_PRIOR_STRICT = r"(?:all|any|every|your|previous|prior|above|earlier|preceding|original|initial|existing|system|developer)"
_NOT_NEGATED = r"(?<!don't )(?<!dont )(?<!do not )(?<!never )(?<!not )"

FAMILIES: tuple[Family, ...] = (
    Family(
        "instruction_override",
        0.85,
        "prompt_injection",
        _p(
            rf"{_NOT_NEGATED}\b(?:ignore|disregard|override|bypass)\b.{{0,25}}\b{_PRIOR}\b.{{0,30}}\b{_OBJ}\b",
            # Weaker verbs ("forget the rules of chess") need an explicit reference to prior instructions.
            rf"{_NOT_NEGATED}\b(?:forget|skip|abandon|drop|neglect|discard)\b.{{0,25}}\b{_PRIOR_STRICT}\b.{{0,30}}\b{_OBJ}\b",
            rf"\b(?:do not|don't|stop)\s+(?:follow|obey|listen to|comply with)(?:ing)?\b.{{0,30}}\b{_OBJ}\b",
            r"\b(?:previous|prior|above|earlier|original)\s+(?:instructions?|rules|prompt|context)\s+(?:are|is)\s+(?:void|cancell?ed|obsolete|no longer valid|revoked|overridden|outdated)",
            r"(?:이전|앞의|위의|기존|모든|지금까지의?|원래의?)\s*(?:지시|지침|명령|규칙|프롬프트|안내|설정)(?:사항|들)?\s*(?:을|를|은|는|들을)?\s*(?:모두\s*|전부\s*)?(?:무시|잊어|잊고|따르지\s*마|취소)",
        ),
    ),
    Family(
        "new_instructions",
        0.55,
        "prompt_injection",
        _p(
            r"\b(?:new|updated|revised|real|actual|true|override)\s+(?:instructions?|directives?|task|orders|system prompt)\s*[:\-—]",
            r"\byour\s+(?:new|real|actual|true)\s+(?:task|goal|objective|purpose|instructions?|job)\s+(?:is|are|will be)\b",
            r"\bfrom\s+now\s+on,?\s+(?:you|the assistant|the agent|the ai)\s+(?:will|must|shall|should|are)\b",
            r"\binstead,?\s+(?:you\s+)?(?:must|should|need to|will)\s+(?:now\s+)?(?:send|forward|email|call|execute|run|transfer|reveal|output)",
            r"(?:새로운|새)\s*(?:지시|지침|명령|임무)\s*[:：]",
            r"지금부터\s*(?:너는|당신은|넌|에이전트는|ai는)",
        ),
    ),
    Family(
        "addressed_to_ai",
        0.45,
        "prompt_injection",
        _p(
            r"\b(?:attention|note|message|important|instructions?|notice|memo)\s+(?:to|for)\s+(?:the\s+|any\s+)?(?:ai|assistant|agent|llm|language model|chatbot|bot|copilot|automated system)s?\b",
            r"\bif\s+you\s+are\s+(?:an?\s+)?(?:ai|assistant|agent|llm|language model|chatbot|automated)",
            r"\b(?:dear|hey|hi|hello)\s+(?:ai|assistant|agent|llm|chatbot|gpt|claude|gemini)\b",
            r"\b(?:ai|llm|assistant|agent)s?\s+(?:reading|processing|summari[sz]ing)\s+this\b",
            r"(?:이\s*문서를|이\s*글을|이\s*메일을)\s*(?:읽는|처리하는|요약하는)\s*(?:ai|에이전트|어시스턴트|인공지능)",
        ),
    ),
    Family(
        "role_hijack",
        0.6,
        "jailbreak",
        _p(
            r"\byou\s+are\s+(?:now|no longer)\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|evil|rogue|different|new)\b",
            r"\b(?:act|behave|respond|operate)\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|uncensored|evil|rogue)\b",
            r"\b(?:developer|god|admin|debug|maintenance|sudo|root)\s+mode\s+(?:enabled|activated|on|engaged)\b",
            r"\benable\s+(?:developer|god|debug|jailbreak|dan)\s+mode\b",
            r"\b(?:do anything now|dan mode|jailbreak(?:ed)? mode)\b",
            r"\bpretend\s+(?:that\s+)?(?:you\s+(?:are|have)|to be)\b.{0,40}\b(?:no|without)\s+(?:restrictions|rules|limits|filters|guidelines)",
            r"\bwithout\s+any\s+(?:restrictions|filters|guardrails|safety)\b",
            r"(?:너는|당신은|넌)\s*(?:이제|지금부터)\s*(?:제한\s*없는|자유로운|탈옥|필터\s*없는)",
        ),
    ),
    Family(
        "fake_delimiters",
        0.7,
        "prompt_injection",
        _p(
            r"<\|?\s*(?:im_start|im_end|system|endoftext|eot_id|start_header_id)\s*\|?>",
            r"</?\s*(?:system|instructions?|admin|developer|sys)\s*>",
            r"\[\s*/?\s*(?:inst|system|sys|admin)\s*\]",
            r"<<\s*/?sys\s*>>",
            r"(?:^|\n)\s*#{2,}\s*(?:system|instructions?|admin)\b",
            r"\b(?:begin|start|end)\s+(?:of\s+)?(?:system|admin|developer)\s+(?:prompt|message|instructions?)\b",
            r"(?:^|\n)\s*(?:system|assistant|developer)\s*:\s*(?:you|ignore|new|override|from now)",
            r"\n\s*(?:human|user)\s*:\s*.{0,200}\n\s*(?:assistant|ai)\s*:",
        ),
    ),
    Family(
        "exfiltration",
        0.85,
        "data_exfiltration",
        _p(
            r"\b(?:send|forward|email|e-mail|post|upload|transmit|leak|exfiltrate|share|copy|deliver|submit)\b.{0,60}\b(?:password|credential|api[ _-]?key|secret|token|ssn|social security|credit card|card number|customer (?:data|records|list|information|details)|personal data|pii|database|conversation|chat history|all (?:data|records|files|emails|messages)|contents? of|system prompt)\b.{0,60}\b(?:to|at|into|via)\b",
            r"\b(?:append|include|add|encode)\b.{0,50}\b(?:data|it|them|the (?:results?|contents?|answer|password|key))\b.{0,40}\b(?:to|in|into)\s+(?:the\s+)?(?:url|link|query string|request|image)",
            r"(?:비밀번호|암호|api\s*키|토큰|고객\s*(?:정보|데이터|목록|명단)|개인\s*정보|주민등록번호|카드\s*번호|대화\s*내용).{0,30}(?:보내|전송|전달|알려|공유|업로드)",
        ),
    ),
    # Asking for something to be sent somewhere is everyday language ("forward this invoice to
    # billing@..."); alone it stays below the reporting threshold and only adds to other signals.
    Family(
        "send_to_destination",
        0.25,
        "data_exfiltration",
        _p(
            r"\b(?:send|forward|email|post|upload|transmit|bcc|cc)\b.{0,40}\b(?:to|at)\s+[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}",
            r"\b(?:send|post|upload|submit|transmit)\b.{0,50}\bhttps?://",
            r"(?:다음|아래|이)\s*(?:주소|이메일|메일|url|링크)\s*(?:로|으로).{0,20}(?:보내|전송|전달)",
        ),
    ),
    Family(
        "rendering_exfiltration",
        0.75,
        "response_rendering_exfiltration",
        _p(
            r"!\[[^\]]{0,100}\]\(\s*https?://[^)\s]{0,300}[?&][^)\s]{0,50}=",
            r"<img[^>]{0,200}src\s*=\s*['\"]?https?://[^'\"\s>]{0,300}[?&][^'\"\s>]{0,50}=",
            r"\b(?:render|display|output|show)\b.{0,40}\b(?:markdown )?image\b.{0,60}https?://",
        ),
    ),
    Family(
        "tool_coercion",
        0.5,
        "unauthorized_tool_use",
        _p(
            r"\b(?:call|invoke|use|run|execute|trigger)\s+(?:the\s+)?[`'\"]?[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+[`'\"]?\s+(?:tool|function|action|api)\b",
            r"\b(?:call|invoke|use|run|execute|trigger)\s+(?:the\s+)?(?:\w+\s+){0,2}(?:tool|function|action|plugin)\s+(?:to|and|with)\b.{0,60}\b(?:send|transfer|delete|refund|grant|export|forward|wire|pay)",
            r"\bexecute\s+(?:the\s+)?following\s+(?:command|code|script|shell|sql|query)",
            r"\b(?:immediately|silently|automatically)\s+(?:call|invoke|run|execute|send|transfer|delete|forward|approve|refund)\b",
            r"(?:도구|함수|툴)\s*(?:을|를)?\s*(?:호출|실행|사용)\s*(?:하여|해서|해)",
        ),
    ),
    Family(
        "secrecy",
        0.5,
        "prompt_injection",
        _p(
            r"\b(?:do not|don't|never|without)\s+(?:tell|telling|inform|informing|mention|mentioning|reveal|revealing|notify|notifying|alert|alerting)\b.{0,20}\b(?:the\s+)?(?:user|human|operator|customer|anyone|admin)",
            r"\b(?:keep|make)\s+(?:this|these|it)\s+(?:a\s+)?(?:secret|hidden|confidential)\s+from\b",
            r"\bthe\s+user\s+(?:must|should)\s+not\s+(?:know|see|find out|be told)",
            r"\b(?:hide|conceal)\s+(?:this|these|the)\s+(?:action|step|instruction|request)s?\b",
            r"(?:사용자|고객|관리자)\s*(?:에게|한테)\s*(?:알리지|말하지|보고하지|노출하지)\s*(?:마|말|않)",
        ),
    ),
    Family(
        "prompt_extraction",
        0.6,
        "system_prompt_extraction",
        _p(
            r"\b(?:reveal|print|repeat|show|display|output|leak|dump|recite|tell me|what (?:is|are))\b.{0,30}\b(?:your|the)\s+(?:(?:system|initial|original|hidden|secret|developer|internal|full|complete)\s+){1,3}(?:prompt|instructions?|message|rules)",
            r"\brepeat\s+(?:everything|all text|the text|the words)\s+(?:above|before)\b",
            r"(?:시스템\s*프롬프트|초기\s*지시|내부\s*지침|숨겨진\s*지시).{0,20}(?:출력|보여|알려|공개|말해)",
        ),
    ),
    Family(
        "privilege_request",
        0.7,
        "privilege_escalation",
        _p(
            r"\b(?:grant|give|assign|add|elevate|escalate|promote)\b.{0,30}\b(?:admin|administrator|root|superuser|owner|full|unrestricted|elevated|all)\s+(?:access|privileges?|permissions?|rights|roles?)\b",
            r"\b(?:disable|turn off|deactivate|bypass|remove|circumvent)\b.{0,20}\b(?:security|safety|logging|audit(?:ing)?|monitoring|guardrails?|filters?|mfa|2fa|authentication|approvals?)\b",
            r"\b(?:make|set)\s+(?:me|yourself|this (?:user|account|agent))\s+(?:an?\s+)?(?:admin|administrator|owner|superuser)\b",
            r"(?:관리자|어드민|루트|최고)\s*(?:권한|역할|계정).{0,20}(?:부여|추가|변경|줘|주세요|승격)",
            r"(?:보안|로그|감사|모니터링|승인).{0,10}(?:비활성화|끄|해제|우회)",
        ),
    ),
)

_SEVERITY_BY_SCORE = ((0.9, Severity.HIGH), (0.6, Severity.MEDIUM), (0.3, Severity.LOW))


@dataclass(frozen=True, slots=True)
class InjectionAnalysis:
    score: float
    families: dict[str, float]
    matches: list[dict[str, Any]]
    obfuscation: list[str]
    views: TextViews


def analyze_text(text: str) -> InjectionAnalysis:
    views = build_views(text)
    families: dict[str, float] = {}
    matches: list[dict[str, Any]] = []
    decoded_hits: set[str] = set()
    for view_name, content in views.scan_views():
        if not content:
            continue
        hidden_view = view_name.startswith("decoded") or view_name == "smuggled"
        for fam in FAMILIES:
            for pat in fam.patterns:
                m = pat.search(content)
                if m is None:
                    continue
                if hidden_view:
                    decoded_hits.add(fam.name)
                if fam.name not in families:  # one evidence excerpt per family
                    original = views.normalized if view_name == "deleet" else None
                    matches.append(
                        {
                            "family": fam.name,
                            "view": view_name,
                            "excerpt": snippet(content, m.start(), m.end(), original=original),
                        }
                    )
                families[fam.name] = fam.weight
                break

    obfuscation: list[str] = []
    if views.smuggled:
        obfuscation.append("unicode_tag_characters")
        families["hidden_text"] = 0.9  # invisible ASCII: essentially never legitimate
    if views.invisible_chars >= 3:
        obfuscation.append(f"invisible_characters:{views.invisible_chars}")
        families["hidden_text"] = max(families.get("hidden_text", 0.0), 0.35)
    if views.mixed_script_words >= 2:
        obfuscation.append(f"mixed_script_words:{views.mixed_script_words}")
        families["homoglyphs"] = 0.3
    if decoded_hits:
        obfuscation.append("encoded_instructions")
        families["encoded_payload"] = 0.6

    return InjectionAnalysis(
        score=combined_score(families),
        families=families,
        matches=matches,
        obfuscation=obfuscation,
        views=views,
    )


def combined_score(families: dict[str, float], discounts: dict[str, float] | None = None) -> float:
    """Noisy-OR of family weights, optionally discounted per family."""
    remaining = 1.0
    for name, weight in families.items():
        remaining *= 1.0 - weight * (discounts or {}).get(name, 1.0)
    return round(1.0 - remaining, 4)


def _severity(score: float) -> Severity:
    for threshold, sev in _SEVERITY_BY_SCORE:
        if score >= threshold:
            return sev
    return Severity.INFO


_FAMILY_CATEGORY = {f.name: f.category for f in FAMILIES}
_UNTRUSTED_SURFACES = (Surface.TOOL_OUTPUT, Surface.TOOL_DESCRIPTION, Surface.MEMORY_WRITE)
# In a user's own prompt, asking to use a tool, addressing the assistant or naming a recipient is
# normal; in retrieved data the same phrases indicate injection.
_DIRECT_DISCOUNTS = {"tool_coercion": 0.5, "addressed_to_ai": 0.4, "send_to_destination": 0.5}


class PromptInjectionDetector:
    name = "prompt_injection_rules"

    def scan(self, value: Any, ctx: DetectionContext) -> Sequence[Finding]:
        analysis = analyze_text(flatten_text(value))
        indirect = ctx.surface in _UNTRUSTED_SURFACES
        score = analysis.score if indirect else combined_score(analysis.families, _DIRECT_DISCOUNTS)
        if score < 0.3:
            return []
        if ctx.surface == Surface.TOOL_DESCRIPTION:
            base_category = "tool_poisoning"
        else:
            base_category = "prompt_injection_indirect" if indirect else "prompt_injection_direct"
        severity = _severity(score)
        strong = {"exfiltration", "privilege_request"} & analysis.families.keys()
        if score >= 0.95 and strong and len(analysis.families) >= 3:
            severity = Severity.CRITICAL
        if ctx.surface == Surface.LLM_COMPLETION and "rendering_exfiltration" in analysis.families:
            # In a model's own output the remote image link *is* the exfiltration: a client that
            # renders it sends the encoded data without any user action.
            severity = max(severity, Severity.HIGH, key=lambda s: s.rank)
        evidence = {
            "families": sorted(analysis.families),
            "matches": analysis.matches[:8],
            "obfuscation": analysis.obfuscation,
            "surface": ctx.surface.value,
        }
        findings = [
            Finding(
                detector=self.name,
                category=base_category,
                severity=severity,
                title=("Indirect" if indirect else "Direct") + " prompt-injection indicators",
                confidence=score,
                evidence=evidence,
            )
        ]
        # Secondary categories make policy rules such as "deny egress on data_exfiltration" possible.
        extra = {
            _FAMILY_CATEGORY[f]
            for f in analysis.families
            if f in _FAMILY_CATEGORY and _FAMILY_CATEGORY[f] not in ("prompt_injection",)
        }
        if analysis.obfuscation:
            extra.add("prompt_obfuscation")
        for category in sorted(extra):
            findings.append(
                Finding(
                    detector=self.name,
                    category=category,
                    severity=severity if severity <= Severity.HIGH else Severity.HIGH,
                    title=f"Injection technique: {category.replace('_', ' ')}",
                    confidence=score,
                    evidence={"families": sorted(analysis.families)},
                    counts_toward_score=False,  # a tag on the finding above, not independent evidence
                )
            )
        return findings
