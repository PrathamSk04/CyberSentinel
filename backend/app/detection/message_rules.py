import re
from dataclasses import dataclass

from app.detection.risk_contract import EvidenceItem, SeverityLevel


@dataclass(frozen=True)
class RuleDefinition:
    category: str
    title: str
    severity: SeverityLevel
    weight: int
    patterns: tuple[re.Pattern[str], ...]
    explanation: str
    recommendation: str
    max_matches_counted: int = 2


def _rx(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE | re.UNICODE) for p in patterns)


# Curated rules covering English + common Hinglish / Hindi / Marathi scam cues.
# Every match records exact character offsets so the UI highlights ONLY real text.
MESSAGE_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        category="otp_request",
        title="OTP or verification code request",
        severity="high",
        weight=35,
        patterns=_rx(
            r"\b(?:share|send|enter|provide|tell|forward|confirm|verify)\b.{0,28}\b(?:otp|one[- ]time password|verification code|security code|6[- ]digit code)\b",
            r"\b(?:otp|one[- ]time password)\b.{0,20}\b(?:required|needed|immediately|fast|now|please|bhej|bhejo|dijiye|dyava|pathva)\b",
            r"(?:ओटीपी|वन[- ]टाइम पासवर्ड).{0,25}(?:शेयर|बताएं|भेजें|सांगा|पाठवा|दें|द्या)",
        ),
        explanation=(
            "Legitimate banks, government offices, and companies never ask you to share an OTP "
            "by message, email, or phone call. Attackers use OTPs to take over accounts or approve payments."
        ),
        recommendation="Never share any OTP or verification code with anyone, even if they claim to be customer support.",
        max_matches_counted=1,
    ),
    RuleDefinition(
        category="password_request",
        title="Password, PIN, or CVV request",
        severity="high",
        weight=35,
        patterns=_rx(
            r"\b(?:share|send|enter|confirm|reset|provide|tell|update)\b.{0,28}\b(?:password|passcode|mpin|upi pin|atm pin|cvv|card pin|login details|credentials)\b",
            r"\b(?:cvv|mpin|upi pin|atm pin)\b.{0,18}\b(?:verify|confirm|required|enter|bhej|batao)\b",
            r"(?:पासवर्ड|पिन|सीवीवी).{0,25}(?:बताएं|भेजें|सांगा|पाठवा|दर्ज)",
        ),
        explanation=(
            "The message asks for secret credentials (password, PIN, or CVV) that give direct access "
            "to your account or payment card."
        ),
        recommendation="Do not enter or reply with passwords, PINs, or CVV numbers. Navigate directly to the official app or website instead.",
        max_matches_counted=1,
    ),
    RuleDefinition(
        category="confidential_info",
        title="Request for sensitive personal or KYC details",
        severity="high",
        weight=26,
        patterns=_rx(
            r"\b(?:update|verify|submit|complete|send|upload)\b.{0,24}\b(?:kyc|pan card|pan number|aadhaar|aadhar|card number|bank account number|debit card|credit card|ssn|social security)\b",
            r"\b(?:kyc)\b.{0,18}\b(?:expired|suspended|blocked|pending|incomplete|update)\b",
            r"(?:केवाईसी|आधार|पैन कार्ड).{0,25}(?:अपडेट|पडताळणी|सत्यापित|बंद|निलंबित)",
        ),
        explanation=(
            "Phishing campaigns frequently impersonate KYC or identity verification requests to harvest "
            "government IDs and banking details."
        ),
        recommendation="Complete KYC or ID updates only inside your official bank branch or verified official mobile app.",
        max_matches_counted=1,
    ),
    RuleDefinition(
        category="urgency_pressure",
        title="Urgency and time pressure",
        severity="medium",
        weight=16,
        patterns=_rx(
            r"\b(?:urgent|urgently|immediately|act now|right now|within \d+\s*(?:min|minute|minutes|hour|hours|hr|hrs)|last chance|final warning|final notice|expires? today|today only|asap|turant|abhi|tatkal)\b",
            r"(?:तुरंत|अभी|आज ही|अंतिम चेतावनी|ताबडतोब|तातडीने|शेवटची संधी)",
        ),
        explanation=(
            "This message pressures you to act immediately. Social engineering relies on urgency "
            "so victims rush before checking whether the sender is genuine."
        ),
        recommendation="Pause before responding. Genuine organizations give reasonable time and official written notices.",
        max_matches_counted=2,
    ),
    RuleDefinition(
        category="threatening_suspension",
        title="Threat of account suspension, block, or legal action",
        severity="high",
        weight=22,
        patterns=_rx(
            r"\b(?:account|card|sim|service|upi|electricity|power|wallet)\b.{0,30}\b(?:suspended|blocked|deactivated|terminated|frozen|closed|locked|disconnected|hold)\b",
            r"\b(?:will be|has been|getting)\s+(?:blocked|suspended|deactivated|disconnected|frozen|locked|arrested)\b",
            r"\b(?:legal action|arrest warrant|police complaint|fir filed|court notice|penalty|fine)\b",
            r"(?:खाता|सिम|वीज|बिजली|अकाउंट).{0,25}(?:बंद|ब्लॉक|निलंबित|कापली|काट दी)",
        ),
        explanation=(
            "Threats of sudden account blocking, disconnection, or legal trouble are designed to trigger "
            "fear and push you into clicking a fraudulent link or calling a scammer."
        ),
        recommendation="Check your account status directly via the official app or helpline printed on your card/bill.",
        max_matches_counted=2,
    ),
    RuleDefinition(
        category="lottery_prize",
        title="Fake lottery, prize, or reward claim",
        severity="high",
        weight=28,
        patterns=_rx(
            r"\b(?:congratulations?|congrats)\b.{0,35}\b(?:won|winner|selected|prize|reward|lottery|jackpot|cashback|gift card|lucky draw|bonus)\b",
            r"\b(?:claim your|won a|lucky winner|unclaimed reward|lottery winner|free gift|cash prize)\b",
            r"\b(?:lakh|crore|₹|rs\.?|inr|\$|usd)\s*[\d,.]+\s*(?:lakh|crore|won|prize|lottery|cashback|refund)?\b.{0,24}\b(?:claim|winner|won|prize|lottery|kbc)\b",
            r"(?:बधाई|अभिनंदन).{0,25}(?:जीत|जिंकले|इनाम|बक्षीस|लॉटरी)",
        ),
        explanation=(
            "Unexpected prize, cashback, or lottery notifications are classic advance-fee scams "
            "that ask for fees, personal data, or card details to 'release' winnings."
        ),
        recommendation="Ignore unexpected prize claims and never pay a processing fee or tax to claim a free reward.",
        max_matches_counted=1,
    ),
    RuleDefinition(
        category="payment_demand",
        title="Payment, transfer, or fee demand",
        severity="medium",
        weight=20,
        patterns=_rx(
            r"\b(?:send|transfer|pay|deposit)\b.{0,28}\b(?:money|fee|amount|charges?|rs\.?|inr|₹|usd|\$|gift card|crypto|bitcoin|usdt|upi)\b",
            r"\b(?:processing fee|registration fee|customs fee|clearance fee|verification fee|refund fee|unlock fee)\b",
            r"\b(?:scan\s+(?:the\s+)?qr|approve\s+(?:the\s+)?(?:upi|collect|request))\b.{0,24}\b(?:receive|refund|cashback|prize|money|credit)\b",
        ),
        explanation=(
            "Unexpected payment demands — especially gift cards, crypto, processing fees, or scanning a QR/approving "
            "a UPI collect request to *receive* money — are strong indicators of fraud."
        ),
        recommendation="Remember: you never need to enter a UPI PIN or scan a payment QR code to *receive* a refund or prize.",
        max_matches_counted=2,
    ),
    RuleDefinition(
        category="bank_impersonation",
        title="Bank or financial service reference",
        severity="low",
        weight=10,
        patterns=_rx(
            r"\b(?:sbi|hdfc|icici|axis bank|kotak|pnb|bank of baroda|canara bank|paytm|phonepe|gpay|google pay|paypal|chase|citibank|wells fargo|rbi|reserve bank)\b",
        ),
        explanation=(
            "Attackers frequently impersonate trusted banks or payment apps to seem credible. "
            "A bank name alone is NOT proof of a scam — it becomes risky only when paired with urgency, "
            "threats, credential requests, or suspicious links."
        ),
        recommendation="Verify any banking alert inside the official bank app, not via links or phone numbers inside the message.",
        max_matches_counted=1,
    ),
    RuleDefinition(
        category="government_impersonation",
        title="Government or authority reference",
        severity="low",
        weight=10,
        patterns=_rx(
            r"\b(?:income tax|irs|hmrc|customs department|cyber cell|police|ministry|gov(?:t)?\.?\s*of\s*india|uidai|epfo|trai|fedex customs|court summon)\b",
        ),
        explanation=(
            "Messages referencing tax departments, regulators, or police may be impersonating official agencies. "
            "By itself this is only a context indicator, not proof of fraud."
        ),
        recommendation="Cross-check notices only on verified official government portals (e.g., `.gov.in` / `.gov`).",
        max_matches_counted=1,
    ),
    RuleDefinition(
        category="suspicious_link_cta",
        title="Prompt to click a link or call an unverified number",
        severity="medium",
        weight=12,
        patterns=_rx(
            r"\b(?:click\s+(?:here|below|this\s+link|the\s+link)|tap\s+here|open\s+the\s+link|visit\s+now|verify\s+here|login\s+here|update\s+here)\b",
            r"\b(?:call\s+(?:immediately|now|this\s+number|customer\s+care))\b.{0,18}(?:\+?\d[\d\s-]{6,14})?",
        ),
        explanation=(
            "Phishing messages push users to click embedded links or call an attacker-controlled helpline "
            "instead of using official contact channels."
        ),
        recommendation="Avoid clicking links in unexpected messages; open the official site by typing its address yourself.",
        max_matches_counted=1,
    ),
)

# Common free email providers used by impersonators claiming to be banks/governments
FREE_EMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "yahoo.com",
        "yahoo.in",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "proton.me",
        "protonmail.com",
        "rediffmail.com",
        "icloud.com",
    }
)

AUTHORITY_BRAND_KEYWORDS = (
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "kotak",
    "pnb",
    "rbi",
    "paytm",
    "phonepe",
    "paypal",
    "bank",
    "income tax",
    "irs",
    "customs",
    "uidai",
    "epfo",
    "police",
    "gov",
)

# Lightweight URL extraction regex (defanged forms handled safely for display/analysis only)
URL_EXTRACT_RE = re.compile(
    r"(?:(?:https?|hxxps?)://[^\s<>\"')]+|\bwww\.[^\s<>\"')]+\.[a-z]{2,}(?:/[^\s<>\"')]*)?)",
    re.IGNORECASE,
)


def extract_urls_from_text(text: str) -> list[str]:
    """Extract unique URLs from text strictly as strings (never fetched or visited)."""
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_EXTRACT_RE.finditer(text):
        cleaned = match.group(0).rstrip(".,;:!?]>")
        if cleaned.lower() not in seen:
            seen.add(cleaned.lower())
            urls.append(cleaned)
    return urls


def evaluate_text_rules(
    text: str,
    field: str = "message",
) -> list[EvidenceItem]:
    """Run deterministic rules against one text field and return exact-span evidence items."""
    items: list[EvidenceItem] = []
    if not text:
        return items

    counter = 0
    for rule in MESSAGE_RULES:
        found_spans: list[tuple[int, int, str]] = []
        for pattern in rule.patterns:
            for match in pattern.finditer(text):
                start, end = match.span()
                snippet = match.group(0).strip()
                if not snippet:
                    continue
                # Skip overlapping spans within the same rule
                if any(not (end <= s or start >= e) for s, e, _ in found_spans):
                    continue
                found_spans.append((start, end, snippet))
                if len(found_spans) >= rule.max_matches_counted:
                    break
            if len(found_spans) >= rule.max_matches_counted:
                break

        for idx, (start, end, snippet) in enumerate(found_spans):
            counter += 1
            # Slight diminishing weight on repeated match in same rule category
            weight = rule.weight if idx == 0 else max(4, rule.weight // 2)
            items.append(
                EvidenceItem(
                    id=f"{field}-{rule.category}-{counter}",
                    category=rule.category,
                    title=rule.title,
                    method="rule_based",
                    severity=rule.severity,
                    weight=weight,
                    explanation=rule.explanation,
                    recommendation=rule.recommendation,
                    matched_text=snippet,
                    start=start,
                    end=end,
                    field=field,  # type: ignore[arg-type]
                    is_model_assessment=False,
                )
            )
    return items


def evaluate_sender(sender: str | None) -> list[EvidenceItem]:
    """Check optional sender string for brand/authority impersonation via free webmail."""
    if not sender or not sender.strip():
        return []

    raw = sender.strip()
    lower = raw.lower()
    email_match = re.search(r"([a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,}))", lower)
    if not email_match:
        return []

    full_addr, domain = email_match.group(1), email_match.group(2)
    matched_brand = next((kw for kw in AUTHORITY_BRAND_KEYWORDS if kw in lower), None)
    if domain in FREE_EMAIL_DOMAINS and matched_brand:
        return [
            EvidenceItem(
                id="sender-free-email-brand",
                category="sender_impersonation",
                title="Official/brand sender using a free email domain",
                method="sender_check",
                severity="high",
                weight=25,
                explanation=(
                    f"The sender references '{matched_brand}' while sending from a free personal email "
                    f"domain ('{domain}'). Official banks and government agencies typically use their own "
                    "verified organizational domains."
                ),
                recommendation="Do not trust or reply to this sender. Verify using the organization's official website or helpline.",
                matched_text=full_addr,
                start=None,
                end=None,
                field="sender",
                is_model_assessment=False,
            )
        ]
    return []
