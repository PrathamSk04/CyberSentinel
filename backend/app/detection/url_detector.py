import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from app.detection.risk_contract import (
    EvidenceItem,
    RISK_LABELS,
    UnifiedScanResult,
    classify_risk_score,
)

# Common multi-label public suffixes for accurate local registrable-domain splitting
MULTI_PART_TLDS = frozenset(
    {
        "co.in",
        "gov.in",
        "nic.in",
        "org.in",
        "net.in",
        "ac.in",
        "edu.in",
        "res.in",
        "gen.in",
        "co.uk",
        "gov.uk",
        "org.uk",
        "ac.uk",
        "com.au",
        "gov.au",
        "org.au",
        "co.nz",
        "com.br",
        "co.jp",
        "co.za",
        "com.sg",
    }
)

URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "cutt.ly",
        "rb.gy",
        "is.gd",
        "ow.ly",
        "buff.ly",
        "rebrand.ly",
        "tiny.cc",
        "s.id",
        "shorturl.at",
        "lnkd.in",
        "youtu.be",
        "v.gd",
    }
)

# Mild heuristic signal only — never sufficient on its own to call a URL malicious
SUSPICIOUS_TLDS = frozenset(
    {
        "xyz",
        "top",
        "click",
        "link",
        "zip",
        "mov",
        "gq",
        "ml",
        "cf",
        "tk",
        "ga",
        "buzz",
        "work",
        "support",
        "icu",
        "rest",
        "loan",
        "surf",
        "cam",
    }
)

# Legitimate brand names paired with their genuine official domain(s)
BRAND_OFFICIAL_DOMAINS: dict[str, frozenset[str]] = {
    "sbi": frozenset({"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"}),
    "onlinesbi": frozenset({"onlinesbi.sbi", "onlinesbi.com", "sbi.co.in"}),
    "hdfcbank": frozenset({"hdfcbank.com"}),
    "hdfc": frozenset({"hdfcbank.com", "hdfc.com"}),
    "icicibank": frozenset({"icicibank.com"}),
    "icici": frozenset({"icicibank.com"}),
    "axisbank": frozenset({"axisbank.com"}),
    "kotak": frozenset({"kotak.com", "kotakbank.com"}),
    "pnb": frozenset({"pnbindia.in"}),
    "rbi": frozenset({"rbi.org.in"}),
    "paytm": frozenset({"paytm.com"}),
    "phonepe": frozenset({"phonepe.com"}),
    "paypal": frozenset({"paypal.com"}),
    "google": frozenset({"google.com", "google.co.in"}),
    "gmail": frozenset({"gmail.com", "google.com"}),
    "microsoft": frozenset({"microsoft.com", "live.com", "outlook.com", "office.com"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "amazon": frozenset({"amazon.com", "amazon.in", "amzn.to"}),
    "netflix": frozenset({"netflix.com"}),
    "whatsapp": frozenset({"whatsapp.com", "wa.me"}),
    "instagram": frozenset({"instagram.com"}),
    "facebook": frozenset({"facebook.com", "fb.com"}),
    "uidai": frozenset({"uidai.gov.in"}),
    "incometax": frozenset({"incometax.gov.in", "incometaxindia.gov.in"}),
    "epfo": frozenset({"epfindia.gov.in"}),
}

SENSITIVE_PATH_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "verification",
    "kyc",
    "otp",
    "update",
    "password",
    "reset",
    "secure",
    "banking",
    "account",
    "confirm",
    "refund",
    "reward",
    "prize",
    "wallet",
    "upi",
    "pan",
    "aadhaar",
    "suspend",
    "unlock",
)

DANGEROUS_EXTENSIONS = (".exe", ".apk", ".scr", ".bat", ".cmd", ".ps1", ".msi", ".vbs", ".js", ".jar")

HEX_OCTAL_IP_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.IGNORECASE)
PERCENT_ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")
CYRILLIC_OR_GREEK_RE = re.compile(r"[\u0400-\u04FF\u0370-\u03FF]")
CONTROL_OR_WHITESPACE_RE = re.compile(r"[\x00-\x1f\s]")


@dataclass(frozen=True)
class ParsedUrlComponents:
    original_url: str
    normalized_url: str
    scheme: str
    userinfo: str | None
    host: str
    subdomain: str
    domain: str
    tld: str
    registrable_domain: str
    port: int | None
    path: str
    query: str
    fragment: str
    is_https: bool
    is_ip_host: bool


def defang_to_analysis_url(raw_url: str) -> str:
    """Convert defanged notation (hxxp, [.]) strictly for local string parsing (never fetched)."""
    cleaned = raw_url.strip()
    cleaned = re.sub(r"^hxxps?://", lambda m: "https://" if "s" in m.group(0).lower() else "http://", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = "http://" + cleaned
    return cleaned


def _split_domain_parts(host: str) -> tuple[str, str, str, str]:
    """Return (subdomain, second_level_domain, tld, registrable_domain)."""
    clean_host = host.strip(".").lower()
    if not clean_host or "." not in clean_host:
        return "", clean_host, "", clean_host

    parts = clean_host.split(".")
    if len(parts) >= 3:
        last_two = ".".join(parts[-2:])
        if last_two in MULTI_PART_TLDS:
            tld = last_two
            sld = parts[-3]
            sub = ".".join(parts[:-3])
            return sub, sld, tld, f"{sld}.{tld}"

    tld = parts[-1]
    sld = parts[-2]
    sub = ".".join(parts[:-2])
    return sub, sld, tld, f"{sld}.{tld}"


def _is_ip_address(host: str) -> tuple[bool, bool]:
    """Return (is_ip, is_obfuscated_ip)."""
    stripped = host.strip("[]")
    if not stripped:
        return False, False
    try:
        ipaddress.ip_address(stripped)
        return True, False
    except ValueError:
        pass
    if HEX_OCTAL_IP_RE.match(stripped):
        return True, True
    return False, False


def _normalize_homoglyphs(text: str) -> str:
    """Fold common ASCII visual substitutions used in typosquatting domains."""
    folded = text.lower()
    replacements = (
        ("rn", "m"),
        ("vv", "w"),
        ("0", "o"),
        ("1", "l"),
        ("3", "e"),
        ("4", "a"),
        ("5", "s"),
        ("7", "t"),
        ("8", "b"),
        ("@", "a"),
        ("-", ""),
    )
    for src, dst in replacements:
        folded = folded.replace(src, dst)
    return folded


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
        prev = curr
    return prev[-1]


def parse_url_components(raw_url: str) -> ParsedUrlComponents:
    normalized = defang_to_analysis_url(raw_url)
    parsed = urlsplit(normalized)

    scheme = (parsed.scheme or "http").lower()
    userinfo = parsed.username
    if parsed.password:
        userinfo = f"{parsed.username}:{parsed.password}"
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None

    is_ip, _ = _is_ip_address(host)
    if is_ip:
        subdomain, sld, tld, reg_domain = "", host, "", host
    else:
        subdomain, sld, tld, reg_domain = _split_domain_parts(host)

    return ParsedUrlComponents(
        original_url=raw_url.strip(),
        normalized_url=normalized,
        scheme=scheme,
        userinfo=userinfo,
        host=host,
        subdomain=subdomain,
        domain=sld,
        tld=tld,
        registrable_domain=reg_domain,
        port=port,
        path=parsed.path or "",
        query=parsed.query or "",
        fragment=parsed.fragment or "",
        is_https=scheme == "https",
        is_ip_host=is_ip,
    )


def _check_lookalike_brand(comp: ParsedUrlComponents) -> list[EvidenceItem]:
    items: list[EvidenceItem] = []
    if not comp.domain or comp.is_ip_host:
        return items

    reg = comp.registrable_domain
    sld_raw = comp.domain.lower()
    sld_folded = _normalize_homoglyphs(sld_raw)
    sub_folded = _normalize_homoglyphs(comp.subdomain)

    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if reg in official_domains:
            return []  # Genuine official domain — never flag as impersonation

        # Check brand stuffed into subdomain (e.g., sbi.co.in.verify-account.xyz)
        if comp.subdomain and brand in sub_folded and len(brand) >= 3:
            items.append(
                EvidenceItem(
                    id=f"url-brand-subdomain-{brand}",
                    category="brand_in_subdomain",
                    title=f"Trusted brand '{brand}' inside subdomain of unrelated domain",
                    method="url_analysis",
                    severity="high",
                    weight=32,
                    explanation=(
                        f"The subdomain contains '{brand}', which can make the link look official at a glance, "
                        f"but the actual domain controlling this URL is '{reg}'."
                    ),
                    recommendation="Always check the rightmost domain before the first '/' — ignore brand names earlier in subdomains.",
                    matched_text=f"{comp.subdomain}.{reg}",
                    field="url",
                )
            )
            break

        # Exact brand inside non-official SLD with extra words (e.g. sbi-kyc-update.com)
        if len(brand) >= 4 and brand in sld_folded and reg not in official_domains:
            items.append(
                EvidenceItem(
                    id=f"url-lookalike-compound-{brand}",
                    category="lookalike_domain",
                    title=f"Possible lookalike domain impersonating '{brand}'",
                    method="url_analysis",
                    severity="high",
                    weight=32,
                    explanation=(
                        f"The domain '{reg}' contains '{brand}' (or a character substitution), "
                        f"which does not match known official domain(s) such as {', '.join(sorted(official_domains))}."
                    ),
                    recommendation="Do not enter credentials. Open the brand's official website directly from a bookmark or search.",
                    matched_text=reg,
                    field="url",
                )
            )
            break

        # Close edit-distance / homoglyph typosquatting (e.g. paypa1, g00gle, arnazon, sb1)
        if len(brand) >= 4 and (sld_folded == brand or (1 <= _levenshtein(sld_raw, brand) <= 1) or (len(brand) >= 6 and _levenshtein(sld_folded, brand) <= 2)):
            if reg not in official_domains:
                items.append(
                    EvidenceItem(
                        id=f"url-typosquat-{brand}",
                        category="typosquatting",
                        title=f"Possible typosquatted domain resembling '{brand}'",
                        method="url_analysis",
                        severity="high",
                        weight=35,
                        explanation=(
                            f"The domain '{reg}' closely mimics '{brand}' using substituted or altered characters. "
                            "Attackers register lookalike spellings to steal logins or payments."
                        ),
                        recommendation="Verify the exact spelling of the domain before trusting this link.",
                        matched_text=reg,
                        field="url",
                    )
                )
                break

        # Short 3-letter brand homoglyph match only (e.g. sb1, rb1, pnb-kyc)
        if len(brand) == 3 and sld_folded == brand and sld_raw != brand:
            items.append(
                EvidenceItem(
                    id=f"url-homoglyph-{brand}",
                    category="typosquatting",
                    title=f"Character-substituted domain resembling '{brand}'",
                    method="url_analysis",
                    severity="high",
                    weight=35,
                    explanation=(
                        f"The domain '{reg}' uses lookalike digits/letters resembling '{brand}'."
                    ),
                    recommendation="Navigate directly to the official institution website instead of clicking this link.",
                    matched_text=reg,
                    field="url",
                )
            )
            break

    return items


def analyze_url(raw_url: str) -> tuple[UnifiedScanResult, ParsedUrlComponents]:
    """Perform 100% local static URL threat analysis (never visits, resolves, or executes)."""
    cleaned_raw = raw_url.strip()
    if CONTROL_OR_WHITESPACE_RE.search(cleaned_raw):
        cleaned_check = cleaned_raw.replace("\r", "").replace("\n", "")
    else:
        cleaned_check = cleaned_raw

    comp = parse_url_components(cleaned_check)
    if not comp.host:
        raise ValueError("Could not extract a valid hostname from the submitted URL.")

    evidence: list[EvidenceItem] = []

    # 1. Dangerous non-web schemes (e.g. javascript:, data:)
    if comp.scheme not in ("http", "https"):
        evidence.append(
            EvidenceItem(
                id="url-unusual-scheme",
                category="misleading_scheme",
                title=f"Unusual URL scheme '{comp.scheme}:'",
                method="url_analysis",
                severity="high",
                weight=40,
                explanation=(
                    f"Web links normally use 'http://' or 'https://'. The scheme '{comp.scheme}:' "
                    "can execute code or trigger unexpected actions."
                ),
                recommendation="Do not open links using unexpected schemes like javascript: or data:.",
                matched_text=comp.scheme,
                field="url",
            )
        )

    # 2. Userinfo '@' trick (https://trusted.com@evil.example)
    if comp.userinfo or "@" in urlsplit(comp.normalized_url).netloc:
        evidence.append(
            EvidenceItem(
                id="url-userinfo-at",
                category="userinfo_obfuscation",
                title="Misleading '@' symbol in URL host section",
                method="url_analysis",
                severity="high",
                weight=36,
                explanation=(
                    "Browsers treat everything before '@' in a URL as a username and actually connect "
                    f"to the host after '@' ('{comp.host}'). Attackers use this to disguise the true destination."
                ),
                recommendation="Do not click this link; inspect the host after the '@' symbol.",
                matched_text=f"{comp.userinfo or ''}@{comp.host}",
                field="url",
            )
        )

    # 3. IP-address host (standard or obfuscated)
    is_ip, is_obfuscated = _is_ip_address(comp.host)
    if is_ip:
        evidence.append(
            EvidenceItem(
                id="url-ip-host",
                category="ip_host",
                title="Obfuscated numeric IP host" if is_obfuscated else "URL uses a raw IP address instead of a domain",
                method="url_analysis",
                severity="high" if is_obfuscated else "medium",
                weight=30 if is_obfuscated else 30,
                explanation=(
                    "Legitimate public websites and banks rarely send users to raw or encoded IP addresses. "
                    "Attackers use IP hosts to avoid domain-name checks."
                ),
                recommendation="Avoid entering sensitive information on IP-address links unless you personally manage that local device.",
                matched_text=comp.host,
                field="url",
            )
        )

    # 4. URL shortener
    if comp.registrable_domain in URL_SHORTENERS or comp.host in URL_SHORTENERS:
        evidence.append(
            EvidenceItem(
                id="url-shortener",
                category="url_shortener",
                title="Shortened URL hides the real destination",
                method="url_analysis",
                severity="medium",
                weight=18,
                explanation=(
                    f"'{comp.registrable_domain}' is a URL shortening service. Short links mask where the "
                    "URL actually leads, so CyberSentinel cannot confirm the destination without visiting it."
                ),
                recommendation="Be cautious with shortened links from unknown senders; ask for the full official URL instead.",
                matched_text=comp.registrable_domain,
                field="url",
            )
        )

    # 5. Punycode / IDN homographs
    has_punycode = "xn--" in comp.host
    has_mixed_script = bool(CYRILLIC_OR_GREEK_RE.search(comp.host))
    if has_punycode or has_mixed_script:
        evidence.append(
            EvidenceItem(
                id="url-punycode-idn",
                category="punycode_idn",
                title="Internationalized / Punycode domain characters detected",
                method="url_analysis",
                severity="medium",
                weight=24,
                explanation=(
                    "This hostname uses Punycode ('xn--') or non-Latin script characters that can visually mimic "
                    "familiar ASCII letters (IDN homograph attack). Not all internationalized domains are malicious, "
                    "so check it carefully."
                ),
                recommendation="Verify the exact source before clicking or entering passwords on this domain.",
                matched_text=comp.host,
                field="url",
            )
        )

    # 6. Lookalike / typosquatting / brand-in-subdomain
    evidence.extend(_check_lookalike_brand(comp))

    # 7. Excessive subdomain depth
    subdomain_labels = [p for p in comp.subdomain.split(".") if p] if comp.subdomain else []
    if len(subdomain_labels) >= 3:
        evidence.append(
            EvidenceItem(
                id="url-deep-subdomains",
                category="excessive_subdomains",
                title=f"Unusually deep subdomain chain ({len(subdomain_labels)} levels)",
                method="url_analysis",
                severity="medium",
                weight=14,
                explanation=(
                    "Attackers sometimes chain many subdomains to push the real domain out of view on mobile screens."
                ),
                recommendation=f"Focus on the true controlling domain: '{comp.registrable_domain}'.",
                matched_text=comp.host,
                field="url",
            )
        )

    # 8. Suspicious TLD (mild context signal only!)
    if comp.tld in SUSPICIOUS_TLDS:
        evidence.append(
            EvidenceItem(
                id="url-suspicious-tld",
                category="suspicious_tld",
                title=f"Frequently abused top-level domain (.{comp.tld})",
                method="url_analysis",
                severity="low",
                weight=12,
                explanation=(
                    f"The '.{comp.tld}' extension is inexpensive and frequently used in disposable phishing sites. "
                    "On its own, this does NOT prove a site is malicious."
                ),
                recommendation="Verify the organization's official domain extension (such as .com, .org, or .gov.in).",
                matched_text=f".{comp.tld}",
                field="url",
            )
        )

    # 9. Non-standard port
    if comp.port is not None and comp.port not in (80, 443):
        evidence.append(
            EvidenceItem(
                id="url-unusual-port",
                category="non_standard_port",
                title=f"Unusual network port (:{comp.port})",
                method="url_analysis",
                severity="low",
                weight=12,
                explanation=(
                    "Public websites normally use standard ports (80/443). Non-standard ports can indicate "
                    "temporary servers or compromised hosts."
                ),
                recommendation="Confirm this link belongs to a known developer or internal service before opening it.",
                matched_text=f":{comp.port}",
                field="url",
            )
        )

    # 10. Excessive URL length
    url_len = len(comp.normalized_url)
    if url_len > 180:
        evidence.append(
            EvidenceItem(
                id="url-very-long",
                category="excessive_length",
                title=f"Very long URL ({url_len} characters)",
                method="url_analysis",
                severity="medium",
                weight=14,
                explanation="Very long URLs are sometimes used to hide suspicious parameters or redirect destinations.",
                recommendation="Inspect the host and path carefully; prefer typing the official address manually.",
                matched_text=f"{url_len} chars",
                field="url",
            )
        )
    elif url_len > 110:
        evidence.append(
            EvidenceItem(
                id="url-long",
                category="excessive_length",
                title=f"Long URL ({url_len} characters)",
                method="url_analysis",
                severity="low",
                weight=6,
                explanation="Long URLs can be harmless (analytics/tracking links) or used to obscure parameters.",
                recommendation="Check that the main domain matches the organization you expect.",
                matched_text=f"{url_len} chars",
                field="url",
            )
        )

    # 11. Heavy percent encoding / unusual encoding
    pct_count = len(PERCENT_ENCODED_RE.findall(comp.normalized_url))
    if pct_count >= 5:
        evidence.append(
            EvidenceItem(
                id="url-percent-encoding",
                category="heavy_encoding",
                title=f"Heavy URL percent-encoding ({pct_count} encoded sequences)",
                method="url_analysis",
                severity="low",
                weight=10,
                explanation=(
                    "Many percent-encoded characters can hide keywords or characters from casual inspection. "
                    "Encoding alone is not proof of malice."
                ),
                recommendation="Be cautious if you did not expect this link or if it combines with other warning signs.",
                matched_text=unquote(comp.path)[:80] or comp.path[:80],
                field="url",
            )
        )

    # 12. Multiple hyphens in registrable domain (mild signal)
    if comp.domain.count("-") >= 3:
        evidence.append(
            EvidenceItem(
                id="url-many-hyphens",
                category="domain_pattern",
                title="Domain contains many hyphens",
                method="url_analysis",
                severity="low",
                weight=10,
                explanation=(
                    "Domains packed with hyphens (e.g., 'secure-bank-kyc-update') are commonly created "
                    "to imitate legitimate services."
                ),
                recommendation="Verify whether this is the organization's real website address.",
                matched_text=comp.registrable_domain,
                field="url",
            )
        )

    # 13. Dangerous file extensions / double extensions in path
    path_lower = unquote(comp.path).lower()
    for ext in DANGEROUS_EXTENSIONS:
        if path_lower.endswith(ext):
            evidence.append(
                EvidenceItem(
                    id="url-dangerous-extension",
                    category="risky_file_extension",
                    title=f"Link points directly to an executable/installer ({ext})",
                    method="url_analysis",
                    severity="high",
                    weight=30,
                    explanation=(
                        f"Direct downloads ending in '{ext}' can install malware on your phone or computer. "
                        "Scammers often disguise APKs or executables as KYC updates or invoices."
                    ),
                    recommendation="Never install apps or executables from links in messages; use official app stores only.",
                    matched_text=comp.path[-40:],
                    field="url",
                )
            )
            break
    if re.search(r"\.(?:pdf|doc|docx|jpg|png|txt)\.(?:html?|php|exe|apk|zip|scr)$", path_lower):
        evidence.append(
            EvidenceItem(
                id="url-double-extension",
                category="double_extension",
                title="Deceptive double file extension in URL path",
                method="url_analysis",
                severity="high",
                weight=28,
                explanation="The URL ends in a web page or executable extension disguised after a document/image extension.",
                recommendation="Do not open or download files with deceptive double extensions.",
                matched_text=comp.path[-50:],
                field="url",
            )
        )

    # 14. Sensitive/phishing path & query keywords
    pq_lower = unquote(f"{comp.path}?{comp.query}").lower()
    matched_kws = [kw for kw in SENSITIVE_PATH_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b|[-_/]{re.escape(kw)}", pq_lower)]
    if matched_kws:
        # Higher weight when combined with another structural warning
        has_structural_flag = any(e.weight >= 12 for e in evidence)
        kw_weight = 14 if has_structural_flag else 6
        evidence.append(
            EvidenceItem(
                id="url-sensitive-keywords",
                category="phishing_path_keywords",
                title="Sensitive action keywords in URL path/query",
                method="url_analysis",
                severity="medium" if has_structural_flag else "low",
                weight=kw_weight,
                explanation=(
                    f"The URL path/query includes terms like {', '.join(matched_kws[:4])}. "
                    "Normal sites also have '/login' or '/verify', so this matters most when paired with suspicious domain traits."
                ),
                recommendation="Make sure the controlling domain truly belongs to the service before logging in.",
                matched_text=", ".join(matched_kws[:4]),
                field="url",
            )
        )

    # 15. Plain HTTP (never suspicious by itself for benign local/reference URLs, mild context)
    if not comp.is_https and comp.scheme == "http":
        evidence.append(
            EvidenceItem(
                id="url-insecure-http",
                category="no_https",
                title="Unencrypted HTTP connection (no HTTPS)",
                method="url_analysis",
                severity="low",
                weight=8 if any(e.weight >= 10 for e in evidence) else 4,
                explanation=(
                    "This link uses plain HTTP rather than HTTPS. Traffic sent over HTTP is not encrypted "
                    "and should never be used for logins, banking, or personal data."
                ),
                recommendation="Never enter passwords or payment details on an HTTP page.",
                matched_text="http://",
                field="url",
            )
        )

    score = min(100, sum(item.weight for item in evidence))
    risk_level = classify_risk_score(score)

    if risk_level == "likely_scam":
        summary = (
            f"Multiple high-risk URL indicators detected for '{comp.registrable_domain}'. "
            "This link strongly resembles a phishing or malicious URL. (Analyzed locally — never visited.)"
        )
    elif risk_level == "suspicious":
        summary = (
            f"Several cautionary patterns were found in '{comp.registrable_domain}'. "
            "Do not open or trust this link without verifying the source. (Analyzed locally — never visited.)"
        )
    else:
        summary = (
            f"No strong warning signs were detected in the structure of '{comp.registrable_domain}'. "
            "Remember: static URL analysis cannot guarantee a site is safe — stay cautious."
        )

    # Deduplicated recommendations sorted by severity
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    recs: list[str] = []
    seen_recs: set[str] = set()
    for item in sorted(evidence, key=lambda e: sev_rank.get(e.severity, 3)):
        if item.recommendation not in seen_recs:
            seen_recs.add(item.recommendation)
            recs.append(item.recommendation)
    if not recs:
        recs.append("Confirm you expected this link and double-check the domain spelling before opening it.")

    result = UnifiedScanResult(
        scan_type="url",
        risk_score=score,
        risk_level=risk_level,
        risk_label=RISK_LABELS[risk_level],
        summary=summary,
        evidence=evidence,
        recommendations=recs[:6],
        extracted_urls=[comp.original_url],
        score_breakdown={"url_analysis": score, "total": score},
        ml_status="not_applicable",
        ml_prediction=None,
        model_version="url-static-v1",
    )
    return result, comp
