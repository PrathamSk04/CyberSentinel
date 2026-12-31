from dataclasses import asdict

from app.detection.message_rules import (
    evaluate_sender,
    evaluate_text_rules,
    extract_urls_from_text,
)
from app.detection.ml_classifier import MessageMLClassifier, ml_classifier as default_ml_classifier
from app.detection.risk_contract import (
    EvidenceItem,
    RISK_LABELS,
    UnifiedScanResult,
    classify_risk_score,
)
from app.detection.url_detector import analyze_url


def _compute_hybrid_message_score(
    rule_items: list[EvidenceItem],
    ml_prediction: dict | None,
    max_url_score: int,
) -> tuple[int, dict[str, int]]:
    """Combine rule, sender, ML, and static URL signals transparently without blind averaging.

    Key safety rules:
    - A single mild context keyword (e.g. bank name alone) or safe official URL stays green (< 30).
    - A high-risk embedded phishing URL elevates the overall message score meaningfully.
    - When ML is not trained, ML contributes 0 and is NOT pretended to be active.
    """
    rule_score = sum(i.weight for i in rule_items if i.method == "rule_based")
    sender_score = sum(i.weight for i in rule_items if i.method == "sender_check")
    base_rule_total = min(100, rule_score + sender_score)

    ml_component = 0
    if ml_prediction is not None:
        raw_ml = float(ml_prediction.get("heuristic_ml_signal", 0.0))
        ml_component = int(round(min(40.0, raw_ml * 0.40)))

    # Embedded URL contributes up to 45 points proportional to its static risk score
    url_component = int(round(max_url_score * 0.45)) if max_url_score >= 12 else 0

    combined = min(100, max(base_rule_total + ml_component + url_component, max_url_score if max_url_score >= 65 else 0))

    # Synergy rule: secret request + urgency/threat guarantees high-risk classification
    categories = {i.category for i in rule_items}
    has_secret_ask = bool(categories & {"otp_request", "password_request", "confidential_info"})
    has_pressure = bool(categories & {"urgency_pressure", "threatening_suspension"})
    if has_secret_ask and has_pressure and combined < 65:
        combined = 65

    breakdown = {
        "rule_based": min(100, rule_score),
        "sender_check": min(100, sender_score),
        "ml_based": ml_component,
        "url_analysis": url_component,
        "total": combined,
    }
    return combined, breakdown


def _build_summary(risk_level: str, evidence: list[EvidenceItem], ml_status: str) -> str:
    categories = {e.title for e in evidence if e.method != "ml_based"}
    ml_note = "" if ml_status == "loaded" else " (Rules + static URL engine active; ML model awaiting dataset training.)"

    if risk_level == "likely_scam":
        return (
            f"Multiple high-risk warning signs detected ({len(categories)} indicator type(s)). "
            f"This message strongly resembles a scam or phishing attempt.{ml_note}"
        )
    if risk_level == "suspicious":
        return (
            "Several suspicious patterns were found. Treat this message with caution and verify "
            f"the sender independently before acting.{ml_note}"
        )
    return (
        "No strong warning signs were detected in this message. "
        f"This does not guarantee the message is safe — stay cautious with unexpected requests.{ml_note}"
    )


def _dedupe_recommendations(evidence: list[EvidenceItem], risk_level: str) -> list[str]:
    recs: list[str] = []
    seen: set[str] = set()
    severity_rank = {"high": 0, "medium": 1, "low": 2}
    for item in sorted(evidence, key=lambda e: severity_rank.get(e.severity, 3)):
        if item.recommendation not in seen:
            seen.add(item.recommendation)
            recs.append(item.recommendation)

    if not recs:
        recs.append(
            "Verify unexpected messages through official websites or apps rather than replying directly."
        )
    if risk_level == "likely_scam":
        recs.append("Block/report the sender. If you already shared credentials or money, contact your bank immediately.")
    return recs[:6]


def scan_message(
    *,
    message: str,
    subject: str | None = None,
    sender: str | None = None,
    classifier: MessageMLClassifier | None = None,
) -> UnifiedScanResult:
    """Analyze a suspicious SMS/message/email using rules, sender checks, static URL detection, and optional ML."""
    clf = classifier or default_ml_classifier

    evidence: list[EvidenceItem] = []
    if subject and subject.strip():
        evidence.extend(evaluate_text_rules(subject, field="subject"))
    evidence.extend(evaluate_text_rules(message, field="message"))
    evidence.extend(evaluate_sender(sender))

    # Full static URL analysis on every extracted link (never visited or fetched)
    combined_for_urls = f"{subject or ''}\n{message}"
    extracted_urls = extract_urls_from_text(combined_for_urls)
    url_reports: list[dict] = []
    max_url_score = 0

    for idx, url in enumerate(extracted_urls[:10]):
        try:
            url_res, url_comp = analyze_url(url)
        except ValueError:
            continue

        max_url_score = max(max_url_score, url_res.risk_score)
        url_reports.append(
            {
                "url": url,
                "risk_score": url_res.risk_score,
                "risk_level": url_res.risk_level,
                "risk_label": url_res.risk_label,
                "summary": url_res.summary,
                "components": asdict(url_comp),
                "evidence_count": len(url_res.evidence),
            }
        )
        # Attach concrete URL findings into unified message evidence
        for u_item in url_res.evidence:
            evidence.append(
                EvidenceItem(
                    id=f"msg-url-{idx}-{u_item.id}",
                    category=u_item.category,
                    title=u_item.title,
                    method="url_analysis",
                    severity=u_item.severity,
                    weight=u_item.weight,
                    explanation=u_item.explanation,
                    recommendation=u_item.recommendation,
                    matched_text=u_item.matched_text or url,
                    field="url",
                    is_model_assessment=False,
                )
            )

    full_text = f"{subject or ''}\n{message}".strip()
    ml_prediction, ml_evidence = clf.predict(full_text)
    evidence.extend(ml_evidence)

    score, breakdown = _compute_hybrid_message_score(evidence, ml_prediction, max_url_score)
    risk_level = classify_risk_score(score)

    return UnifiedScanResult(
        scan_type="message",
        risk_score=score,
        risk_level=risk_level,
        risk_label=RISK_LABELS[risk_level],
        summary=_build_summary(risk_level, evidence, clf.status),
        evidence=evidence,
        recommendations=_dedupe_recommendations(evidence, risk_level),
        extracted_urls=extracted_urls,
        url_reports=url_reports,
        score_breakdown=breakdown,
        ml_status=clf.status,
        ml_prediction=ml_prediction,
        model_version=f"{clf.model_version}+url-static-v1" if clf.is_loaded else "rules-v1+url-static-v1",
    )
