import { useState } from "react";
import { ChevronDown, ChevronUp, Cpu, HelpCircle, Link2, ShieldAlert, UserCheck } from "lucide-react";

import type { DetectionMethod, EvidenceItem, ScanResultResponse } from "../../types/scan";
import { HighlightedText } from "./HighlightedText";

type SupportedLanguage = "en" | "hi" | "mr";

const methodMeta: Record<DetectionMethod, { label: string; icon: typeof ShieldAlert; style: string }> = {
  rule_based: {
    label: "Rule-based",
    icon: ShieldAlert,
    style: "border-cyber-cyan/40 bg-cyber-cyan/10 text-cyber-cyan",
  },
  ml_based: {
    label: "ML-based",
    icon: Cpu,
    style: "border-purple-400/40 bg-purple-500/10 text-purple-200",
  },
  sender_check: {
    label: "Sender check",
    icon: UserCheck,
    style: "border-risk-suspicious/40 bg-risk-suspicious/10 text-amber-200",
  },
  url_analysis: {
    label: "URL analysis",
    icon: Link2,
    style: "border-cyber-blue/40 bg-cyber-blue/10 text-blue-200",
  },
};

const uiStrings: Record<
  SupportedLanguage,
  {
    panelTitle: string;
    panelSubtitle: string;
    noIndicators: string;
    subjectLabel: string;
    messageLabel: string;
    evidenceTitle: string;
    modelAssessment: string;
    whyItMatters: string;
    whatToDoNext: string;
    severities: Record<EvidenceItem["severity"], string>;
  }
> = {
  en: {
    panelTitle: "Why is this suspicious?",
    panelSubtitle: "{count} indicator(s) · Click a phrase or card to inspect",
    noIndicators:
      "No concrete warning-sign indicators matched in the submitted text. Remember: absence of alerts does not prove a message is safe.",
    subjectLabel: "Subject",
    messageLabel: "Analyzed Message",
    evidenceTitle: "Detected Evidence ({field})",
    modelAssessment: "Model Assessment",
    whyItMatters: "Why it matters",
    whatToDoNext: "What to do next",
    severities: { high: "high", medium: "medium", low: "low" },
  },
  hi: {
    panelTitle: "यह संदिग्ध क्यों है?",
    panelSubtitle: "{count} संकेतक · जाँचने के लिए किसी वाक्यांश या कार्ड पर क्लिक करें",
    noIndicators:
      "दर्ज किए गए पाठ में कोई ठोस चेतावनी संकेत नहीं मिला। याद रखें: चेतावनी न मिलना यह साबित नहीं करता कि संदेश सुरक्षित है।",
    subjectLabel: "विषय",
    messageLabel: "विश्लेषित संदेश",
    evidenceTitle: "मिला हुआ साक्ष्य ({field})",
    modelAssessment: "मॉडल आकलन",
    whyItMatters: "यह क्यों महत्वपूर्ण है",
    whatToDoNext: "आगे क्या करें",
    severities: { high: "उच्च", medium: "मध्यम", low: "कम" },
  },
  mr: {
    panelTitle: "हा संदेश संशयास्पद का आहे?",
    panelSubtitle: "{count} निर्देशक · तपासण्यासाठी वाक्य किंवा कार्डवर क्लिक करा",
    noIndicators:
      "दिलेल्या मजकुरात कोणतेही ठोस धोक्याचे संकेत आढळले नाहीत. लक्षात ठेवा: कोणतीही चेतावणी नसणे म्हणजे संदेश सुरक्षित आहे असे सिद्ध होत नाही.",
    subjectLabel: "विषय",
    messageLabel: "तपासलेला संदेश",
    evidenceTitle: "आढळलेला पुरावा ({field})",
    modelAssessment: "मॉडेल मूल्यांकन",
    whyItMatters: "हे का महत्त्वाचे आहे",
    whatToDoNext: "पुढे काय करावे",
    severities: { high: "उच्च", medium: "मध्यम", low: "कमी" },
  },
};

function severityBadge(severity: EvidenceItem["severity"]): string {
  if (severity === "high") return "bg-risk-scam/15 text-red-200 border-risk-scam/40";
  if (severity === "medium") return "bg-risk-suspicious/15 text-amber-200 border-risk-suspicious/40";
  return "bg-cyber-blue/15 text-blue-200 border-cyber-blue/40";
}

export function WhySuspiciousPanel({
  result,
  language = "en",
}: {
  result: ScanResultResponse;
  language?: SupportedLanguage;
}) {
  const [activeId, setActiveId] = useState<string | null>(
    result.evidence[0]?.id ?? null
  );

  const toggleSelect = (id: string) => {
    setActiveId((prev) => (prev === id ? null : id));
  };

  const strings = uiStrings[language] ?? uiStrings.en;

  return (
    <div className="cs-card p-5 sm:p-6 space-y-5">
      <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2">
          <HelpCircle className="h-5 w-5 text-cyber-cyan" />
          <h3 className="text-base font-semibold text-white">{strings.panelTitle}</h3>
        </div>
        <span className="text-xs text-slate-400">
          {strings.panelSubtitle.replace("{count}", String(result.evidence.length))}
        </span>
      </div>

      {/* Submitted text with real exact-span highlights */}
      {result.original_message && (
        <div className="rounded-xl border border-navy-600 bg-navy-900/90 p-4 space-y-2.5 text-sm text-slate-200">
          {result.original_subject && (
            <div className="border-b border-navy-700 pb-2">
              <span className="text-[11px] uppercase tracking-wider text-slate-500 block mb-0.5">
                {strings.subjectLabel}
              </span>
              <HighlightedText
                text={result.original_subject}
                evidence={result.evidence}
                field="subject"
                activeId={activeId}
                onSelect={toggleSelect}
              />
            </div>
          )}
          <div>
            <span className="text-[11px] uppercase tracking-wider text-slate-500 block mb-1">
              {strings.messageLabel}
            </span>
            <HighlightedText
              text={result.original_message}
              evidence={result.evidence}
              field="message"
              activeId={activeId}
              onSelect={toggleSelect}
            />
          </div>
        </div>
      )}

      {/* Clickable indicator cards */}
      {result.evidence.length === 0 ? (
        <div className="rounded-lg border border-risk-safe/30 bg-risk-safe/5 p-4 text-sm text-emerald-100">
          {strings.noIndicators}
        </div>
      ) : (
        <div className="space-y-2.5">
          {result.evidence.map((item) => {
            const isOpen = activeId === item.id;
            const meta = methodMeta[item.method];
            const Icon = meta.icon;

            return (
              <div
                key={item.id}
                className={`rounded-xl border transition-colors ${
                  isOpen
                    ? "border-cyber-cyan/60 bg-navy-900"
                    : "border-navy-600/70 bg-navy-900/50 hover:border-navy-500"
                }`}
              >
                <button
                  type="button"
                  onClick={() => toggleSelect(item.id)}
                  className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left"
                >
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <span
                      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium ${meta.style}`}
                    >
                      <Icon className="h-3 w-3" />
                      {meta.label}
                    </span>
                    <span className="text-sm font-medium text-white truncate">
                      {item.title}
                    </span>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] uppercase font-medium ${severityBadge(
                        item.severity
                      )}`}
                    >
                      {strings.severities[item.severity]}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {item.weight > 0 && (
                      <span className="font-mono text-xs text-slate-400">+{item.weight}</span>
                    )}
                    {isOpen ? (
                      <ChevronUp className="h-4 w-4 text-cyber-cyan" />
                    ) : (
                      <ChevronDown className="h-4 w-4 text-slate-500" />
                    )}
                  </div>
                </button>

                {isOpen && (
                  <div className="border-t border-navy-700/80 px-4 py-3.5 space-y-3 text-sm">
                    {item.matched_text && (
                      <div>
                        <span className="text-[11px] uppercase tracking-wider text-slate-500 block">
                          {strings.evidenceTitle.replace("{field}", item.field)}
                        </span>
                        <code className="mt-1 inline-block rounded bg-navy-950 border border-navy-600 px-2.5 py-1 text-xs font-mono text-cyber-cyan break-all">
                          {item.matched_text}
                        </code>
                      </div>
                    )}
                    <div>
                      <span className="text-[11px] uppercase tracking-wider text-slate-500 block">
                        {item.is_model_assessment ? strings.modelAssessment : strings.whyItMatters}
                      </span>
                      <p className="mt-0.5 text-slate-300 leading-relaxed">{item.explanation}</p>
                    </div>
                    <div className="rounded-lg bg-cyber-cyan/5 border border-cyber-cyan/20 px-3 py-2">
                      <span className="text-[11px] uppercase tracking-wider text-cyber-cyan block">
                        {strings.whatToDoNext}
                      </span>
                      <p className="mt-0.5 text-xs text-slate-200">{item.recommendation}</p>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
