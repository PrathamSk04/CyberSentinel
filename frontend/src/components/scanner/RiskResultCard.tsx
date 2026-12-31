import { AlertTriangle, CheckCircle2, Info, Link2, ShieldAlert } from "lucide-react";

import { useAuth } from "../../contexts/AuthContext";
import { normalizeLanguage, translations } from "../../i18n/translations";
import type { ScanResultResponse } from "../../types/scan";
import { UrlAnatomyCard } from "../explanations/UrlAnatomyCard";
import { WhySuspiciousPanel } from "../explanations/WhySuspiciousPanel";

const riskStyles = {
  likely_scam: {
    border: "border-risk-scam/50",
    bg: "bg-risk-scam/10",
    text: "text-red-300",
    bar: "bg-risk-scam",
    icon: ShieldAlert,
  },
  suspicious: {
    border: "border-risk-suspicious/50",
    bg: "bg-risk-suspicious/10",
    text: "text-amber-300",
    bar: "bg-risk-suspicious",
    icon: AlertTriangle,
  },
  no_strong_warning_signs: {
    border: "border-risk-safe/50",
    bg: "bg-risk-safe/10",
    text: "text-emerald-300",
    bar: "bg-risk-safe",
    icon: CheckCircle2,
  },
};

export function RiskResultCard({ result }: { result: ScanResultResponse }) {
  const { user } = useAuth();
  const lang = normalizeLanguage(user?.preferred_language);
  const t = translations[lang];
  const style = riskStyles[result.risk_level];
  const Icon = style.icon;

  return (
    <div className="space-y-5">
      {/* Unified summary card */}
      <div className={`cs-card p-5 sm:p-6 border ${style.border}`}>
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div className={`rounded-xl p-2.5 ${style.bg} ${style.text}`}>
              <Icon className="h-6 w-6" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className={`text-lg font-semibold ${style.text}`}>
                  {result.risk_label}
                </span>
                <span className="rounded-full border border-navy-600 bg-navy-900 px-2 py-0.5 text-[10px] font-mono text-slate-400">
                  {result.model_version}
                </span>
              </div>
              <p className="mt-1 text-sm text-slate-300 max-w-2xl">{result.summary}</p>
            </div>
          </div>

          <div className="sm:text-right shrink-0">
            <p className="text-[11px] uppercase tracking-wider text-slate-400">
              {t.result.heuristicScore}
            </p>
            <p className={`text-3xl font-bold font-mono ${style.text}`}>
              {result.risk_score}
              <span className="text-base text-slate-500 font-normal">/100</span>
            </p>
          </div>
        </div>

        {/* Score bar */}
        <div className="mt-4 h-2.5 w-full rounded-full bg-navy-900 overflow-hidden">
          <div
            className={`h-full rounded-full transition-all duration-500 ${style.bar}`}
            style={{ width: `${Math.max(4, result.risk_score)}%` }}
          />
        </div>

        {/* Score breakdown & ML status */}
        <div className="mt-4 flex flex-wrap items-center gap-2 text-xs">
          <span className="rounded-md bg-navy-900 border border-navy-600 px-2.5 py-1 text-slate-300 font-mono">
            Rules: {result.score_breakdown.rule_based ?? 0}
          </span>
          {(result.score_breakdown.sender_check ?? 0) > 0 && (
            <span className="rounded-md bg-navy-900 border border-navy-600 px-2.5 py-1 text-amber-200 font-mono">
              Sender: {result.score_breakdown.sender_check}
            </span>
          )}
          <span className="rounded-md bg-navy-900 border border-navy-600 px-2.5 py-1 text-slate-300 font-mono">
            ML:{" "}
            {result.ml_status === "loaded"
              ? result.score_breakdown.ml_based ?? 0
              : result.ml_status === "not_applicable"
                ? "Static engine"
                : "Not trained yet"}
          </span>
          {(result.score_breakdown.url_analysis ?? 0) > 0 && (
            <span className="rounded-md bg-navy-900 border border-navy-600 px-2.5 py-1 text-blue-200 font-mono">
              URL analysis: {result.score_breakdown.url_analysis}
            </span>
          )}
          <span className="ml-auto text-[11px] text-slate-500">
            {new Date(result.created_at).toLocaleString()}
          </span>
        </div>

        {/* Honest disclaimer */}
        <div className="mt-4 flex items-start gap-2 rounded-lg bg-navy-900/70 border border-navy-600/60 px-3 py-2 text-xs text-slate-400">
          <Info className="h-4 w-4 shrink-0 text-cyber-cyan mt-0.5" />
          <span>{result.disclaimer}</span>
        </div>

        {/* Honest ML English-only disclosure for Hindi/Marathi UI */}
        {t.result.mlEnglishNote && (
          <div className="mt-2 flex items-start gap-2 rounded-lg bg-cyber-blue/10 border border-cyber-blue/30 px-3 py-2 text-xs text-blue-200">
            <Info className="h-4 w-4 shrink-0 text-blue-300 mt-0.5" />
            <span>{t.result.mlEnglishNote}</span>
          </div>
        )}
      </div>

      {/* URL anatomy for standalone URL / QR-URL scans */}
      {result.url_components && <UrlAnatomyCard components={result.url_components} />}

      {/* Extracted URLs analyzed locally for Message/Email scans */}
      {result.extracted_urls.length > 0 && result.scan_type !== "url" && (
        <div className="cs-card p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Link2 className="h-4 w-4 text-cyber-cyan" />
            Embedded URLs Analyzed ({result.extracted_urls.length})
          </div>
          <p className="text-xs text-slate-400">
            Links were inspected locally as inert strings and never visited or resolved.
          </p>
          <div className="space-y-2">
            {(result.url_reports && result.url_reports.length > 0
              ? result.url_reports
              : result.extracted_urls.map((u) => ({
                  url: u,
                  risk_score: 0,
                  risk_level: "no_strong_warning_signs" as const,
                  risk_label: "Extracted",
                  summary: "",
                }))
            ).map((report) => {
              const rStyle = riskStyles[report.risk_level];
              return (
                <div
                  key={report.url}
                  className={`rounded-lg bg-navy-900 border px-3.5 py-2.5 flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between ${rStyle.border}`}
                >
                  <span className="font-mono text-xs text-slate-200 break-all">
                    {report.url}
                  </span>
                  <span
                    className={`self-start sm:self-auto shrink-0 rounded-full px-2.5 py-0.5 text-[11px] font-mono font-medium ${rStyle.bg} ${rStyle.text}`}
                  >
                    {report.risk_score}/100 · {report.risk_label}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Interactive "Why is this suspicious?" */}
      <WhySuspiciousPanel result={result} language={lang} />

      {/* Actionable safety recommendations */}
      <div className="cs-card p-5 space-y-3">
        <h3 className="text-base font-semibold text-white">{t.result.recommendedSteps}</h3>
        <ul className="space-y-2 text-sm text-slate-300">
          {result.recommendations.map((rec, i) => (
            <li key={i} className="flex items-start gap-2.5">
              <span className="mt-1 h-1.5 w-1.5 rounded-full bg-cyber-cyan shrink-0" />
              <span>{rec}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
