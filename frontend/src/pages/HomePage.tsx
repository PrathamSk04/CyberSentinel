
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  Link2,
  Loader2,
  Mail,
  QrCode,
  Radar,
  ShieldCheck,
} from "lucide-react";

import { DashboardAnalytics } from "../components/dashboard/DashboardAnalytics";
import { useAuth } from "../contexts/AuthContext";
import { normalizeLanguage, translations } from "../i18n/translations";
import { extractApiError } from "../services/api";
import {
  fetchDashboardSummaryApi,
  type DashboardSummaryResponse,
} from "../services/dashboardApi";

const riskBadge: Record<string, { label: string; style: string }> = {
  likely_scam: {
    label: "Likely a scam",
    style: "bg-risk-scam/15 text-red-200 border-risk-scam/40",
  },
  suspicious: {
    label: "Suspicious",
    style: "bg-risk-suspicious/15 text-amber-200 border-risk-suspicious/40",
  },
  no_strong_warning_signs: {
    label: "No strong warning signs",
    style: "bg-risk-safe/15 text-emerald-200 border-risk-safe/40",
  },
};

export function HomePage() {
  const { user } = useAuth();
  const t = translations[normalizeLanguage(user?.preferred_language)];

  const [summary, setSummary] = useState<DashboardSummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    const load = async () => {
      try {
        const data = await fetchDashboardSummaryApi();

        if (active) {
          setSummary(data);
          setError(null);
        }
      } catch (err) {
        if (active) {
          setError(
            extractApiError(err, "Could not load dashboard summary.")
          );
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    };

    void load();

    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="space-y-6">
      {/* Dashboard Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold text-white tracking-tight">
            {t.dashboard.title}
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            {t.dashboard.subtitle}
          </p>
        </div>

        <Link
          to="/scanner"
          className="inline-flex items-center gap-2 self-start sm:self-auto rounded-lg bg-cyber-cyan px-4 py-2 text-sm font-semibold text-navy-950 hover:bg-cyan-300 transition-colors"
        >
          <Radar className="h-4 w-4" />
          {t.dashboard.newScan}
        </Link>
      </div>

      {error && (
        <div className="rounded-lg border border-risk-scam/40 bg-risk-scam/10 px-4 py-3 text-sm text-red-200">
          {error}
        </div>
      )}

      {/* Dashboard Analytics */}
      <DashboardAnalytics />

      {/* Quick Scanner Access */}
      <div>
        <h2 className="mb-3 text-base font-semibold text-white">
          Quick Scanner Access
        </h2>

        <div className="grid gap-4 md:grid-cols-3">
          <Link
            to="/scanner"
            className="cs-card p-5 hover:border-cyber-cyan/50 transition-colors group"
          >
            <div className="flex items-center justify-between">
              <div className="rounded-lg bg-cyber-cyan/10 p-2.5 text-cyber-cyan">
                <Mail className="h-5 w-5" />
              </div>
              <ArrowRight className="h-4 w-4 text-slate-500 group-hover:text-cyber-cyan transition-colors" />
            </div>

            <h2 className="mt-4 text-base font-semibold text-white">
              Scan Message or Email
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Detect phishing, OTP scams, urgency tactics, and embedded suspicious links.
            </p>
          </Link>

          <Link
            to="/scanner"
            className="cs-card p-5 hover:border-cyber-cyan/50 transition-colors group"
          >
            <div className="flex items-center justify-between">
              <div className="rounded-lg bg-cyber-blue/15 p-2.5 text-blue-300">
                <Link2 className="h-5 w-5" />
              </div>
              <ArrowRight className="h-4 w-4 text-slate-500 group-hover:text-cyber-cyan transition-colors" />
            </div>

            <h2 className="mt-4 text-base font-semibold text-white">
              Inspect Suspicious Link
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Static local URL anatomy check for lookalike domains, IP hosts, and risky extensions.
            </p>
          </Link>

          <Link
            to="/scanner"
            className="cs-card p-5 hover:border-cyber-cyan/50 transition-colors group"
          >
            <div className="flex items-center justify-between">
              <div className="rounded-lg bg-purple-500/15 p-2.5 text-purple-300">
                <QrCode className="h-5 w-5" />
              </div>
              <ArrowRight className="h-4 w-4 text-slate-500 group-hover:text-cyber-cyan transition-colors" />
            </div>

            <h2 className="mt-4 text-base font-semibold text-white">
              Scan QR Code
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Upload a QR image to inspect hidden URLs before opening them.
            </p>
          </Link>
        </div>
      </div>

      {/* Recent Scans */}
      <div className="cs-card p-5 sm:p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-white">
            {t.dashboard.recentActivity}
          </h2>

          <Link
            to="/history"
            className="text-xs font-medium text-cyber-cyan hover:text-cyan-300"
          >
            {t.dashboard.viewAllHistory}
          </Link>
        </div>

        {loading ? (
          <div className="flex items-center gap-2 py-6 text-sm text-slate-400">
            <Loader2 className="h-4 w-4 animate-spin text-cyber-cyan" />
            Loading your recent scans...
          </div>
        ) : !summary || summary.recent_scans.length === 0 ? (
          <div className="rounded-xl border border-navy-600/70 bg-navy-900/60 p-6 text-center">
            <ShieldCheck className="mx-auto h-8 w-8 text-cyber-cyan/70" />

            <p className="mt-2 text-sm font-medium text-white">
              {t.dashboard.noScansTitle}
            </p>

            <p className="mt-1 text-xs text-slate-400">
              {t.dashboard.noScansDesc}
            </p>
          </div>
        ) : (
          <div className="divide-y divide-navy-700/70">
            {summary.recent_scans.map((scan) => {
              const badge =
                riskBadge[scan.risk_level] ??
                riskBadge.no_strong_warning_signs;

              return (
                <div
                  key={scan.scan_id}
                  className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="flex items-center gap-3">
                    <span className="rounded-md border border-navy-600 bg-navy-900 px-2 py-0.5 text-[11px] font-mono uppercase text-slate-300">
                      {scan.scan_type}
                    </span>

                    <span
                      className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${badge.style}`}
                    >
                      {badge.label}
                    </span>
                  </div>

                  <div className="flex items-center gap-4 text-xs text-slate-400">
                    <span className="font-mono text-slate-200">
                      Score: {scan.risk_score}/100
                    </span>

                    <span>
                      {new Date(scan.created_at).toLocaleString()}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Safety Tip */}
      <div className="cs-card p-4 flex items-start gap-3 border-cyber-cyan/25 bg-cyber-cyan/5">
        <ShieldCheck className="h-5 w-5 text-cyber-cyan shrink-0 mt-0.5" />

        <p className="text-xs text-slate-300 leading-relaxed">
          <strong className="text-white">Safety Reminder:</strong>{" "}
          Legitimate banks, government agencies, and delivery services never
          ask for your OTP, PIN, CVV, or remote-access app installation over
          SMS, WhatsApp, or QR codes.
        </p>
      </div>
    </div>
  );
}
