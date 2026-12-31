import { useCallback, useEffect, useState } from "react";
import { Loader2, Search, ShieldCheck, Trash2 } from "lucide-react";

import { extractApiError } from "../services/api";
import {
  deleteScanApi,
  fetchScanHistoryApi,
  type ScanHistoryResponse,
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

export function HistoryPage() {
  const [data, setData] = useState<ScanHistoryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("all");
  const [typeFilter, setTypeFilter] = useState("all");
  const [page, setPage] = useState(1);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchScanHistoryApi({
        risk_level: riskFilter,
        scan_type: typeFilter,
        q: search.trim() || undefined,
        page,
        page_size: 10,
      });
      setData(res);
    } catch (err) {
      setError(extractApiError(err, "Failed to load scan history."));
    } finally {
      setLoading(false);
    }
  }, [riskFilter, typeFilter, search, page]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  const handleDelete = async (scanId: string) => {
    setDeletingId(scanId);
    setError(null);
    try {
      await deleteScanApi(scanId);
      await loadHistory();
    } catch (err) {
      setError(extractApiError(err, "Could not delete scan record."));
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white tracking-tight">Scan History</h1>
        <p className="mt-1 text-sm text-slate-400">
          Review, search, filter, or delete your saved threat scans.
        </p>
      </div>

      {/* Filters */}
      <div className="cs-card p-4 flex flex-col gap-3 md:flex-row md:items-center">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search scanned text, URLs, or summaries..."
            className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
          />
        </div>

        <select
          value={riskFilter}
          onChange={(e) => {
            setRiskFilter(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-navy-600 bg-navy-900 px-3 py-2 text-sm text-slate-200 focus:border-cyber-cyan focus:outline-none"
        >
          <option value="all">All Risk Levels</option>
          <option value="likely_scam">Likely a scam</option>
          <option value="suspicious">Suspicious</option>
          <option value="no_strong_warning_signs">No strong warning signs</option>
        </select>

        <select
          value={typeFilter}
          onChange={(e) => {
            setTypeFilter(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-navy-600 bg-navy-900 px-3 py-2 text-sm text-slate-200 focus:border-cyber-cyan focus:outline-none"
        >
          <option value="all">All Scan Types</option>
          <option value="message">Message / Email</option>
          <option value="url">Link</option>
          <option value="qr">QR Code</option>
        </select>
      </div>

      {error && (
        <div className="rounded-lg border border-risk-scam/40 bg-risk-scam/10 px-4 py-3 text-sm text-red-200">
          {error}
        </div>
      )}

      {/* Results */}
      <div className="cs-card overflow-hidden">
        {loading ? (
          <div className="flex items-center gap-2 p-6 text-sm text-slate-400">
            <Loader2 className="h-4 w-4 animate-spin text-cyber-cyan" />
            Loading scan history...
          </div>
        ) : !data || data.items.length === 0 ? (
          <div className="p-8 text-center">
            <ShieldCheck className="mx-auto h-8 w-8 text-cyber-cyan/70" />
            <p className="mt-2 text-sm font-medium text-white">No matching scans found</p>
            <p className="mt-1 text-xs text-slate-400">
              Try adjusting your filters or run a new scan in the Threat Scanner.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-navy-700/70">
            {data.items.map((item) => {
              const badge = riskBadge[item.risk_level] ?? riskBadge.no_strong_warning_signs;
              return (
                <div
                  key={item.scan_id}
                  className="p-4 sm:p-5 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between hover:bg-navy-900/40"
                >
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-md border border-navy-600 bg-navy-900 px-2 py-0.5 text-[11px] font-mono uppercase text-slate-300">
                        {item.scan_type}
                      </span>
                      <span className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${badge.style}`}>
                        {badge.label}
                      </span>
                      <span className="font-mono text-xs text-slate-300">
                        {item.risk_score}/100
                      </span>
                      <span className="text-xs text-slate-500">
                        {new Date(item.created_at).toLocaleString()}
                      </span>
                    </div>
                    {item.detection_summary && (
                      <p className="text-sm text-slate-300 line-clamp-2">
                        {item.detection_summary}
                      </p>
                    )}
                  </div>

                  <button
                    type="button"
                    disabled={deletingId === item.scan_id}
                    onClick={() => void handleDelete(item.scan_id)}
                    className="inline-flex items-center gap-1.5 self-start sm:self-center shrink-0 rounded-lg border border-navy-600 px-3 py-1.5 text-xs text-slate-300 hover:border-risk-scam/50 hover:bg-risk-scam/10 hover:text-red-200 disabled:opacity-50 transition-colors"
                  >
                    {deletingId === item.scan_id ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Trash2 className="h-3.5 w-3.5" />
                    )}
                    Delete
                  </button>
                </div>
              );
            })}
          </div>
        )}

        {data && data.pages > 1 && (
          <div className="flex items-center justify-between border-t border-navy-700/70 px-4 py-3 text-xs text-slate-400">
            <span>
              Page {data.page} of {data.pages} ({data.total} total)
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={!data.has_prev}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="rounded-md border border-navy-600 px-3 py-1 text-slate-200 hover:bg-navy-700 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={!data.has_next}
                onClick={() => setPage((p) => p + 1)}
                className="rounded-md border border-navy-600 px-3 py-1 text-slate-200 hover:bg-navy-700 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
