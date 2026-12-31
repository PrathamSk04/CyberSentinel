
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertCircle,
  CheckCircle2,
  Clock3,
  ExternalLink,
  Loader2,
  Radio,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Database,
  XCircle,
} from "lucide-react";

import { extractApiError } from "../services/api";
import {
  fetchThreatPulseFeedsApi,
  type ThreatFeedGroup,
} from "../services/dashboardApi";

type FeedEntry = [string, ThreatFeedGroup];

function formatRefreshTime(value: string | null): string {
  if (!value) return "Never refreshed";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) return "Unknown";

  return date.toLocaleString();
}

function formatAge(hours: number): string {
  if (!Number.isFinite(hours) || hours < 0) {
    return "Recently published";
  }

  if (hours < 1) return "Less than an hour ago";

  if (hours < 24) {
    return `${Math.floor(hours)} hours ago`;
  }

  const days = Math.floor(hours / 24);
  return `${days} ${days === 1 ? "day" : "days"} ago`;
}

export function ThreatPulsePage() {
  const [feeds, setFeeds] = useState<Record<string, ThreatFeedGroup>>({});
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [selectedFeed, setSelectedFeed] = useState("all");

  // Load the complete latest feed response.
  const loadFeeds = useCallback(async (forceRefresh = false) => {
    if (forceRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }

    setError(null);

    try {
      const res = await fetchThreatPulseFeedsApi(forceRefresh);

      // Replace previous feed state with the latest backend response.
      setFeeds(res.feeds || {});
    } catch (err) {
      setError(
        extractApiError(err, "Failed to load ThreatPulse advisories.")
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadFeeds(false);
  }, [loadFeeds]);

  const feedEntries = Object.entries(feeds) as FeedEntry[];

  const totalAdvisories = feedEntries.reduce(
    (total, [, group]) => total + group.advisories.length,
    0
  );

  const freshFeeds = feedEntries.filter(
    ([, group]) => group.status === "fresh"
  ).length;

  const staleFeeds = feedEntries.filter(
    ([, group]) => group.status === "stale"
  ).length;

  const totalFailures = feedEntries.reduce(
    (total, [, group]) => total + group.failure_count,
    0
  );

  const filteredAdvisories = useMemo(() => {
    const query = search.trim().toLowerCase();

    return feedEntries
      .flatMap(([feedName, group]) =>
        group.advisories
          .filter((advisory) => {
            const matchesFeed =
              selectedFeed === "all" || selectedFeed === feedName;

            const searchableText = [
              advisory.title,
              advisory.description,
              advisory.source,
              advisory.published,
            ]
              .join(" ")
              .toLowerCase();

            return matchesFeed && (!query || searchableText.includes(query));
          })
          .map((advisory) => ({ ...advisory, feedName }))
      )
      // Newest advisories first across all feeds.
      .sort((a, b) => a.age_hours - b.age_hours);
  }, [feedEntries, search, selectedFeed]);

  return (
    <div className="space-y-7 pb-8">
      {/* Page heading */}
      <section className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.2em] text-cyber-cyan">
            <Radio className="h-4 w-4" />
            Threat intelligence centre
          </div>

          <h1 className="mt-2 text-3xl font-bold tracking-tight text-white">
            ThreatPulse
          </h1>

          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-400">
            Monitor cybersecurity advisories and emerging vulnerabilities
            from verified government and cybersecurity organisations.
          </p>
        </div>

        <button
          type="button"
          disabled={refreshing || loading}
          onClick={() => void loadFeeds(true)}
          className="inline-flex items-center justify-center gap-2 self-start rounded-xl border border-cyber-cyan/30 bg-cyber-cyan/10 px-4 py-3 text-sm font-semibold text-cyber-cyan transition hover:border-cyber-cyan/60 hover:bg-cyber-cyan/15 disabled:cursor-not-allowed disabled:opacity-50 sm:self-center"
        >
          <RefreshCw
            className={`h-4 w-4 ${refreshing ? "animate-spin" : ""}`}
          />
          {refreshing ? "Refreshing feeds..." : "Refresh feeds"}
        </button>
      </section>

      {/* Error message */}
      {error && (
        <div className="flex flex-col gap-3 rounded-xl border border-risk-scam/40 bg-risk-scam/10 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-300" />

            <div>
              <p className="text-sm font-semibold text-red-200">
                Unable to update threat intelligence
              </p>
              <p className="mt-1 text-xs text-red-200/80">{error}</p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void loadFeeds(false)}
            disabled={loading}
            className="text-left text-xs font-semibold text-red-200 underline underline-offset-4 hover:text-white disabled:opacity-50"
          >
            Try again
          </button>
        </div>
      )}

      {/* Overview statistics */}
      <section>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">
            Intelligence overview
          </h2>

          <span className="text-[11px] text-slate-500">
            Live cached feed statistics
          </span>
        </div>

        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {/* Total advisories */}
          <div className="cs-card p-4">
            <div className="flex items-center justify-between">
              <div className="rounded-lg bg-cyber-cyan/10 p-2">
                <Database className="h-5 w-5 text-cyber-cyan" />
              </div>

              <span className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
                Total collected
              </span>
            </div>

            <p className="mt-4 text-3xl font-bold text-white">
              {loading ? "—" : totalAdvisories}
            </p>

            <p className="mt-1 text-xs text-slate-400">
              Cached security advisories
            </p>
          </div>

          {/* Healthy feeds */}
          <div className="cs-card p-4">
            <div className="flex items-center justify-between">
              <div className="rounded-lg bg-risk-safe/10 p-2">
                <ShieldCheck className="h-5 w-5 text-emerald-300" />
              </div>

              <span className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
                Healthy feeds
              </span>
            </div>

            <p className="mt-4 text-3xl font-bold text-emerald-300">
              {loading ? "—" : freshFeeds}
              <span className="ml-1 text-sm font-medium text-slate-500">
                / {feedEntries.length}
              </span>
            </p>

            <p className="mt-1 text-xs text-slate-400">
              Successfully refreshed feeds
            </p>
          </div>

          {/* Stale feeds */}
          <div className="cs-card p-4">
            <div className="flex items-center justify-between">
              <div className="rounded-lg bg-risk-suspicious/10 p-2">
                <ShieldAlert className="h-5 w-5 text-amber-300" />
              </div>

              <span className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
                Stale feeds
              </span>
            </div>

            <p className="mt-4 text-3xl font-bold text-amber-300">
              {loading ? "—" : staleFeeds}
            </p>

            <p className="mt-1 text-xs text-slate-400">
              Feeds requiring attention
            </p>
          </div>

          {/* Refresh failures */}
          <div className="cs-card p-4">
            <div className="flex items-center justify-between">
              <div className="rounded-lg bg-risk-scam/10 p-2">
                <Activity className="h-5 w-5 text-red-300" />
              </div>

              <span className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
                Refresh failures
              </span>
            </div>

            <p className="mt-4 text-3xl font-bold text-white">
              {loading ? "—" : totalFailures}
            </p>

            <p className="mt-1 text-xs text-slate-400">
              Reported feed refresh failures
            </p>
          </div>
        </div>
      </section>

      {/* Feed source cards */}
      <section>
        <div className="mb-3">
          <h2 className="text-sm font-semibold text-white">
            Official intelligence sources
          </h2>

          <p className="mt-1 text-xs text-slate-500">
            Select a source to filter its advisories below.
          </p>
        </div>

        {loading ? (
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {[1, 2, 3].map((item) => (
              <div
                key={item}
                className="cs-card h-36 animate-pulse p-4"
              >
                <div className="h-3 w-24 rounded bg-navy-700" />
                <div className="mt-5 h-6 w-16 rounded bg-navy-700" />
                <div className="mt-4 h-2 w-32 rounded bg-navy-700" />
              </div>
            ))}
          </div>
        ) : feedEntries.length === 0 ? (
          <div className="cs-card p-7 text-center">
            <Radio className="mx-auto h-8 w-8 text-cyber-cyan/70" />

            <p className="mt-3 text-sm font-semibold text-white">
              No intelligence sources available
            </p>

            <p className="mt-1 text-xs text-slate-400">
              Refresh the feeds to retrieve official advisories.
            </p>
          </div>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {feedEntries.map(([feedName, group]) => {
              const isFresh = group.status === "fresh";
              const isSelected = selectedFeed === feedName;

              return (
                <button
                  type="button"
                  key={feedName}
                  onClick={() =>
                    setSelectedFeed(isSelected ? "all" : feedName)
                  }
                  aria-pressed={isSelected}
                  className={`cs-card group p-4 text-left transition hover:border-cyber-cyan/40 ${isSelected
                    ? "border-cyber-cyan/60 bg-cyber-cyan/5"
                    : ""
                    }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="truncate text-sm font-semibold text-white">
                        {feedName}
                      </p>

                      <p className="mt-1 text-[10px] text-slate-500">
                        Official security source
                      </p>
                    </div>

                    {isFresh ? (
                      <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-300" />
                    ) : (
                      <XCircle className="h-5 w-5 shrink-0 text-amber-300" />
                    )}
                  </div>

                  <div className="mt-5 flex items-end justify-between">
                    <div>
                      <p className="text-2xl font-bold text-white">
                        {group.advisories.length}
                      </p>

                      <p className="mt-1 text-[10px] text-slate-500">
                        Advisories
                      </p>
                    </div>

                    <span
                      className={`rounded-full border px-2.5 py-1 text-[10px] font-semibold ${isFresh
                        ? "border-risk-safe/30 bg-risk-safe/10 text-emerald-300"
                        : "border-risk-suspicious/30 bg-risk-suspicious/10 text-amber-300"
                        }`}
                    >
                      {isFresh ? "Fresh" : "Stale"}
                    </span>
                  </div>

                  <div className="mt-4 flex items-center gap-1.5 border-t border-navy-700/70 pt-3 text-[10px] text-slate-500">
                    <Clock3 className="h-3 w-3" />

                    <span className="truncate">
                      {formatRefreshTime(group.last_refresh)}
                    </span>
                  </div>

                  {group.failure_count > 0 && (
                    <p className="mt-2 text-[10px] text-amber-300">
                      {group.failure_count} recorded refresh failures
                    </p>
                  )}
                </button>
              );
            })}
          </div>
        )}
      </section>

      {/* Advisory list */}
      <section className="space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-white">
              Security advisories
            </h2>

            <p className="mt-1 text-xs text-slate-500">
              Latest cached information from official intelligence feeds.
            </p>
          </div>

          <div className="relative w-full sm:max-w-xs">
            <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />

            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search advisories..."
              className="w-full rounded-lg border border-navy-600 bg-navy-900 py-2.5 pl-9 pr-3 text-xs text-white outline-none transition placeholder:text-slate-500 focus:border-cyber-cyan/60"
            />
          </div>
        </div>

        {/* Feed filters */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setSelectedFeed("all")}
            className={`rounded-full border px-3 py-1.5 text-[11px] font-medium transition ${selectedFeed === "all"
              ? "border-cyber-cyan/50 bg-cyber-cyan/10 text-cyber-cyan"
              : "border-navy-600 bg-navy-900 text-slate-400 hover:text-white"
              }`}
          >
            All sources
          </button>

          {feedEntries.map(([feedName]) => (
            <button
              type="button"
              key={feedName}
              onClick={() => setSelectedFeed(feedName)}
              className={`rounded-full border px-3 py-1.5 text-[11px] font-medium transition ${selectedFeed === feedName
                ? "border-cyber-cyan/50 bg-cyber-cyan/10 text-cyber-cyan"
                : "border-navy-600 bg-navy-900 text-slate-400 hover:text-white"
                }`}
            >
              {feedName}
            </button>
          ))}
        </div>

        {loading ? (
          <div className="cs-card flex items-center gap-3 p-6 text-sm text-slate-400">
            <Loader2 className="h-5 w-5 animate-spin text-cyber-cyan" />
            Loading security advisories...
          </div>
        ) : filteredAdvisories.length === 0 ? (
          <div className="cs-card p-8 text-center">
            <Search className="mx-auto h-7 w-7 text-slate-500" />

            <p className="mt-3 text-sm font-semibold text-white">
              No matching advisories found
            </p>

            <p className="mt-1 text-xs text-slate-500">
              Try another search term or select a different source.
            </p>

            {(search || selectedFeed !== "all") && (
              <button
                type="button"
                onClick={() => {
                  setSearch("");
                  setSelectedFeed("all");
                }}
                className="mt-4 text-xs font-semibold text-cyber-cyan hover:text-cyan-300"
              >
                Clear filters
              </button>
            )}
          </div>
        ) : (
          <>
            <div className="flex items-center justify-between text-[11px] text-slate-500">
              <span>
                Showing {filteredAdvisories.length} advisories
              </span>

              {refreshing && (
                <span className="flex items-center gap-1.5 text-cyber-cyan">
                  <Loader2 className="h-3 w-3 animate-spin" />
                  Updating feed data...
                </span>
              )}
            </div>

            <div className="space-y-3">
              {filteredAdvisories.map((advisory) => (
                <article
                  key={`${advisory.feedName}-${advisory.id}`}
                  className="cs-card p-4 transition hover:border-navy-500 sm:p-5"
                >
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                    <div className="min-w-0 flex-1">
                      <div className="mb-2 flex flex-wrap items-center gap-2">
                        <span className="rounded-md border border-cyber-cyan/25 bg-cyber-cyan/10 px-2 py-1 text-[10px] font-semibold text-cyber-cyan">
                          {advisory.feedName}
                        </span>

                        <span className="flex items-center gap-1 text-[10px] text-slate-500">
                          <Clock3 className="h-3 w-3" />
                          {formatAge(advisory.age_hours)}
                        </span>
                      </div>

                      <h3 className="text-sm font-semibold leading-relaxed text-white sm:text-base">
                        {advisory.title}
                      </h3>

                      {advisory.description && (
                        <p className="mt-2 text-xs leading-relaxed text-slate-400">
                          {advisory.description}
                        </p>
                      )}
                    </div>

                    {advisory.link && (
                      <a
                        href={advisory.link}
                        target="_blank"
                        rel="noopener noreferrer"
                        title="Open official advisory"
                        className="inline-flex shrink-0 items-center justify-center gap-2 self-start rounded-lg border border-navy-600 px-3 py-2 text-xs font-medium text-cyber-cyan transition hover:border-cyber-cyan/50 hover:bg-cyber-cyan/5"
                      >
                        Official source
                        <ExternalLink className="h-3.5 w-3.5" />
                      </a>
                    )}
                  </div>

                  <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-navy-700/70 pt-3 text-[10px] text-slate-500">
                    <span>Source: {advisory.source}</span>
                    <span>Published: {advisory.published}</span>
                  </div>
                </article>
              ))}
            </div>
          </>
        )}
      </section>

      {/* Footer */}
      {!loading && feedEntries.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-navy-700/60 pt-4 text-[10px] text-slate-500">
          <span>
            ThreatPulse · {feedEntries.length} intelligence sources
          </span>

          <span className="flex items-center gap-1.5">
            <Activity className="h-3 w-3 text-cyber-cyan" />
            Feed monitoring active
          </span>
        </div>
      )}
    </div>
  );
}
