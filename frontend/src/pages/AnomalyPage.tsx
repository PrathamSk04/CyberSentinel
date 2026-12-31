import { useCallback, useEffect, useMemo, useState } from "react";
import {
    Activity,
    AlertCircle,
    AlertTriangle,
    BrainCircuit,
    CheckCircle2,
    Clock3,
    Info,
    Loader2,
    RefreshCw,
    ShieldCheck,
    TrendingUp,
    FlaskConical,
} from "lucide-react";

import { extractApiError } from "../services/api";
import {
    fetchMyAnomalyReportApi,
    fetchAnomalyDemoApi,
    type AnomalyDemoScenario,
    type AnomalyFactor,
    type AnomalyLevel,
    type IndividualAnomalyReport,
} from "../services/anomalyApi";

const levelMeta: Record<
    AnomalyLevel,
    {
        title: string;
        description: string;
        className: string;
        icon: typeof ShieldCheck;
    }
> = {
    normal: {
        title: "Normal behaviour",
        description:
            "Your recent scanning activity is broadly consistent with your personal baseline.",
        className:
            "border-emerald-400/30 bg-emerald-400/10 text-emerald-200",
        icon: ShieldCheck,
    },
    moderate: {
        title: "Moderate deviation",
        description:
            "Some changes in your recent scanning behaviour deserve attention.",
        className:
            "border-amber-400/30 bg-amber-400/10 text-amber-200",
        icon: AlertTriangle,
    },
    high: {
        title: "High deviation detected",
        description:
            "Your recent scanning behaviour differs substantially from your personal baseline.",
        className: "border-red-400/30 bg-red-400/10 text-red-200",
        icon: AlertCircle,
    },
    insufficient_data: {
        title: "Not enough data yet",
        description:
            "More scan history is needed before a reliable personal baseline can be established.",
        className:
            "border-slate-500/40 bg-slate-500/10 text-slate-200",
        icon: Info,
    },
};

const metricMeta: Record<string, { title: string; description: string }> = {
    scanning_frequency: {
        title: "Scanning frequency",
        description: "Compares your average daily scan volume.",
    },
    high_risk_proportion: {
        title: "High-risk scan proportion",
        description:
            "Compares the share of suspicious and likely-scam results.",
    },
    scan_type_distribution: {
        title: "Scan-type distribution",
        description:
            "Checks whether your mix of message, URL and QR scans changed.",
    },
};

const demoScenarios: {
    value: AnomalyDemoScenario;
    title: string;
    description: string;
    className: string;
}[] = [
        {
            value: "normal",
            title: "Normal",
            description: "Activity remains consistent with the baseline.",
            className:
                "border-emerald-400/30 hover:border-emerald-400/70 hover:bg-emerald-400/10",
        },
        {
            value: "moderate",
            title: "Moderate",
            description: "A noticeable increase in high-risk scan proportion.",
            className:
                "border-amber-400/30 hover:border-amber-400/70 hover:bg-amber-400/10",
        },
        {
            value: "high",
            title: "High",
            description: "A substantial increase in risky activity and scan volume.",
            className:
                "border-red-400/30 hover:border-red-400/70 hover:bg-red-400/10",
        },
    ];

function formatMetricValue(value: unknown): string {
    if (value === null || value === undefined) return "—";

    if (typeof value === "number") {
        return Number.isInteger(value) ? String(value) : value.toFixed(2);
    }

    if (typeof value === "string" || typeof value === "boolean") {
        return String(value);
    }

    if (Array.isArray(value)) {
        return value.length ? value.join(", ") : "None";
    }

    if (typeof value === "object") {
        return Object.entries(value as Record<string, unknown>)
            .map(
                ([key, item]) =>
                    `${key.replace(/_/g, " ")}: ${formatMetricValue(item)}`,
            )
            .join(" · ");
    }

    return "—";
}

function humanizeMetric(key: string): string {
    return key
        .replace(/_/g, " ")
        .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function FactorCard({ factor }: { factor: AnomalyFactor }) {
    const meta = metricMeta[factor.metric] ?? {
        title: humanizeMetric(factor.metric),
        description:
            "A comparison between your baseline and recent activity.",
    };

    const deviation = Math.max(
        0,
        Math.min(1, factor.deviation_score),
    );

    const baselineEntries = Object.entries(factor.baseline ?? {});
    const currentEntries = Object.entries(factor.current ?? {});

    return (
        <section className="cs-card p-5">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div>
                    <h3 className="text-sm font-semibold text-white">
                        {meta.title}
                    </h3>
                    <p className="mt-1 text-xs text-slate-400">
                        {meta.description}
                    </p>
                </div>

                <span className="shrink-0 rounded-full border border-navy-500 bg-navy-900 px-2.5 py-1 text-xs font-mono text-cyber-cyan">
                    {Math.round(deviation * 100)}% deviation
                </span>
            </div>

            <div className="mt-4 h-2 overflow-hidden rounded-full bg-navy-950">
                <div
                    className="h-full rounded-full bg-gradient-to-r from-cyber-cyan to-blue-500 transition-all"
                    style={{ width: `${deviation * 100}%` }}
                />
            </div>

            <div className="mt-4 grid gap-3 sm:grid-cols-2">
                <div className="rounded-lg border border-navy-600/70 bg-navy-900/70 p-3">
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        Personal baseline
                    </p>

                    <div className="mt-2 space-y-1.5">
                        {baselineEntries.length ? (
                            baselineEntries.map(([key, value]) => (
                                <p
                                    key={key}
                                    className="flex justify-between gap-3 text-xs"
                                >
                                    <span className="text-slate-400">
                                        {humanizeMetric(key)}
                                    </span>
                                    <span className="text-right text-slate-200">
                                        {formatMetricValue(value)}
                                    </span>
                                </p>
                            ))
                        ) : (
                            <p className="text-xs text-slate-500">
                                No baseline details
                            </p>
                        )}
                    </div>
                </div>

                <div className="rounded-lg border border-navy-600/70 bg-navy-900/70 p-3">
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        Recent activity
                    </p>

                    <div className="mt-2 space-y-1.5">
                        {currentEntries.length ? (
                            currentEntries.map(([key, value]) => (
                                <p
                                    key={key}
                                    className="flex justify-between gap-3 text-xs"
                                >
                                    <span className="text-slate-400">
                                        {humanizeMetric(key)}
                                    </span>
                                    <span className="text-right text-slate-200">
                                        {formatMetricValue(value)}
                                    </span>
                                </p>
                            ))
                        ) : (
                            <p className="text-xs text-slate-500">
                                No recent details
                            </p>
                        )}
                    </div>
                </div>
            </div>

            <p className="mt-4 border-t border-navy-600/60 pt-3 text-xs leading-relaxed text-slate-300">
                {factor.explanation}
            </p>
        </section>
    );
}

function InsufficientData({
    explanation,
}: {
    explanation: string | null;
}) {
    return (
        <div className="cs-card p-6 sm:p-8">
            <div className="mx-auto flex max-w-xl flex-col items-center text-center">
                <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-cyber-cyan/25 bg-cyber-cyan/10 text-cyber-cyan">
                    <Clock3 className="h-7 w-7" />
                </div>

                <h2 className="mt-4 text-lg font-semibold text-white">
                    Build your personal baseline
                </h2>

                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                    The detector needs 14 complete baseline days, at least 20
                    scans across those days, and at least 5 scans in the
                    following 7-day evaluation window.
                </p>

                {explanation && (
                    <p className="mt-3 text-xs text-slate-300">
                        {explanation}
                    </p>
                )}

                <div className="mt-6 grid w-full gap-3 text-left sm:grid-cols-3">
                    {[
                        ["14 days", "Baseline history"],
                        ["20 scans", "Minimum baseline scans"],
                        ["5 scans", "Minimum recent scans"],
                    ].map(([value, label]) => (
                        <div
                            key={label}
                            className="rounded-lg border border-navy-600 bg-navy-900/70 p-3"
                        >
                            <p className="text-lg font-bold font-mono text-cyber-cyan">
                                {value}
                            </p>
                            <p className="mt-1 text-[11px] text-slate-400">
                                {label}
                            </p>
                        </div>
                    ))}
                </div>
            </div>
        </div>
    );
}

/**
 * Demo section:
 * - Calls the separate synthetic-data demo endpoint.
 * - Does not replace or modify the authenticated real report.
 * - Uses the same backend anomaly calculation service.
 */
function DemoPanel() {
    const [scenario, setScenario] =
        useState<AnomalyDemoScenario>("normal");

    const [demoReport, setDemoReport] =
        useState<IndividualAnomalyReport | null>(null);

    const [demoLoading, setDemoLoading] = useState(false);
    const [demoError, setDemoError] = useState<string | null>(null);

    const runDemo = useCallback(
        async (selectedScenario: AnomalyDemoScenario) => {
            setScenario(selectedScenario);
            setDemoLoading(true);
            setDemoError(null);

            try {
                const result =
                    await fetchAnomalyDemoApi(selectedScenario);

                setDemoReport(result);
            } catch (err) {
                setDemoReport(null);
                setDemoError(
                    extractApiError(
                        err,
                        "Could not load the selected demo scenario.",
                    ),
                );
            } finally {
                setDemoLoading(false);
            }
        },
        [],
    );

    const demoLevel = demoReport
        ? levelMeta[demoReport.anomaly_level]
        : null;

    const DemoLevelIcon = demoLevel?.icon ?? BrainCircuit;

    const demoScore = demoReport?.anomaly_score;
    const demoScoreText =
        demoScore === null || demoScore === undefined
            ? "—"
            : Math.round(demoScore).toString();

    const demoContributionTotal = useMemo(
        () =>
            demoReport?.factors.reduce(
                (sum, factor) => sum + factor.contribution,
                0,
            ) ?? 0,
        [demoReport],
    );

    return (
        <section className="cs-card space-y-5 border border-violet-400/20 bg-violet-400/[0.03] p-5 sm:p-6">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div>
                    <div className="flex items-center gap-2 text-violet-300">
                        <FlaskConical className="h-5 w-5" />
                        <span className="text-xs font-semibold uppercase tracking-[0.16em]">
                            Interactive demonstration
                        </span>
                    </div>

                    <h2 className="mt-2 text-lg font-semibold text-white">
                        Explore anomaly detection scenarios
                    </h2>

                    <p className="mt-1 max-w-2xl text-xs leading-relaxed text-slate-400">
                        Run predefined synthetic scenarios to see how the
                        detector responds to different scanning patterns.
                    </p>
                </div>

                <span className="inline-flex w-fit items-center gap-1.5 rounded-full border border-violet-400/30 bg-violet-400/10 px-3 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-violet-200">
                    <FlaskConical className="h-3 w-3" />
                    Simulated data only
                </span>
            </div>

            <div className="grid gap-3 md:grid-cols-3">
                {demoScenarios.map((item) => {
                    const selected = scenario === item.value;

                    return (
                        <button
                            key={item.value}
                            type="button"
                            onClick={() => void runDemo(item.value)}
                            disabled={demoLoading}
                            className={`rounded-xl border p-4 text-left transition-all disabled:cursor-not-allowed disabled:opacity-50 ${item.className
                                } ${selected
                                    ? "ring-1 ring-cyber-cyan/60 bg-navy-800"
                                    : "bg-navy-900/60"
                                }`}
                        >
                            <div className="flex items-center justify-between gap-2">
                                <span className="text-sm font-semibold text-white">
                                    {item.title}
                                </span>

                                {selected && (
                                    <CheckCircle2 className="h-4 w-4 text-cyber-cyan" />
                                )}
                            </div>

                            <p className="mt-2 text-xs leading-relaxed text-slate-400">
                                {item.description}
                            </p>
                        </button>
                    );
                })}
            </div>

            <div className="flex flex-wrap items-center gap-3">
                <button
                    type="button"
                    onClick={() => void runDemo(scenario)}
                    disabled={demoLoading}
                    className="inline-flex items-center justify-center gap-2 rounded-lg bg-violet-500 px-4 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-violet-400 disabled:cursor-not-allowed disabled:opacity-50"
                >
                    {demoLoading ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                    ) : (
                        <RefreshCw className="h-4 w-4" />
                    )}
                    {demoLoading ? "Running simulation..." : "Run selected simulation"}
                </button>

                <p className="text-[11px] text-slate-500">
                    This demonstration does not alter your personal scan
                    history.
                </p>
            </div>

            {demoError && (
                <div
                    role="alert"
                    className="flex items-start gap-3 rounded-lg border border-risk-scam/40 bg-risk-scam/10 px-4 py-3 text-sm text-red-200"
                >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                    <div>
                        <p className="font-semibold">
                            Unable to run simulation
                        </p>
                        <p className="mt-1 text-xs text-red-100/80">
                            {demoError}
                        </p>
                    </div>
                </div>
            )}

            {demoLoading && (
                <div className="flex min-h-32 flex-col items-center justify-center gap-2 rounded-lg border border-navy-600 bg-navy-900/60 p-5">
                    <Loader2 className="h-6 w-6 animate-spin text-violet-300" />
                    <p className="text-xs text-slate-300">
                        Calculating simulated anomaly report...
                    </p>
                </div>
            )}

            {!demoLoading && demoReport && (
                <div className="space-y-4 border-t border-navy-600/70 pt-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                            <h3 className="text-sm font-semibold text-white">
                                Simulation result
                            </h3>
                            <p className="mt-1 text-xs text-slate-400">
                                Scenario:{" "}
                                <span className="font-semibold capitalize text-violet-200">
                                    {scenario}
                                </span>
                            </p>
                        </div>

                        <span className="rounded-full border border-violet-400/30 bg-violet-400/10 px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-violet-200">
                            Synthetic report
                        </span>
                    </div>

                    {demoReport.anomaly_level === "insufficient_data" ||
                        !demoReport.baseline_eligible ? (
                        <InsufficientData
                            explanation={demoReport.explanation}
                        />
                    ) : (
                        <>
                            <section className="grid gap-4 lg:grid-cols-[1.1fr_0.9fr]">
                                <div className="rounded-xl border border-navy-600 bg-navy-900/70 p-5 sm:flex sm:items-center sm:gap-5">
                                    <div
                                        className="relative mx-auto flex h-36 w-36 shrink-0 items-center justify-center rounded-full sm:mx-0"
                                        style={{
                                            background: `conic-gradient(${demoReport.anomaly_level ===
                                                    "high"
                                                    ? "#f87171"
                                                    : demoReport.anomaly_level ===
                                                        "moderate"
                                                        ? "#fbbf24"
                                                        : "#34d399"
                                                } ${demoScore ?? 0}%, #172338 0)`,
                                        }}
                                    >
                                        <div className="absolute inset-2 flex flex-col items-center justify-center rounded-full bg-navy-900">
                                            <span className="font-mono text-4xl font-bold text-white">
                                                {demoScoreText}
                                            </span>
                                            <span className="mt-1 text-[10px] uppercase tracking-widest text-slate-500">
                                                out of 100
                                            </span>
                                        </div>
                                    </div>

                                    <div className="mt-4 min-w-0 flex-1 text-center sm:mt-0 sm:text-left">
                                        <span
                                            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${demoLevel?.className}`}
                                        >
                                            <DemoLevelIcon className="h-3.5 w-3.5" />
                                            {demoLevel?.title}
                                        </span>

                                        <h4 className="mt-3 text-base font-semibold text-white">
                                            Simulated deviation score
                                        </h4>

                                        <p className="mt-2 text-xs leading-relaxed text-slate-400">
                                            {demoLevel?.description}
                                        </p>

                                        {demoReport.explanation && (
                                            <p className="mt-2 text-xs leading-relaxed text-slate-300">
                                                {demoReport.explanation}
                                            </p>
                                        )}
                                    </div>
                                </div>

                                <div className="rounded-xl border border-navy-600 bg-navy-900/70 p-5">
                                    <div className="flex items-center gap-2">
                                        <Activity className="h-4 w-4 text-cyber-cyan" />
                                        <h4 className="text-sm font-semibold text-white">
                                            Simulation overview
                                        </h4>
                                    </div>

                                    <div className="mt-4 space-y-3">
                                        <div className="flex items-center justify-between border-b border-navy-600/60 pb-3">
                                            <span className="text-xs text-slate-400">
                                                Baseline status
                                            </span>
                                            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-300">
                                                <CheckCircle2 className="h-3.5 w-3.5" />
                                                Eligible
                                            </span>
                                        </div>

                                        <div className="flex items-center justify-between border-b border-navy-600/60 pb-3">
                                            <span className="text-xs text-slate-400">
                                                Factors evaluated
                                            </span>
                                            <span className="font-mono text-sm text-white">
                                                {demoReport.factors.length}
                                            </span>
                                        </div>

                                        <div className="flex items-center justify-between border-b border-navy-600/60 pb-3">
                                            <span className="text-xs text-slate-400">
                                                Weighted contribution
                                            </span>
                                            <span className="font-mono text-sm text-white">
                                                {(
                                                    demoContributionTotal * 100
                                                ).toFixed(1)}
                                                %
                                            </span>
                                        </div>

                                        <div className="flex items-start justify-between gap-4">
                                            <span className="text-xs text-slate-400">
                                                Data source
                                            </span>
                                            <span className="max-w-[58%] text-right text-xs text-violet-200">
                                                Synthetic scan records
                                            </span>
                                        </div>
                                    </div>
                                </div>
                            </section>

                            <section>
                                <div className="mb-3 flex items-center gap-2">
                                    <TrendingUp className="h-4 w-4 text-cyber-cyan" />
                                    <h4 className="text-sm font-semibold text-white">
                                        Simulation factor breakdown
                                    </h4>
                                </div>

                                {demoReport.factors.length ? (
                                    <div className="grid gap-4 xl:grid-cols-2">
                                        {demoReport.factors.map((factor) => (
                                            <FactorCard
                                                key={factor.metric}
                                                factor={factor}
                                            />
                                        ))}
                                    </div>
                                ) : (
                                    <div className="rounded-lg border border-navy-600 bg-navy-900/60 p-4 text-xs text-slate-400">
                                        No factor details were returned by the
                                        simulation service.
                                    </div>
                                )}
                            </section>
                        </>
                    )}
                </div>
            )}
        </section>
    );
}

export function AnomalyPage() {
    const [report, setReport] =
        useState<IndividualAnomalyReport | null>(null);

    const [loading, setLoading] = useState(true);
    const [refreshing, setRefreshing] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const loadReport = useCallback(async (manual = false) => {
        if (manual) {
            setRefreshing(true);
        } else {
            setLoading(true);
        }

        setError(null);

        try {
            const result = await fetchMyAnomalyReportApi();
            setReport(result);
        } catch (err) {
            setError(
                extractApiError(
                    err,
                    "Could not load your behavioural anomaly report.",
                ),
            );
        } finally {
            setLoading(false);
            setRefreshing(false);
        }
    }, []);

    useEffect(() => {
        void loadReport();
    }, [loadReport]);

    const level = report ? levelMeta[report.anomaly_level] : null;
    const LevelIcon = level?.icon ?? BrainCircuit;

    const score = report?.anomaly_score;

    const scoreText =
        score === null || score === undefined
            ? "—"
            : Math.round(score).toString();

    const contributionTotal = useMemo(
        () =>
            report?.factors.reduce(
                (sum, factor) => sum + factor.contribution,
                0,
            ) ?? 0,
        [report],
    );

    return (
        <div className="space-y-6">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div>
                    <div className="flex items-center gap-2 text-cyber-cyan">
                        <BrainCircuit className="h-5 w-5" />
                        <span className="text-xs font-semibold uppercase tracking-[0.18em]">
                            Personal security analytics
                        </span>
                    </div>

                    <h1 className="mt-2 text-2xl font-semibold tracking-tight text-white">
                        Behavioural Anomaly Detection
                    </h1>

                    <p className="mt-1 max-w-2xl text-sm text-slate-400">
                        Understand changes in your scanning behaviour by
                        comparing recent activity with your own historical
                        pattern.
                    </p>
                </div>

                <button
                    type="button"
                    onClick={() => void loadReport(true)}
                    disabled={loading || refreshing}
                    className="inline-flex items-center justify-center gap-2 self-start rounded-lg border border-navy-500 bg-navy-800 px-3.5 py-2 text-xs font-semibold text-slate-200 transition-colors hover:border-cyber-cyan/50 hover:text-cyber-cyan disabled:cursor-not-allowed disabled:opacity-50"
                >
                    {refreshing ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                    ) : (
                        <RefreshCw className="h-4 w-4" />
                    )}
                    Refresh report
                </button>
            </div>

            {error && (
                <div
                    role="alert"
                    className="flex items-start gap-3 rounded-lg border border-risk-scam/40 bg-risk-scam/10 px-4 py-3 text-sm text-red-200"
                >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />

                    <div>
                        <p className="font-semibold">
                            Unable to load anomaly report
                        </p>
                        <p className="mt-1 text-xs text-red-100/80">
                            {error}
                        </p>
                    </div>

                    <button
                        type="button"
                        onClick={() => void loadReport(true)}
                        className="ml-auto text-xs underline"
                    >
                        Retry
                    </button>
                </div>
            )}

            {loading && !report ? (
                <div className="cs-card flex min-h-64 flex-col items-center justify-center gap-3 p-8">
                    <Loader2 className="h-8 w-8 animate-spin text-cyber-cyan" />
                    <p className="text-sm text-slate-300">
                        Analysing your scan history…
                    </p>
                </div>
            ) : (
                report && (
                    <>
                        {report.anomaly_level === "insufficient_data" ||
                            !report.baseline_eligible ? (
                            <InsufficientData
                                explanation={report.explanation}
                            />
                        ) : (
                            <>
                                <section className="grid gap-4 lg:grid-cols-[1.1fr_0.9fr]">
                                    <div className="cs-card flex flex-col gap-5 p-5 sm:flex-row sm:items-center sm:p-6">
                                        <div
                                            className="relative mx-auto flex h-40 w-40 shrink-0 items-center justify-center rounded-full sm:mx-0"
                                            style={{
                                                background: `conic-gradient(${report.anomaly_level ===
                                                        "high"
                                                        ? "#f87171"
                                                        : report.anomaly_level ===
                                                            "moderate"
                                                            ? "#fbbf24"
                                                            : "#34d399"
                                                    } ${score ?? 0}%, #172338 0)`,
                                            }}
                                        >
                                            <div className="absolute inset-2 flex flex-col items-center justify-center rounded-full bg-navy-900">
                                                <span className="font-mono text-4xl font-bold text-white">
                                                    {scoreText}
                                                </span>
                                                <span className="mt-1 text-[10px] uppercase tracking-widest text-slate-500">
                                                    out of 100
                                                </span>
                                            </div>
                                        </div>

                                        <div className="min-w-0 flex-1 text-center sm:text-left">
                                            <span
                                                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${level?.className}`}
                                            >
                                                <LevelIcon className="h-3.5 w-3.5" />
                                                {level?.title}
                                            </span>

                                            <h2 className="mt-3 text-lg font-semibold text-white">
                                                Your behavioural deviation
                                                score
                                            </h2>

                                            <p className="mt-2 text-sm leading-relaxed text-slate-400">
                                                {level?.description}
                                            </p>

                                            {report.explanation && (
                                                <p className="mt-3 text-xs leading-relaxed text-slate-300">
                                                    {report.explanation}
                                                </p>
                                            )}
                                        </div>
                                    </div>

                                    <div className="cs-card p-5 sm:p-6">
                                        <div className="flex items-center gap-2">
                                            <Activity className="h-4 w-4 text-cyber-cyan" />
                                            <h2 className="text-sm font-semibold text-white">
                                                Analysis overview
                                            </h2>
                                        </div>

                                        <div className="mt-4 space-y-3">
                                            <div className="flex items-center justify-between border-b border-navy-600/60 pb-3">
                                                <span className="text-xs text-slate-400">
                                                    Baseline status
                                                </span>
                                                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-300">
                                                    <CheckCircle2 className="h-3.5 w-3.5" />
                                                    Eligible
                                                </span>
                                            </div>

                                            <div className="flex items-center justify-between border-b border-navy-600/60 pb-3">
                                                <span className="text-xs text-slate-400">
                                                    Factors evaluated
                                                </span>
                                                <span className="font-mono text-sm text-white">
                                                    {report.factors.length}
                                                </span>
                                            </div>

                                            <div className="flex items-center justify-between border-b border-navy-600/60 pb-3">
                                                <span className="text-xs text-slate-400">
                                                    Combined weighted
                                                    contribution
                                                </span>
                                                <span className="font-mono text-sm text-white">
                                                    {(
                                                        contributionTotal * 100
                                                    ).toFixed(1)}
                                                    %
                                                </span>
                                            </div>

                                            <div className="flex items-start justify-between gap-4">
                                                <span className="text-xs text-slate-400">
                                                    Evaluation method
                                                </span>
                                                <span className="max-w-[58%] text-right text-xs text-slate-300">
                                                    Personal historical
                                                    baseline
                                                </span>
                                            </div>
                                        </div>
                                    </div>
                                </section>

                                <section>
                                    <div className="mb-3 flex items-center justify-between gap-3">
                                        <div>
                                            <h2 className="text-base font-semibold text-white">
                                                What changed?
                                            </h2>
                                            <p className="mt-1 text-xs text-slate-400">
                                                Each factor compares your
                                                personal baseline with the
                                                evaluation period.
                                            </p>
                                        </div>

                                        <TrendingUp className="h-5 w-5 text-cyber-cyan" />
                                    </div>

                                    {report.factors.length ? (
                                        <div className="grid gap-4 xl:grid-cols-2">
                                            {report.factors.map((factor) => (
                                                <FactorCard
                                                    key={factor.metric}
                                                    factor={factor}
                                                />
                                            ))}
                                        </div>
                                    ) : (
                                        <div className="cs-card p-5 text-sm text-slate-400">
                                            No factor details were returned by
                                            the analysis service.
                                        </div>
                                    )}
                                </section>
                            </>
                        )}
                    </>
                )
            )}

            {/* Separate synthetic demonstration; real report remains untouched. */}
            <DemoPanel />

            <div className="cs-card flex items-start gap-3 border-cyber-cyan/20 bg-cyber-cyan/5 p-4">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyber-cyan" />

                <p className="text-xs leading-relaxed text-slate-300">
                    <strong className="text-white">Important:</strong> An
                    anomaly indicates a deviation from your usual scanning
                    pattern. It does not prove that your account or device is
                    compromised, and it is not a verdict that an activity is
                    malicious. Review the factor explanations and your recent
                    scan history before taking action.
                </p>
            </div>
        </div>
    );
}