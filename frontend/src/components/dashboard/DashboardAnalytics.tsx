
import React, { useEffect, useMemo, useState } from "react";
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  Legend,
  AreaChart,
  Area,
  CartesianGrid,
  XAxis,
  YAxis,
  BarChart,
  Bar,
} from "recharts";
import {
  Loader2,
  RefreshCw,
  AlertTriangle,
  ShieldCheck,
  Activity,
} from "lucide-react";

import {
  fetchDashboardSummaryApi,
  type DashboardSummaryResponse,
} from "../../services/dashboardApi";

interface DashboardAnalyticsProps {
  className?: string;
}

type DaysFilter = 7 | 30 | 90;

const SCAN_COLORS = ["#3B82F6", "#8B5CF6", "#06B6D4"];
const RISK_COLORS = ["#10B981", "#F59E0B", "#EF4444"];

const formatDate = (value: string) => {
  const date = new Date(`${value}T00:00:00`);

  return date.toLocaleDateString("en-IN", {
    day: "numeric",
    month: "short",
  });
};

export const DashboardAnalytics: React.FC<DashboardAnalyticsProps> = ({
  className = "",
}) => {
  const [days, setDays] = useState<DaysFilter>(30);
  const [data, setData] = useState<DashboardSummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAnalytics = async (selectedDays: DaysFilter) => {
    try {
      setLoading(true);
      setError(null);

      const response = await fetchDashboardSummaryApi(selectedDays);
      setData(response);
    } catch (err) {
      console.error("Failed to load dashboard analytics:", err);
      setError("Unable to load dashboard analytics. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAnalytics(days);
  }, [days]);

  const scanTypeData = useMemo(() => {
    const distribution = data?.analytics.scan_type_distribution;

    return [
      { name: "Message", value: distribution?.message ?? 0 },
      { name: "URL", value: distribution?.url ?? 0 },
      { name: "QR", value: distribution?.qr ?? 0 },
    ];
  }, [data]);

  const riskData = useMemo(() => {
    const daily = data?.analytics.daily_activity ?? [];

    return [
      {
        name: "No Strong Warning",
        value: daily.reduce(
          (sum, item) => sum + item.no_strong_warning,
          0
        ),
      },
      {
        name: "Suspicious",
        value: daily.reduce(
          (sum, item) => sum + item.suspicious,
          0
        ),
      },
      {
        name: "Likely Scam",
        value: daily.reduce(
          (sum, item) => sum + item.likely_scams,
          0
        ),
      },
    ];
  }, [data]);

  const dailyActivity = useMemo(
    () =>
      (data?.analytics.daily_activity ?? []).map((item) => ({
        ...item,
        label: formatDate(item.date),
        threats: item.suspicious + item.likely_scams,
      })),
    [data]
  );

  if (loading && !data) {
    return (
      <div
        className={`flex min-h-[300px] items-center justify-center ${className}`}
      >
        <div className="text-center">
          <Loader2 className="mx-auto mb-3 h-8 w-8 animate-spin text-primary" />
          <p className="text-sm text-muted-foreground">
            Loading dashboard analytics...
          </p>
        </div>
      </div>
    );
  }

  if (error && !data) {
    return (
      <div
        className={`rounded-xl border border-red-500/30 bg-red-500/5 p-6 ${className}`}
      >
        <div className="flex items-center gap-2 text-red-500">
          <AlertTriangle className="h-5 w-5" />
          <p className="font-medium">{error}</p>
        </div>

        <button
          type="button"
          onClick={() => void loadAnalytics(days)}
          className="mt-4 rounded-lg bg-primary px-4 py-2 text-sm font-medium text-white"
        >
          Retry
        </button>
      </div>
    );
  }

  if (!data) return null;

  const summaryCards = [
    {
      title: "Total Scans",
      value: data.total_checks,
      description: "All-time scans",
      icon: Activity,
      color: "text-blue-500",
    },
    {
      title: "No Strong Warning",
      value: data.no_strong_warning,
      description: "All-time scans",
      icon: ShieldCheck,
      color: "text-emerald-500",
    },
    {
      title: "Suspicious",
      value: data.suspicious,
      description: "All-time scans",
      icon: AlertTriangle,
      color: "text-amber-500",
    },
    {
      title: "Likely Scam",
      value: data.likely_scams,
      description: "All-time scans",
      icon: AlertTriangle,
      color: "text-red-500",
    },
  ];

  return (
    <section className={`space-y-6 ${className}`}>
      {/* Analytics Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-foreground">
            Dashboard Analytics
          </h2>

          <p className="text-sm text-muted-foreground">
            Review your scanning activity and detected threats.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex rounded-lg border border-border bg-background p-1">
            {([7, 30, 90] as DaysFilter[]).map((option) => (
              <button
                key={option}
                type="button"
                onClick={() => setDays(option)}
                className={`rounded-md px-3 py-1.5 text-sm transition-colors ${days === option
                    ? "bg-primary text-white"
                    : "text-muted-foreground hover:bg-muted"
                  }`}
              >
                {option}D
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => void loadAnalytics(days)}
            disabled={loading}
            aria-label="Refresh analytics"
            className="rounded-lg border border-border p-2 text-muted-foreground hover:bg-muted disabled:opacity-50"
          >
            <RefreshCw
              className={`h-4 w-4 ${loading ? "animate-spin" : ""}`}
            />
          </button>
        </div>
      </div>

      {error && <p className="text-sm text-red-500">{error}</p>}

      {/* Summary Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {summaryCards.map((card) => {
          const Icon = card.icon;

          return (
            <div
              key={card.title}
              className="rounded-xl border border-border bg-card p-5"
            >
              <div className="flex items-center justify-between">
                <p className="text-sm text-muted-foreground">
                  {card.title}
                </p>

                <Icon className={`h-5 w-5 ${card.color}`} />
              </div>

              <p className={`mt-3 text-3xl font-bold ${card.color}`}>
                {card.value}
              </p>

              <p className="mt-1 text-xs text-muted-foreground">
                {card.description}
              </p>
            </div>
          );
        })}
      </div>

      {/* Distribution Charts */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <div className="rounded-xl border border-border bg-card p-5">
          <h3 className="font-semibold text-foreground">
            Scan Type Distribution
          </h3>

          <p className="mb-4 text-sm text-muted-foreground">
            Message, URL and QR scans over the selected period.
          </p>

          {scanTypeData.every((item) => item.value === 0) ? (
            <div className="flex h-[260px] items-center justify-center text-sm text-muted-foreground">
              No scan activity in this period.
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={260}>
              <PieChart>
                <Pie
                  data={scanTypeData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={95}
                  paddingAngle={4}
                >
                  {scanTypeData.map((entry, index) => (
                    <Cell
                      key={entry.name}
                      fill={SCAN_COLORS[index]}
                    />
                  ))}
                </Pie>

                <Tooltip />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="rounded-xl border border-border bg-card p-5">
          <h3 className="font-semibold text-foreground">
            Risk Distribution
          </h3>

          <p className="mb-4 text-sm text-muted-foreground">
            Risk levels across the selected period.
          </p>

          {riskData.every((item) => item.value === 0) ? (
            <div className="flex h-[260px] items-center justify-center text-sm text-muted-foreground">
              No risk data available for this period.
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart
                data={riskData}
                margin={{
                  top: 10,
                  right: 10,
                  left: 0,
                  bottom: 10,
                }}
              >
                <CartesianGrid
                  strokeDasharray="3 3"
                  vertical={false}
                />

                <XAxis
                  dataKey="name"
                  tick={{ fontSize: 11 }}
                />

                <YAxis allowDecimals={false} />
                <Tooltip />

                <Bar
                  dataKey="value"
                  name="Scans"
                  radius={[5, 5, 0, 0]}
                >
                  {riskData.map((entry, index) => (
                    <Cell
                      key={entry.name}
                      fill={RISK_COLORS[index]}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Scanning Activity Trend */}
      <div className="rounded-xl border border-border bg-card p-5">
        <h3 className="font-semibold text-foreground">
          Scanning Activity Trend
        </h3>

        <p className="mb-4 text-sm text-muted-foreground">
          Daily scan volume and detected threats over the last {days} days.
        </p>

        {dailyActivity.every((item) => item.total === 0) ? (
          <div className="flex h-[280px] items-center justify-center text-sm text-muted-foreground">
            No scanning activity in this period.
          </div>
        ) : (
          <ResponsiveContainer width="100%" height={280}>
            <AreaChart
              data={dailyActivity}
              margin={{
                top: 10,
                right: 10,
                left: 0,
                bottom: 0,
              }}
            >
              <CartesianGrid strokeDasharray="3 3" />

              <XAxis
                dataKey="label"
                tick={{ fontSize: 11 }}
              />

              <YAxis allowDecimals={false} />
              <Tooltip />
              <Legend />

              <Area
                type="monotone"
                dataKey="total"
                name="Total Scans"
                stroke="#3B82F6"
                fill="#3B82F6"
                fillOpacity={0.12}
              />

              <Area
                type="monotone"
                dataKey="threats"
                name="Suspicious + Likely Scam"
                stroke="#EF4444"
                fill="#EF4444"
                fillOpacity={0.12}
              />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>
    </section>
  );
};

export default DashboardAnalytics;
