
import { api } from "./api";
import type { RiskLevel } from "../types/common";

export interface RecentScanItem {
  scan_id: string;
  scan_type: "message" | "url" | "qr";
  risk_level: RiskLevel;
  risk_score: number;
  detection_summary?: string;
  created_at: string;
}

export interface DailyActivityItem {
  date: string;
  total: number;
  likely_scams: number;
  suspicious: number;
  no_strong_warning: number;
}

export interface DashboardAnalyticsData {
  scan_type_distribution: {
    message: number;
    url: number;
    qr: number;
  };
  daily_activity: DailyActivityItem[];
}

export interface DashboardSummaryResponse {
  total_checks: number;
  likely_scams: number;
  suspicious: number;
  no_strong_warning: number;
  recent_scans: RecentScanItem[];
  analytics: DashboardAnalyticsData;
}

export interface ScanHistoryResponse {
  items: RecentScanItem[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
  has_next: boolean;
  has_prev: boolean;
}

export interface ThreatAdvisory {
  id: number;
  title: string;
  description: string;
  link: string;
  published: string;
  source: string;
  age_hours: number;
}

export interface ThreatFeedGroup {
  advisories: ThreatAdvisory[];
  last_refresh: string | null;
  status: "fresh" | "stale";
  failure_count: number;
}

export interface ThreatPulseFeedsResponse {
  feeds: Record<string, ThreatFeedGroup>;
}

export async function fetchDashboardSummaryApi(
  days: 7 | 30 | 90 = 7
): Promise<DashboardSummaryResponse> {
  const { data } = await api.get<DashboardSummaryResponse>(
    "/dashboard/summary",
    {
      params: { days },
    }
  );

  return data;
}

export async function fetchScanHistoryApi(params: {
  risk_level?: string;
  scan_type?: string;
  q?: string;
  page?: number;
  page_size?: number;
}): Promise<ScanHistoryResponse> {
  const { data } = await api.get<ScanHistoryResponse>(
    "/dashboard/recent-scans",
    { params }
  );

  return data;
}

export async function deleteScanApi(scanId: string): Promise<void> {
  await api.delete(`/dashboard/scans/${encodeURIComponent(scanId)}`);
}

export async function fetchThreatPulseFeedsApi(
  refresh = false
): Promise<ThreatPulseFeedsResponse> {
  const { data } = await api.get<ThreatPulseFeedsResponse>(
    "/dashboard/threatpulse/feeds",
    {
      params: refresh ? { refresh: true } : undefined,
      timeout: refresh ? 120000 : 30000,
    }
  );

  return data;
}
