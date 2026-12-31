import { api } from "./api";

export type AnomalyLevel =
    | "normal"
    | "moderate"
    | "high"
    | "insufficient_data";

export type AnomalyDemoScenario = "normal" | "moderate" | "high";

export interface AnomalyFactor {
    metric: string;
    baseline: Record<string, unknown>;
    current: Record<string, unknown>;
    deviation_score: number;
    contribution: number;
    explanation: string;
}

export interface IndividualAnomalyReport {
    user_id: string;
    anomaly_score: number | null;
    anomaly_level: AnomalyLevel;
    baseline_eligible: boolean;
    factors: AnomalyFactor[];
    explanation: string | null;
}

export async function fetchMyAnomalyReportApi(): Promise<IndividualAnomalyReport> {
    const { data } = await api.get<IndividualAnomalyReport>("/anomaly/me");
    return data;
}

export async function fetchAnomalyDemoApi(
    scenario: AnomalyDemoScenario,
): Promise<IndividualAnomalyReport> {
    const { data } = await api.get<IndividualAnomalyReport>(
        "/anomaly/demo",
        {
            params: { scenario },
        },
    );

    return data;
}