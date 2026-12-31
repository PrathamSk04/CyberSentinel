export type RiskLevel =
  | "no_strong_warning_signs"
  | "suspicious"
  | "likely_scam";

export interface HealthResponse {
  status: "ok" | "degraded";
  service: string;
  version: string;
  environment: string;
  database_engine: "mongodb";
  database_status: "connected" | "disconnected";
  database_error?: string | null;
  collections_ready: boolean;
  timestamp: string;
}
