import type { RiskLevel } from "./common";

export type DetectionMethod = "rule_based" | "ml_based" | "sender_check" | "url_analysis";
export type SeverityLevel = "low" | "medium" | "high";

export interface EvidenceItem {
  id: string;
  category: string;
  title: string;
  method: DetectionMethod;
  severity: SeverityLevel;
  weight: number;
  explanation: string;
  recommendation: string;
  matched_text?: string | null;
  start?: number | null;
  end?: number | null;
  field: "message" | "subject" | "sender" | "url" | "qr";
  is_model_assessment: boolean;
}

export interface UrlComponents {
  original_url: string;
  normalized_url: string;
  scheme: string;
  userinfo?: string | null;
  host: string;
  subdomain: string;
  domain: string;
  tld: string;
  registrable_domain: string;
  port?: number | null;
  path: string;
  query: string;
  fragment: string;
  is_https: boolean;
  is_ip_host: boolean;
}

export interface EmbeddedUrlReport {
  url: string;
  risk_score: number;
  risk_level: RiskLevel;
  risk_label: string;
  summary: string;
  components: UrlComponents;
  evidence_count: number;
}

export interface ScanResultResponse {
  scan_id: string;
  scan_type: "message" | "url" | "qr";
  risk_score: number;
  risk_level: RiskLevel;
  risk_label: string;
  summary: string;
  evidence: EvidenceItem[];
  recommendations: string[];
  extracted_urls: string[];
  url_components?: UrlComponents | null;
  url_reports?: EmbeddedUrlReport[];
  score_breakdown: Record<string, number>;
  ml_status: string;
  ml_prediction?: {
    predicted_label: string;
    class_scores: Record<string, number>;
    validated_languages: string[];
    heuristic_ml_signal: number;
  } | null;
  model_version: string;
  disclaimer: string;
  original_message?: string | null;
  original_subject?: string | null;
  original_sender?: string | null;
  created_at: string;
}

export interface MessageScanPayload {
  message: string;
  subject?: string;
  sender?: string;
}
