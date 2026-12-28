export type RiskLevel = 'safe' | 'low' | 'moderate' | 'high' | 'critical';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export interface Finding {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  assessment_type: 'heuristic_indicator' | 'informational';
  deduction: number;
  evidence: string;
  explanation: string;
}

export interface UrlScanResponse {
  scan_type: 'url';
  original_url: string;
  normalized_url: string;
  safety_score: number;
  risk_level: RiskLevel;
  total_deduction: number;
  assessment_type: 'static_heuristic_analysis';
  confirmed_threat: boolean;
  findings: Finding[];
  recommended_actions: string[];
  disclaimer: string;
}

export interface StoredScan {
  id: string;
  createdAt: string;
  result: UrlScanResponse;
}
