import type { RiskLevel, Severity } from '../types/scan';

export interface RiskMeta {
  label: string;
  shortLabel: string;
  description: string;
}

export const RISK_META: Record<RiskLevel, RiskMeta> = {
  safe: {
    label: 'Safe',
    shortLabel: 'Safe',
    description:
      'No heuristic risk indicators were detected in the URL text. This is not a guarantee that the destination is trustworthy.',
  },
  low: {
    label: 'Low risk',
    shortLabel: 'Low',
    description:
      'A few minor indicators were detected. The link may be legitimate, but take a moment to verify it.',
  },
  moderate: {
    label: 'Moderate risk',
    shortLabel: 'Moderate',
    description:
      'Several suspicious characteristics were detected. Treat the link as unverified and avoid entering sensitive information.',
  },
  high: {
    label: 'High risk',
    shortLabel: 'High',
    description:
      'Strong phishing patterns were detected in the URL text. Avoid interacting with the link unless you can verify it independently.',
  },
  critical: {
    label: 'Critical risk',
    shortLabel: 'Critical',
    description:
      'Many serious indicators were detected together. Do not interact with this link; reach the organization through an official channel instead.',
  },
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  low: 'Low indicator',
  medium: 'Medium indicator',
  high: 'High indicator',
  critical: 'Critical indicator',
};

export const CATEGORY_LABEL: Record<string, string> = {
  transport_security: 'Connection security',
  host_structure: 'Address structure',
  url_structure: 'URL structure',
  redirection: 'Redirects',
  homograph: 'Look-alike domain',
  social_engineering: 'Persuasion language',
  brand_impersonation: 'Brand impersonation',
  obfuscation: 'Hidden encoding',
  encoding: 'Hidden encoding',
};

export function categoryLabel(category: string): string {
  return CATEGORY_LABEL[category] ?? 'URL characteristic';
}

export function riskMeta(level: RiskLevel): RiskMeta {
  return RISK_META[level] ?? RISK_META.moderate;
}

export const RISK_ORDER: RiskLevel[] = ['safe', 'low', 'moderate', 'high', 'critical'];
