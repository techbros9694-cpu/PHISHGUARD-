import type { RiskLevel, StoredScan, UrlScanResponse } from '../types/scan';
import { RISK_ORDER } from './risk';

export const HISTORY_STORAGE_KEY = 'phishguard.scan-history.v1';
export const MAX_HISTORY_ITEMS = 50;

export interface HistoryStats {
  totalScans: number;
  averageScore: number | null;
  scansWithIndicators: number;
  highRiskScans: number;
  riskDistribution: Record<RiskLevel, number>;
}

function getStorage(): Storage | null {
  try {
    return typeof window !== 'undefined' ? window.localStorage : null;
  } catch {
    return null;
  }
}

function isValidStoredScan(value: unknown): value is StoredScan {
  if (!value || typeof value !== 'object') {
    return false;
  }
  const scan = value as Partial<StoredScan>;
  const result = scan.result as Partial<UrlScanResponse> | undefined;
  return Boolean(
    typeof scan.id === 'string' &&
      typeof scan.createdAt === 'string' &&
      result &&
      typeof result.original_url === 'string' &&
      typeof result.normalized_url === 'string' &&
      typeof result.safety_score === 'number' &&
      typeof result.risk_level === 'string' &&
      Array.isArray(result.findings) &&
      Array.isArray(result.recommended_actions),
  );
}

export function loadHistory(): StoredScan[] {
  const storage = getStorage();
  if (!storage) {
    return [];
  }
  try {
    const raw = storage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) {
      return [];
    }
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(isValidStoredScan).slice(0, MAX_HISTORY_ITEMS);
  } catch {
    return [];
  }
}

export function saveHistory(scans: StoredScan[]): void {
  const storage = getStorage();
  if (!storage) {
    return;
  }
  try {
    storage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(scans.slice(0, MAX_HISTORY_ITEMS)));
  } catch {
    // Storage can be unavailable or full (for example in private browsing).
  }
}

export function createStoredScan(result: UrlScanResponse): StoredScan {
  let id: string;
  try {
    id = crypto.randomUUID();
  } catch {
    id = `scan-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  }
  return { id, createdAt: new Date().toISOString(), result };
}

export function computeHistoryStats(scans: StoredScan[]): HistoryStats {
  const riskDistribution: Record<RiskLevel, number> = {
    safe: 0,
    low: 0,
    moderate: 0,
    high: 0,
    critical: 0,
  };

  let scoreTotal = 0;
  let scansWithIndicators = 0;
  let highRiskScans = 0;

  for (const scan of scans) {
    const { result } = scan;
    scoreTotal += result.safety_score;
    if (result.findings.length > 0) {
      scansWithIndicators += 1;
    }
    if (result.risk_level === 'high' || result.risk_level === 'critical') {
      highRiskScans += 1;
    }
    if (RISK_ORDER.includes(result.risk_level)) {
      riskDistribution[result.risk_level] += 1;
    }
  }

  return {
    totalScans: scans.length,
    averageScore: scans.length > 0 ? Math.round(scoreTotal / scans.length) : null,
    scansWithIndicators,
    highRiskScans,
    riskDistribution,
  };
}
