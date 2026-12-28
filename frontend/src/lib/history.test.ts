import { beforeEach, describe, expect, it } from 'vitest';
import {
  HISTORY_STORAGE_KEY,
  computeHistoryStats,
  loadHistory,
  saveHistory,
} from './history';
import { makeStoredScan, safeResult, suspiciousResult } from '../test/fixtures';

beforeEach(() => {
  window.localStorage.clear();
});

describe('scan history storage', () => {
  it('computes statistics only from real saved scans', () => {
    const scans = [
      makeStoredScan('one', safeResult, '2026-12-23T12:00:00.000Z'),
      makeStoredScan('two', suspiciousResult, '2026-12-23T12:05:00.000Z'),
    ];

    const stats = computeHistoryStats(scans);

    expect(stats.totalScans).toBe(2);
    expect(stats.averageScore).toBe(73);
    expect(stats.scansWithIndicators).toBe(1);
    expect(stats.highRiskScans).toBe(1);
    expect(stats.riskDistribution.safe).toBe(1);
    expect(stats.riskDistribution.high).toBe(1);
    expect(stats.riskDistribution.critical).toBe(0);
  });

  it('returns empty statistics when no scans exist', () => {
    const stats = computeHistoryStats([]);
    expect(stats.totalScans).toBe(0);
    expect(stats.averageScore).toBeNull();
    expect(stats.scansWithIndicators).toBe(0);
    expect(stats.highRiskScans).toBe(0);
  });

  it('round-trips valid scans through localStorage', () => {
    const scans = [makeStoredScan('one', safeResult)];
    saveHistory(scans);
    expect(loadHistory()).toEqual(scans);
  });

  it('ignores corrupted storage and filters invalid entries', () => {
    window.localStorage.setItem(HISTORY_STORAGE_KEY, '{not json');
    expect(loadHistory()).toEqual([]);

    window.localStorage.setItem(
      HISTORY_STORAGE_KEY,
      JSON.stringify([
        { id: 'bad', createdAt: '2026-12-23T12:00:00.000Z', result: { safety_score: 'nope' } },
        makeStoredScan('good', safeResult),
      ]),
    );
    const loaded = loadHistory();
    expect(loaded).toHaveLength(1);
    expect(loaded[0].id).toBe('good');
  });
});
