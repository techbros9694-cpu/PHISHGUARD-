import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import type { StoredScan, UrlScanResponse } from '../types/scan';
import { createStoredScan, loadHistory, saveHistory } from '../lib/history';

interface ScanHistoryContextValue {
  scans: StoredScan[];
  addScan: (result: UrlScanResponse) => StoredScan;
  removeScan: (id: string) => void;
  clearHistory: () => void;
}

const ScanHistoryContext = createContext<ScanHistoryContextValue | null>(null);

export function ScanHistoryProvider({ children }: { children: ReactNode }) {
  const [scans, setScans] = useState<StoredScan[]>(() => loadHistory());

  const addScan = useCallback((result: UrlScanResponse): StoredScan => {
    const record = createStoredScan(result);
    setScans((previous) => {
      const next = [record, ...previous].slice(0, 50);
      saveHistory(next);
      return next;
    });
    return record;
  }, []);

  const removeScan = useCallback((id: string) => {
    setScans((previous) => {
      const next = previous.filter((scan) => scan.id !== id);
      saveHistory(next);
      return next;
    });
  }, []);

  const clearHistory = useCallback(() => {
    setScans([]);
    saveHistory([]);
  }, []);

  const value = useMemo(
    () => ({ scans, addScan, removeScan, clearHistory }),
    [scans, addScan, removeScan, clearHistory],
  );

  return <ScanHistoryContext.Provider value={value}>{children}</ScanHistoryContext.Provider>;
}

export function useScanHistory(): ScanHistoryContextValue {
  const context = useContext(ScanHistoryContext);
  if (!context) {
    throw new Error('useScanHistory must be used within a ScanHistoryProvider');
  }
  return context;
}
