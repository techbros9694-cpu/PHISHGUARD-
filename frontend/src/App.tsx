import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import { ScanHistoryProvider } from './context/ScanHistoryContext';
import { DashboardPage } from './pages/DashboardPage';
import { UrlScannerPage } from './pages/UrlScannerPage';
import { DeepScanPage } from './pages/DeepScanPage';
import { FileScannerPage } from './pages/FileScannerPage';
import { ApkScannerPage } from './pages/ApkScannerPage';
import { HistoryPage } from './pages/HistoryPage';
import { ReportsPage } from './pages/ReportsPage';
import { ReportPage } from './pages/ReportPage';
import { NotFoundPage } from './pages/NotFoundPage';

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<DashboardPage />} />
        <Route path="url-scanner" element={<UrlScannerPage />} />
        <Route path="deep-scan" element={<DeepScanPage />} />
        <Route path="file-scanner" element={<FileScannerPage />} />
        <Route path="apk-scanner" element={<ApkScannerPage />} />
        <Route path="history" element={<HistoryPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="reports/:scanId" element={<ReportPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <ScanHistoryProvider>
        <AppRoutes />
      </ScanHistoryProvider>
    </BrowserRouter>
  );
}
