import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, FileText, Printer } from 'lucide-react';
import { useScanHistory } from '../context/ScanHistoryContext';
import { formatDateTime } from '../lib/format';
import { EmptyState } from '../components/EmptyState';
import { PageHeader } from '../components/PageHeader';
import { ScanReportView } from '../components/ScanReportView';

export function ReportPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const { scans } = useScanHistory();
  const scan = scans.find((item) => item.id === scanId);

  if (!scan) {
    return (
      <div className="page">
        <PageHeader eyebrow="Security report" title="Report not found" />
        <section className="card">
          <EmptyState
            icon={<FileText size={26} />}
            title="This report is not available"
            description="It may have been deleted, or it was created in a different browser. Reports are stored locally on this device."
          >
            <Link to="/reports" className="button button--primary">
              Back to reports
            </Link>
            <Link to="/url-scanner" className="button button--secondary">
              Scan a URL
            </Link>
          </EmptyState>
        </section>
      </div>
    );
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Security report"
        title="URL security report"
        description={`Scanned on ${formatDateTime(scan.createdAt)}. Saved locally on this device.`}
        actions={
          <>
            <Link to="/reports" className="button button--secondary">
              <ArrowLeft size={16} aria-hidden="true" />
              All reports
            </Link>
            <button type="button" className="button button--secondary" onClick={() => window.print()}>
              <Printer size={16} aria-hidden="true" />
              Print report
            </button>
          </>
        }
      />
      <ScanReportView result={scan.result} />
    </div>
  );
}
