import { Link } from 'react-router-dom';
import { ArrowRight, FileText, Link2 } from 'lucide-react';
import { useScanHistory } from '../context/ScanHistoryContext';
import { formatDateTime } from '../lib/format';
import { riskMeta } from '../lib/risk';
import { EmptyState } from '../components/EmptyState';
import { PageHeader } from '../components/PageHeader';
import { RiskBadge } from '../components/RiskBadge';

export function ReportsPage() {
  const { scans } = useScanHistory();

  return (
    <div className="page">
      <PageHeader
        eyebrow="Library"
        title="Detailed Reports"
        description="Open any saved URL scan to review its score, evidence, plain-language findings, and recommended actions."
        actions={
          <Link to="/url-scanner" className="button button--primary">
            <Link2 size={16} aria-hidden="true" />
            New URL scan
          </Link>
        }
      />

      {scans.length === 0 ? (
        <section className="card">
          <EmptyState
            icon={<FileText size={26} />}
            title="No reports yet"
            description="A detailed report is created each time you scan a URL. Run a scan to see your first report here."
          >
            <Link to="/url-scanner" className="button button--primary">
              Scan a URL
            </Link>
          </EmptyState>
        </section>
      ) : (
        <div className="reports-grid">
          {scans.map((scan) => {
            const meta = riskMeta(scan.result.risk_level);
            const findingCount = scan.result.findings.length;
            return (
              <article className="card report-card" key={scan.id}>
                <div className="report-card__top">
                  <span className={`report-card__score report-card__score--${scan.result.risk_level}`}>
                    {scan.result.safety_score}
                    <small>/100</small>
                  </span>
                  <RiskBadge level={scan.result.risk_level} size="sm" />
                </div>
                <h3 className="report-card__url" title={scan.result.original_url}>
                  {scan.result.original_url}
                </h3>
                <p className="report-card__summary">{meta.description}</p>
                <div className="report-card__meta">
                  <span>{formatDateTime(scan.createdAt)}</span>
                  <span>
                    {findingCount} {findingCount === 1 ? 'finding' : 'findings'}
                  </span>
                </div>
                <Link to={`/reports/${scan.id}`} className="button button--secondary button--full">
                  <FileText size={16} aria-hidden="true" />
                  Open detailed report
                  <ArrowRight size={15} aria-hidden="true" />
                </Link>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
