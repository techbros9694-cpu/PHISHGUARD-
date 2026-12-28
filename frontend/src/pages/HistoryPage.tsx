import { useState } from 'react';
import { Link } from 'react-router-dom';
import { FileText, History, Link2, Trash2 } from 'lucide-react';
import { useScanHistory } from '../context/ScanHistoryContext';
import { formatDateTime } from '../lib/format';
import { EmptyState } from '../components/EmptyState';
import { PageHeader } from '../components/PageHeader';
import { RiskBadge } from '../components/RiskBadge';

export function HistoryPage() {
  const { scans, removeScan, clearHistory } = useScanHistory();
  const [confirmingClear, setConfirmingClear] = useState(false);

  return (
    <div className="page">
      <PageHeader
        eyebrow="Library"
        title="Scan History"
        description="Every URL scan you run is saved locally on this device so you can revisit the report."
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
            icon={<History size={26} />}
            title="Your scan history is empty"
            description="Scans you run in the URL Scanner are saved here automatically. Nothing is sent to a server for storage."
          >
            <Link to="/url-scanner" className="button button--primary">
              Scan your first URL
            </Link>
          </EmptyState>
        </section>
      ) : (
        <section className="card table-card" aria-labelledby="history-table-heading">
          <div className="section-heading">
            <div>
              <h2 id="history-table-heading" className="h3">
                Saved scans
              </h2>
              <p className="section-subtitle">
                {scans.length} {scans.length === 1 ? 'scan' : 'scans'} stored locally on this
                device.
              </p>
            </div>
            {!confirmingClear ? (
              <button
                type="button"
                className="button button--ghost button--danger-text"
                onClick={() => setConfirmingClear(true)}
              >
                <Trash2 size={16} aria-hidden="true" />
                Clear history
              </button>
            ) : null}
          </div>

          {confirmingClear ? (
            <div className="confirm-bar" role="alertdialog" aria-label="Confirm clearing scan history">
              <p>
                <strong>Clear all saved scans?</strong> This removes every report from this
                browser and cannot be undone.
              </p>
              <div className="confirm-bar__actions">
                <button
                  type="button"
                  className="button button--danger"
                  onClick={() => {
                    clearHistory();
                    setConfirmingClear(false);
                  }}
                >
                  Confirm clear
                </button>
                <button
                  type="button"
                  className="button button--secondary"
                  onClick={() => setConfirmingClear(false)}
                >
                  Cancel
                </button>
              </div>
            </div>
          ) : null}

          <div className="table-wrap">
            <table className="history-table">
              <thead>
                <tr>
                  <th scope="col">URL</th>
                  <th scope="col">Score</th>
                  <th scope="col">Risk level</th>
                  <th scope="col">Findings</th>
                  <th scope="col">Scanned</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {scans.map((scan) => (
                  <tr key={scan.id}>
                    <td className="history-table__url-cell">
                      <Link to={`/reports/${scan.id}`} className="history-url" title={scan.result.original_url}>
                        {scan.result.original_url}
                      </Link>
                    </td>
                    <td>
                      <span className="score-chip">{scan.result.safety_score}</span>
                    </td>
                    <td>
                      <RiskBadge level={scan.result.risk_level} size="sm" />
                    </td>
                    <td>{scan.result.findings.length}</td>
                    <td className="nowrap muted">{formatDateTime(scan.createdAt)}</td>
                    <td>
                      <div className="row-actions">
                        <Link
                          to={`/reports/${scan.id}`}
                          className="button button--ghost button--small"
                          aria-label={`View report for ${scan.result.original_url}`}
                        >
                          <FileText size={15} aria-hidden="true" />
                          Report
                        </Link>
                        <button
                          type="button"
                          className="icon-button icon-button--danger"
                          aria-label={`Delete scan for ${scan.result.original_url}`}
                          onClick={() => removeScan(scan.id)}
                        >
                          <Trash2 size={16} aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
