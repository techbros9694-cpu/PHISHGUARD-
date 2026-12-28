import { CheckCircle2, Info, ShieldCheck } from 'lucide-react';
import type { UrlScanResponse } from '../types/scan';
import { riskMeta } from '../lib/risk';
import { Disclaimer } from './Disclaimer';
import { FindingCard } from './FindingCard';
import { RiskBadge } from './RiskBadge';
import { ScoreGauge } from './ScoreGauge';

interface ScanReportViewProps {
  result: UrlScanResponse;
}

export function ScanReportView({ result }: ScanReportViewProps) {
  const meta = riskMeta(result.risk_level);
  const findingCount = result.findings.length;
  const heading =
    findingCount === 0
      ? 'No heuristic risk indicators detected'
      : `${findingCount} heuristic indicator${findingCount === 1 ? '' : 's'} found`;

  return (
    <div className="report">
      <section className={`report-hero report-hero--${result.risk_level}`} aria-label="Score summary">
        <div className="report-hero__gauge">
          <ScoreGauge score={result.safety_score} level={result.risk_level} />
          <span className="report-hero__gauge-caption">Safety score</span>
        </div>

        <div className="report-hero__content">
          <div className="report-hero__badges">
            <RiskBadge level={result.risk_level} />
            <span className="pill pill--muted">Static heuristic analysis</span>
          </div>
          <h2>{heading}</h2>
          <p className="report-hero__description">{meta.description}</p>
          <p className="report-hero__math">
            The score starts at 100. Each detected indicator deducts points based on its
            severity. Total deducted: <strong>{result.total_deduction} points</strong>.
          </p>
          <div className="report-hero__flags">
            <span>
              <ShieldCheck size={16} aria-hidden="true" />
              Not a confirmed threat
            </span>
            <span>
              <Info size={16} aria-hidden="true" />
              Link was not opened or downloaded
            </span>
          </div>
        </div>
      </section>

      <section className="card" aria-labelledby="url-details-heading">
        <div className="section-heading">
          <h3 id="url-details-heading">URL details</h3>
        </div>
        <dl className="url-details">
          <div>
            <dt>Submitted URL</dt>
            <dd>
              <code>{result.original_url}</code>
            </dd>
          </div>
          <div>
            <dt>Normalized URL</dt>
            <dd>
              <code>{result.normalized_url}</code>
            </dd>
          </div>
        </dl>
        <p className="helper-text">
          Normalization puts the URL into a consistent form by lowercasing the hostname,
          converting internationalized domains to punycode, and removing default ports. This
          helps reveal details that are easy to miss.
        </p>
      </section>

      <section aria-labelledby="findings-heading" className="report-section">
        <div className="section-heading">
          <h3 id="findings-heading">What we found</h3>
          <span className="count-pill">
            {findingCount} {findingCount === 1 ? 'finding' : 'findings'}
          </span>
        </div>

        {findingCount === 0 ? (
          <div className="positive-panel">
            <div className="positive-panel__icon" aria-hidden="true">
              <CheckCircle2 size={22} />
            </div>
            <div>
              <h4>No suspicious URL characteristics were detected</h4>
              <p>
                None of PHISHGUARD&apos;s static heuristics matched this URL. A clean score
                does not guarantee that a website is safe, so still verify the destination
                before entering passwords or payment details.
              </p>
            </div>
          </div>
        ) : (
          <div className="finding-list">
            {result.findings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>
        )}
      </section>

      <section className="card" aria-labelledby="actions-heading">
        <div className="section-heading">
          <h3 id="actions-heading">What you should do</h3>
        </div>
        <ol className="action-list">
          {result.recommended_actions.map((action) => (
            <li key={action}>
              <CheckCircle2 size={18} aria-hidden="true" />
              <span>{action}</span>
            </li>
          ))}
        </ol>
      </section>

      <Disclaimer text={result.disclaimer} />
    </div>
  );
}
