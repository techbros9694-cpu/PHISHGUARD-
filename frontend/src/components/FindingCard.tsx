import {
  AlertTriangle,
  Code2,
  ExternalLink,
  Eye,
  Globe,
  Link2,
  Lock,
  ShieldAlert,
} from 'lucide-react';
import type { Finding } from '../types/scan';
import { SEVERITY_LABEL, categoryLabel } from '../lib/risk';

function FindingIcon({ category }: { category: string }) {
  switch (category) {
    case 'transport_security':
      return <Lock size={18} aria-hidden="true" />;
    case 'host_structure':
      return <Globe size={18} aria-hidden="true" />;
    case 'url_structure':
      return <Link2 size={18} aria-hidden="true" />;
    case 'redirection':
      return <ExternalLink size={18} aria-hidden="true" />;
    case 'homograph':
      return <Eye size={18} aria-hidden="true" />;
    case 'brand_impersonation':
      return <ShieldAlert size={18} aria-hidden="true" />;
    case 'obfuscation':
    case 'encoding':
      return <Code2 size={18} aria-hidden="true" />;
    default:
      return <AlertTriangle size={18} aria-hidden="true" />;
  }
}

export function FindingCard({ finding }: { finding: Finding }) {
  return (
    <article className={`finding-card finding-card--${finding.severity}`}>
      <div className="finding-card__header">
        <div className="finding-card__identity">
          <span className="finding-card__icon" aria-hidden="true">
            <FindingIcon category={finding.category} />
          </span>
          <div>
            <h4>{finding.title}</h4>
            <span className="finding-card__category">{categoryLabel(finding.category)}</span>
          </div>
        </div>
        <span
          className="deduction-chip"
          aria-label={`Deducts ${finding.deduction} points from the safety score`}
        >
          &minus;{finding.deduction} pts
        </span>
      </div>

      <p className="finding-card__explanation">{finding.explanation}</p>

      <div className="finding-card__evidence">
        <span className="finding-card__label">What we observed</span>
        <p>{finding.evidence}</p>
      </div>

      <div className="finding-card__footer">
        <span className={`severity-text severity-text--${finding.severity}`}>
          {SEVERITY_LABEL[finding.severity] ?? 'Risk indicator'}
        </span>
        <span>Heuristic indicator &middot; not a confirmed threat</span>
      </div>
    </article>
  );
}
