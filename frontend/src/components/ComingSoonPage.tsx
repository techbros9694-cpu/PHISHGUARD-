import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Clock, Link2 } from 'lucide-react';
import { PageHeader } from './PageHeader';

interface PlannedFeature {
  title: string;
  description: string;
}

interface ComingSoonPageProps {
  eyebrow: string;
  title: string;
  description: string;
  icon: ReactNode;
  planned: PlannedFeature[];
  children?: ReactNode;
}

export function ComingSoonPage({
  eyebrow,
  title,
  description,
  icon,
  planned,
  children,
}: ComingSoonPageProps) {
  return (
    <div className="page">
      <PageHeader eyebrow={eyebrow} title={title} description={description} />

      <section className="card coming-soon-card">
        <div className="coming-soon-card__header">
          <div className="coming-soon-card__icon" aria-hidden="true">
            {icon}
          </div>
          <div>
            <span className="pill pill--muted">
              <Clock size={13} aria-hidden="true" />
              Coming soon
            </span>
            <h2>This module is not available yet</h2>
            <p>
              The backend for this feature has not been built, so there is nothing to run here
              yet. No placeholder results or simulated scans are shown.
            </p>
          </div>
        </div>

        {children ? <div className="coming-soon-card__preview">{children}</div> : null}

        <div className="coming-soon-card__planned">
          <h3>What is planned</h3>
          <ul className="planned-list">
            {planned.map((feature) => (
              <li key={feature.title}>
                <span className="planned-list__marker" aria-hidden="true" />
                <div>
                  <strong>{feature.title}</strong>
                  <p>{feature.description}</p>
                </div>
              </li>
            ))}
          </ul>
        </div>

        <div className="coming-soon-card__footer">
          <span>URL scanning is available now.</span>
          <Link to="/url-scanner" className="button button--secondary">
            <Link2 size={16} aria-hidden="true" />
            Open URL Scanner
            <ArrowRight size={15} aria-hidden="true" />
          </Link>
        </div>
      </section>
    </div>
  );
}
