import { Link } from 'react-router-dom';
import { Compass } from 'lucide-react';
import { EmptyState } from '../components/EmptyState';
import { PageHeader } from '../components/PageHeader';

export function NotFoundPage() {
  return (
    <div className="page">
      <PageHeader eyebrow="Page not found" title="We couldn’t find that page" />
      <section className="card">
        <EmptyState
          icon={<Compass size={26} />}
          title="The page you requested does not exist"
          description="Check the address or return to the overview to continue."
        >
          <Link to="/" className="button button--primary">
            Back to dashboard
          </Link>
        </EmptyState>
      </section>
    </div>
  );
}
