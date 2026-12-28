import type { RiskLevel } from '../types/scan';
import { riskMeta } from '../lib/risk';

interface RiskBadgeProps {
  level: RiskLevel;
  size?: 'sm' | 'md';
}

export function RiskBadge({ level, size = 'md' }: RiskBadgeProps) {
  const meta = riskMeta(level);
  return (
    <span className={`risk-badge risk-badge--${level} risk-badge--${size}`}>
      <span className="risk-badge__dot" aria-hidden="true" />
      {meta.label}
    </span>
  );
}
