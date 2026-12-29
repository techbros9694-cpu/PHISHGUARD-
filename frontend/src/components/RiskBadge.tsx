import type { RiskLevel } from '../types/scan';
import { riskMeta } from '../lib/risk';

interface RiskBadgeProps {
  level: RiskLevel;
  size?: 'sm' | 'md';
}

export function RiskBadge({ level, size = 'md' }: RiskBadgeProps) {
  // Sanitize level: only allow known risk level identifiers to prevent CSS class injection.
  const safeLevel = level.replace(/[^a-z]/gi, '') || 'moderate';
  const meta = riskMeta(level);
  return (
    <span className={`risk-badge risk-badge--${safeLevel} risk-badge--${size}`}>
      <span className="risk-badge__dot" aria-hidden="true" />
      {meta.label}
    </span>
  );
}
