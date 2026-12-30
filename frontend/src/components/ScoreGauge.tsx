import type { CSSProperties } from 'react';
import type { RiskLevel } from '../types/scan';

interface ScoreGaugeProps {
  score: number;
  level: RiskLevel;
  label?: string;
}

export function ScoreGauge({ score, level, label = 'Safety score' }: ScoreGaugeProps) {
  const safeScore = Math.max(0, Math.min(100, score));
  const radius = 48;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - safeScore / 100);
  const gaugeStyle = {
    '--gauge-circumference': circumference,
    '--gauge-offset': dashOffset,
  } as CSSProperties;

  return (
    <div
      className={`score-gauge score-gauge--${level}`}
      role="img"
      aria-label={`${label}: ${safeScore} out of 100`}
    >
      <svg viewBox="0 0 120 120" aria-hidden="true">
        <circle className="score-gauge__track" cx="60" cy="60" r={radius} />
        <circle
          className="score-gauge__value"
          cx="60"
          cy="60"
          r={radius}
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={gaugeStyle}
        />
      </svg>
      <div className="score-gauge__center" aria-hidden="true">
        <span className="score-gauge__number">{safeScore}</span>
        <span className="score-gauge__outof">/ 100</span>
      </div>
    </div>
  );
}
