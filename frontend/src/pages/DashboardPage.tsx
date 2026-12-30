import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BarChart3,
  FileText,
  FileUp,
  History,
  Info,
  Link2,
  ScanSearch,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import { useScanHistory } from '../context/ScanHistoryContext';
import { computeHistoryStats } from '../lib/history';
import { RISK_META, RISK_ORDER, type RiskMeta } from '../lib/risk';
import { formatDateTime } from '../lib/format';
import { EmptyState } from '../components/EmptyState';
import { PageHeader } from '../components/PageHeader';
import { RiskBadge } from '../components/RiskBadge';

const SCORE_RANGES = ['90–100', '75–89', '55–74', '30–54', '0–29'];

const TOOLKIT = [
  {
    to: '/url-scanner',
    title: 'URL Scanner',
    description: 'Inspect a link for phishing indicators and get an explainable safety score.',
    icon: Link2,
    available: true,
  },
  {
    to: '/deep-scan',
    title: 'Deep Scan',
    description: 'A combined analysis workflow across URLs, files, and apps.',
    icon: ScanSearch,
    available: false,
  },
  {
    to: '/file-scanner',
    title: 'File Scanner',
    description: 'Check uploaded files for metadata, fingerprints, and indicators.',
    icon: FileUp,
    available: false,
  },
  {
    to: '/apk-scanner',
    title: 'Android APK Scanner',
    description: 'Review Android app packages for permissions and risk signals.',
    icon: Smartphone,
    available: false,
  },
];

export function DashboardPage() {
  const { scans } = useScanHistory();
  const navigate = useNavigate();
  const [quickUrl, setQuickUrl] = useState('');
  const stats = useMemo(() => computeHistoryStats(scans), [scans]);
  const recentScans = scans.slice(0, 5);

  function handleQuickScan(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = quickUrl.trim();
    navigate(trimmed ? `/url-scanner?url=${encodeURIComponent(trimmed)}` : '/url-scanner');
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Overview"
        title="Security overview"
        description="Inspect suspicious links with clear, explainable results — no technical tools required."
        actions={
          <div className="page-header__chips">
            <span className="status-chip status-chip--dark">
              <ShieldCheck size={15} aria-hidden="true" />
              Local analysis
            </span>
            <span className="status-chip">
              <Activity size={15} aria-hidden="true" />
              Static heuristics
            </span>
          </div>
        }
      />

      <div className="overview-bento">
        <section className="hero-panel" aria-labelledby="quick-scan-heading">
          <div className="hero-panel__copy">
            <span className="pill pill--accent">URL inspection</span>
            <h2 id="quick-scan-heading">Check a link before you trust it.</h2>
            <p>
              Paste a web address and PHISHGUARD will inspect its structure for phishing
              indicators. The link is never opened or downloaded.
            </p>
            <form className="quick-scan-form" onSubmit={handleQuickScan}>
              <label htmlFor="dashboard-url" className="sr-only">
                Paste a URL to scan
              </label>
              <div className="input-shell input-shell--large">
                <Link2 size={19} aria-hidden="true" />
                <input
                  id="dashboard-url"
                  type="text"
                  inputMode="url"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="Paste a link, for example https://example.com/login"
                  value={quickUrl}
                  onChange={(event) => setQuickUrl(event.target.value)}
                />
              </div>
              <button type="submit" className="button button--primary">
                Scan URL
                <ArrowRight size={17} aria-hidden="true" />
              </button>
            </form>
          </div>
          <ul className="hero-panel__points" aria-label="How PHISHGUARD protects your privacy">
            <li>
              <ShieldCheck size={18} aria-hidden="true" />
              <div>
                <strong>Link stays untouched</strong>
                <span>We analyze only the URL text you submit.</span>
              </div>
            </li>
            <li>
              <FileText size={18} aria-hidden="true" />
              <div>
                <strong>Plain-language findings</strong>
                <span>Every point deducted is explained with evidence.</span>
              </div>
            </li>
            <li>
              <Info size={18} aria-hidden="true" />
              <div>
                <strong>Honest assessment</strong>
                <span>Indicators are labeled as clues, not confirmed threats.</span>
              </div>
            </li>
          </ul>
        </section>

        <section className="stats-grid" aria-label="Your scan summary">
          <article className="stat-card">
            <div className="stat-card__icon stat-card__icon--blue" aria-hidden="true">
              <Activity size={19} />
            </div>
            <span className="stat-card__label">URLs scanned</span>
            <strong className="stat-card__value">{stats.totalScans}</strong>
            <span className="stat-card__hint">Saved on this device</span>
          </article>
          <article className="stat-card stat-card--dark">
            <div className="stat-card__icon stat-card__icon--green" aria-hidden="true">
              <ShieldCheck size={19} />
            </div>
            <span className="stat-card__label">Average safety score</span>
            <strong className="stat-card__value">
              {stats.averageScore !== null ? `${stats.averageScore}` : '—'}
              {stats.averageScore !== null ? <span className="stat-card__unit">/100</span> : null}
            </strong>
            <span className="stat-card__hint">
              {stats.averageScore !== null ? 'Across your saved scans' : 'No scans yet'}
            </span>
          </article>
          <article className="stat-card">
            <div className="stat-card__icon stat-card__icon--amber" aria-hidden="true">
              <AlertTriangle size={19} />
            </div>
            <span className="stat-card__label">Scans with indicators</span>
            <strong className="stat-card__value">{stats.scansWithIndicators}</strong>
            <span className="stat-card__hint">At least one heuristic finding</span>
          </article>
          <article className="stat-card">
            <div className="stat-card__icon stat-card__icon--red" aria-hidden="true">
              <AlertTriangle size={19} />
            </div>
            <span className="stat-card__label">High or critical results</span>
            <strong className="stat-card__value">{stats.highRiskScans}</strong>
            <span className="stat-card__hint">From your saved scans</span>
          </article>
        </section>
      </div>

      <div className="dashboard-grid">
        <section className="card card--distribution" aria-labelledby="risk-distribution-heading">
          <div className="section-heading">
            <div>
              <h3 id="risk-distribution-heading">Risk distribution</h3>
              <p className="section-subtitle">Actual results from your saved URL scans.</p>
            </div>
          </div>

          {stats.totalScans === 0 ? (
            <EmptyState
              icon={<BarChart3 size={24} />}
              title="No scan data yet"
              description="Your risk breakdown will appear here after your first URL scan. We never show placeholder or estimated statistics."
            >
              <Link to="/url-scanner" className="button button--secondary">
                Scan a URL
              </Link>
            </EmptyState>
          ) : (
            <div className="distribution" role="list" aria-label="Risk levels across saved scans">
              {RISK_ORDER.map((level) => {
                const count = stats.riskDistribution[level];
                const percent = Math.round((count / stats.totalScans) * 100);
                return (
                  <div className="distribution-row" role="listitem" key={level}>
                    <span className="distribution-row__label">
                      {RISK_META[level].shortLabel}
                    </span>
                    <div
                      className="distribution-row__track"
                      role="img"
                      aria-label={`${RISK_META[level].label}: ${count} of ${stats.totalScans} scans`}
                    >
                      <div
                        className={`distribution-row__fill distribution-row__fill--${level}`}
                        style={{ width: `${percent}%` }}
                      />
                    </div>
                    <span className="distribution-row__count">{count}</span>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="card card--recent" aria-labelledby="recent-scans-heading">
          <div className="section-heading">
            <div>
              <h3 id="recent-scans-heading">Recent scans</h3>
              <p className="section-subtitle">Your latest URL checks.</p>
            </div>
            {scans.length > 0 ? (
              <Link to="/history" className="text-link">
                View all
                <ArrowRight size={15} aria-hidden="true" />
              </Link>
            ) : null}
          </div>

          {recentScans.length === 0 ? (
            <EmptyState
              icon={<History size={24} />}
              title="No scans yet"
              description="Scan your first link to see its safety score, findings, and recommended next steps here."
            >
              <Link to="/url-scanner" className="button button--secondary">
                Open URL Scanner
              </Link>
            </EmptyState>
          ) : (
            <ul className="recent-list">
              {recentScans.map((scan) => (
                <li key={scan.id}>
                  <Link to={`/reports/${scan.id}`} className="recent-item">
                    <div className="recent-item__main">
                      <span className="recent-item__url" title={scan.result.original_url}>
                        {scan.result.original_url}
                      </span>
                      <span className="recent-item__meta">
                        {formatDateTime(scan.createdAt)} &middot; {scan.result.findings.length}{' '}
                        {scan.result.findings.length === 1 ? 'finding' : 'findings'}
                      </span>
                    </div>
                    <div className="recent-item__side">
                      <span className="score-chip">{scan.result.safety_score}</span>
                      <RiskBadge level={scan.result.risk_level} size="sm" />
                    </div>
                    <ArrowRight className="recent-item__arrow" size={16} aria-hidden="true" />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section aria-labelledby="toolkit-heading">
        <div className="section-heading section-heading--outside">
          <div>
            <h3 id="toolkit-heading">Your security toolkit</h3>
            <p className="section-subtitle">
              URL inspection is available today. Other modules are clearly marked as coming soon.
            </p>
          </div>
        </div>
        <div className="toolkit-grid">
          {TOOLKIT.map((tool) => {
            const Icon = tool.icon;
            return (
              <Link
                key={tool.to}
                to={tool.to}
                className={`tool-card${tool.available ? ' tool-card--available' : ''}`}
              >
                <div className="tool-card__top">
                  <span className="tool-card__icon" aria-hidden="true">
                    <Icon size={20} />
                  </span>
                  <span className={`pill ${tool.available ? 'pill--success' : 'pill--muted'}`}>
                    {tool.available ? 'Available' : 'Coming soon'}
                  </span>
                </div>
                <h4>{tool.title}</h4>
                <p>{tool.description}</p>
                <span className="tool-card__link">
                  {tool.available ? 'Open scanner' : 'Preview what is planned'}
                  <ArrowRight size={15} aria-hidden="true" />
                </span>
              </Link>
            );
          })}
        </div>
      </section>

      <section className="card score-guide card--guide" aria-labelledby="score-guide-heading">
        <div className="section-heading">
          <div>
            <h3 id="score-guide-heading">How to read your safety score</h3>
            <p className="section-subtitle">
              Scores run from 0 to 100. Higher means fewer detected risk indicators — not a
              guarantee of safety.
            </p>
          </div>
        </div>
        <div className="score-guide__grid">
          {RISK_ORDER.map((level, index) => (
            <div className={`score-guide__item score-guide__item--${level}`} key={level}>
              <div className="score-guide__range">{SCORE_RANGES[index]}</div>
              <RiskBadge level={level} size="sm" />
              <p>{(RISK_META[level] as RiskMeta).description}</p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
