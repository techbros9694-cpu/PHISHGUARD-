import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  FileText,
  Info,
  Link2,
  Loader2,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import { ScanApiError, scanUrl } from '../lib/api';
import type { UrlScanResponse } from '../types/scan';
import { useScanHistory } from '../context/ScanHistoryContext';
import { PageHeader } from '../components/PageHeader';
import { ScanReportView } from '../components/ScanReportView';

type ScanStage = 'idle' | 'validating' | 'analyzing' | 'finalizing';

const PROGRESS_STEPS: { stage: Exclude<ScanStage, 'idle'>; label: string }[] = [
  { stage: 'validating', label: 'Validating and normalizing the URL' },
  { stage: 'analyzing', label: 'Checking the URL for phishing indicators' },
  { stage: 'finalizing', label: 'Preparing explanations and recommendations' },
];

const EXAMPLE_URLS = [
  { label: 'Ordinary link', url: 'https://www.example.com/' },
  { label: 'Suspicious-looking link', url: 'http://192.168.1.10:8080/login/verify-account' },
];

export function UrlScannerPage() {
  const [searchParams] = useSearchParams();
  const initialUrl = searchParams.get('url')?.trim() ?? '';
  const navigate = useNavigate();
  const { addScan } = useScanHistory();

  const [url, setUrl] = useState(initialUrl);
  const [isScanning, setIsScanning] = useState(false);
  const [stage, setStage] = useState<ScanStage>('idle');
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<UrlScanResponse | null>(null);
  const [savedId, setSavedId] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const timersRef = useRef<number[]>([]);
  const autoStartedRef = useRef(false);
  const resultHeadingRef = useRef<HTMLHeadingElement | null>(null);

  const clearTimers = useCallback(() => {
    timersRef.current.forEach((timer) => window.clearTimeout(timer));
    timersRef.current = [];
  }, []);

  const runScan = useCallback(
    async (rawUrl: string) => {
      const target = rawUrl.trim();
      if (!target) {
        setError('Enter a web address to scan.');
        setResult(null);
        setSavedId(null);
        return;
      }

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      clearTimers();
      setError(null);
      setResult(null);
      setSavedId(null);
      setIsScanning(true);
      setStage('validating');

      timersRef.current = [
        window.setTimeout(() => setStage('analyzing'), 180),
        window.setTimeout(() => setStage('finalizing'), 650),
      ];

      try {
        const response = await scanUrl(target, controller.signal);
        if (controller.signal.aborted) {
          return;
        }
        clearTimers();
        setResult(response);
        const stored = addScan(response);
        setSavedId(stored.id);
      } catch (caught) {
        if (controller.signal.aborted) {
          return;
        }
        clearTimers();
        const message =
          caught instanceof ScanApiError
            ? caught.message
            : 'Something went wrong while scanning this URL. Please try again.';
        setError(message);
      } finally {
        if (abortRef.current === controller) {
          setIsScanning(false);
          setStage('idle');
        }
      }
    },
    [addScan, clearTimers],
  );

  useEffect(() => {
    if (!autoStartedRef.current && initialUrl) {
      autoStartedRef.current = true;
      void runScan(initialUrl);
      navigate('/url-scanner', { replace: true });
    }
  }, [initialUrl, navigate, runScan]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      timersRef.current.forEach((timer) => window.clearTimeout(timer));
    };
  }, []);

  useEffect(() => {
    if (result && resultHeadingRef.current) {
      resultHeadingRef.current.focus({ preventScroll: true });
    }
  }, [result]);

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void runScan(url);
  }

  function handleScanAnother() {
    setResult(null);
    setSavedId(null);
    setError(null);
    setUrl('');
  }

  const stepStatus = (stepStage: Exclude<ScanStage, 'idle'>): 'done' | 'current' | 'upcoming' => {
    const order: Exclude<ScanStage, 'idle'>[] = ['validating', 'analyzing', 'finalizing'];
    const currentIndex = order.indexOf(stage as Exclude<ScanStage, 'idle'>);
    const stepIndex = order.indexOf(stepStage);
    if (!isScanning || currentIndex === -1) {
      return 'upcoming';
    }
    if (stepIndex < currentIndex) {
      return 'done';
    }
    if (stepIndex === currentIndex) {
      return 'current';
    }
    return 'upcoming';
  };

  return (
    <div className="page">
      <PageHeader
        eyebrow="URL Scanner"
        title="Is this link safe?"
        description="Enter a web address to check for phishing indicators. You will get a clear score, every finding explained, and practical next steps."
      />

      <section className="card scanner-card" aria-labelledby="url-scan-form-heading">
        <form onSubmit={handleSubmit} aria-busy={isScanning} noValidate>
          <label htmlFor="url-input" className="form-label">
            Web address to inspect
          </label>
          <div className="scan-form-row">
            <div className="input-shell input-shell--large">
              <Link2 size={19} aria-hidden="true" />
              <input
                id="url-input"
                name="url"
                type="text"
                inputMode="url"
                autoComplete="off"
                autoCapitalize="off"
                spellCheck={false}
                placeholder="https://example.com/login"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                aria-describedby="url-input-help"
                disabled={isScanning}
              />
            </div>
            <button
              type="submit"
              className="button button--primary button--large"
              disabled={isScanning}
            >
              {isScanning ? (
                <>
                  <Loader2 className="spin" size={18} aria-hidden="true" />
                  Scanning…
                </>
              ) : (
                <>
                  Scan URL
                  <ArrowRight size={17} aria-hidden="true" />
                </>
              )}
            </button>
          </div>
          <p id="url-input-help" className="helper-text helper-text--tight">
            Only the URL text is inspected. PHISHGUARD does not open the link, load the page, or
            download any content.
          </p>

          <div className="example-row">
            <span>Try an example:</span>
            {EXAMPLE_URLS.map((example) => (
              <button
                key={example.url}
                type="button"
                className="example-chip"
                disabled={isScanning}
                onClick={() => {
                  setUrl(example.url);
                  setError(null);
                }}
              >
                {example.label}
              </button>
            ))}
          </div>
        </form>

        {isScanning ? (
          <div className="scan-progress" role="status" aria-live="polite">
            <div className="scan-progress__header">
              <span className="scan-progress__spinner" aria-hidden="true" />
              <div>
                <strong>Analyzing the URL</strong>
                <span>This usually takes a moment.</span>
              </div>
            </div>
            <div className="scan-progress__bar" aria-hidden="true">
              <span />
            </div>
            <ol className="progress-steps">
              {PROGRESS_STEPS.map((step) => {
                const status = stepStatus(step.stage);
                return (
                  <li key={step.stage} className={`progress-step progress-step--${status}`}>
                    <span className="progress-step__marker" aria-hidden="true">
                      {status === 'done' ? <CheckCircle2 size={15} /> : null}
                    </span>
                    {step.label}
                  </li>
                );
              })}
            </ol>
          </div>
        ) : null}

        {error ? (
          <div className="alert alert--error" role="alert">
            <AlertCircle size={20} aria-hidden="true" />
            <div>
              <strong>We could not scan that URL</strong>
              <p>{error}</p>
            </div>
          </div>
        ) : null}
      </section>

      {result ? (
        <section aria-labelledby="scan-result-heading" className="scan-result">
          <div className="result-toolbar">
            <div>
              <p className="eyebrow">Scan complete</p>
              <h2 id="scan-result-heading" tabIndex={-1} ref={resultHeadingRef}>
                Your URL scan result
              </h2>
            </div>
            <div className="result-toolbar__actions">
              <button type="button" className="button button--secondary" onClick={handleScanAnother}>
                <RotateCcw size={16} aria-hidden="true" />
                Scan another link
              </button>
              {savedId ? (
                <Link to={`/reports/${savedId}`} className="button button--secondary">
                  <FileText size={16} aria-hidden="true" />
                  Open detailed report
                </Link>
              ) : null}
            </div>
          </div>
          <ScanReportView result={result} />
        </section>
      ) : null}

      {!result && !isScanning ? (
        <section className="scanner-info-grid" aria-label="About URL scanning">
          <article className="card info-card">
            <div className="info-card__icon" aria-hidden="true">
              <ShieldCheck size={20} />
            </div>
            <h3>What PHISHGUARD checks</h3>
            <p>
              The scanner looks at the URL text for patterns such as missing HTTPS, IP addresses
              used as hosts, misleading &ldquo;@&rdquo; symbols, look-alike domains, brand names
              on unrelated domains, unusual ports, hidden encoding, and unnecessarily long or
              complex addresses.
            </p>
          </article>
          <article className="card info-card">
            <div className="info-card__icon" aria-hidden="true">
              <Info size={20} />
            </div>
            <h3>What the score means</h3>
            <p>
              Every URL starts at 100. Each detected indicator subtracts points and is shown
              with the evidence behind it. The result is a static heuristic assessment — it
              cannot confirm that a site is malicious or guarantee that a site is safe.
            </p>
          </article>
        </section>
      ) : null}
    </div>
  );
}
