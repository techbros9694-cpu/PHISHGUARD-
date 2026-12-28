import { act, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { HISTORY_STORAGE_KEY, loadHistory } from './lib/history';
import {
  makeStoredScan,
  mockJsonResponse,
  safeResult,
  suspiciousResult,
} from './test/fixtures';
import { renderApp } from './test/renderApp';

function seedHistory(scans = [makeStoredScan('scan-safe', safeResult)]) {
  window.localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(scans));
}

describe('Dashboard', () => {
  it('shows honest empty states and labels unfinished modules as coming soon', () => {
    renderApp('/');

    expect(screen.getByRole('heading', { level: 1, name: 'Security overview' })).toBeInTheDocument();
    expect(screen.getByText('No scan data yet')).toBeInTheDocument();
    expect(screen.getAllByText('No scans yet').length).toBeGreaterThan(0);
    expect(screen.getByText('—')).toBeInTheDocument();
    expect(screen.getAllByText('Coming soon')).toHaveLength(3);

    const deepScanLinks = screen.getAllByRole('link', { name: /Deep Scan/i });
    expect(deepScanLinks.length).toBeGreaterThan(0);
    deepScanLinks.forEach((link) => expect(link).toHaveAttribute('href', '/deep-scan'));
    expect(screen.getByRole('link', { name: /Open scanner/i })).toHaveAttribute(
      'href',
      '/url-scanner',
    );
  });

  it('derives overview statistics from actual saved scans only', () => {
    seedHistory([
      makeStoredScan('scan-safe', safeResult, '2026-12-23T12:00:00.000Z'),
      makeStoredScan('scan-risk', suspiciousResult, '2026-12-23T12:05:00.000Z'),
    ]);

    renderApp('/');

    const totalCard = screen.getByText('URLs scanned').closest('article') as HTMLElement;
    expect(within(totalCard).getByText('2')).toBeInTheDocument();

    const averageCard = screen.getByText('Average safety score').closest('article') as HTMLElement;
    expect(within(averageCard).getByText('73')).toBeInTheDocument();

    const indicatorsCard = screen.getByText('Scans with indicators').closest('article') as HTMLElement;
    expect(within(indicatorsCard).getByText('1')).toBeInTheDocument();

    expect(screen.getByRole('img', { name: 'Safe: 1 of 2 scans' })).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'High risk: 1 of 2 scans' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /paypal-login-secure\.xyz/ })).toHaveAttribute(
      'href',
      '/reports/scan-risk',
    );
  });

  it('prefills the URL scanner from the dashboard quick scan form', async () => {
    const user = userEvent.setup();
    renderApp('/');

    await user.type(
      screen.getByLabelText('Paste a URL to scan'),
      'https://www.example.com/',
    );
    await user.click(screen.getByRole('button', { name: /^Scan URL$/i }));

    expect(await screen.findByLabelText('Web address to inspect')).toHaveValue(
      'https://www.example.com/',
    );
  });
});

describe('URL Scanner', () => {
  it('validates an empty submission without calling the API', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    renderApp('/url-scanner');

    await user.click(screen.getByRole('button', { name: 'Scan URL' }));

    expect(screen.getByRole('alert')).toHaveTextContent('Enter a web address to scan.');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('fills the input from an example chip', async () => {
    const user = userEvent.setup();
    renderApp('/url-scanner');

    await user.click(screen.getByRole('button', { name: 'Suspicious-looking link' }));

    expect(screen.getByLabelText('Web address to inspect')).toHaveValue(
      'http://192.168.1.10:8080/login/verify-account',
    );
  });

  it('shows loading progress and then the real safe score and explanation', async () => {
    let resolveRequest: ((value: Response) => void) | undefined;
    const fetchMock = vi.fn(
      () =>
        new Promise<Response>((resolve) => {
          resolveRequest = resolve;
        }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    renderApp('/url-scanner');

    await user.type(screen.getByLabelText('Web address to inspect'), 'https://www.example.com/');
    await user.click(screen.getByRole('button', { name: 'Scan URL' }));

    expect(screen.getByRole('status')).toHaveTextContent('Analyzing the URL');
    expect(screen.getByText('Validating and normalizing the URL')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Scanning…' })).toBeDisabled();

    await act(async () => {
      resolveRequest?.(mockJsonResponse(safeResult));
    });

    expect(
      await screen.findByRole('img', { name: 'Safety score: 100 out of 100' }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'No heuristic risk indicators detected' }),
    ).toBeInTheDocument();
    expect(screen.getAllByText('https://www.example.com/').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/did not visit the URL/i)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Open detailed report/i })).toHaveAttribute(
      'href',
      expect.stringMatching(/^\/reports\//),
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/scan/url',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ url: 'https://www.example.com/' }),
      }),
    );
    expect(loadHistory()).toHaveLength(1);
  });

  it('shows every finding with evidence, deduction, actions, and recommended guidance', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockJsonResponse(suspiciousResult)));
    const user = userEvent.setup();
    renderApp('/url-scanner');

    await user.type(
      screen.getByLabelText('Web address to inspect'),
      'https://paypal-login-secure.xyz/verify',
    );
    await user.click(screen.getByRole('button', { name: 'Scan URL' }));

    expect(
      await screen.findByRole('img', { name: 'Safety score: 45 out of 100' }),
    ).toBeInTheDocument();
    expect(screen.getByText('High risk')).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: '2 heuristic indicators found' }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'Brand name used outside its official domain' }),
    ).toBeInTheDocument();
    expect(screen.getByText(/does not match known official domain/)).toBeInTheDocument();
    expect(screen.getByText(/common phishing pattern/)).toBeInTheDocument();
    expect(screen.getByLabelText('Deducts 40 points from the safety score')).toHaveTextContent('40');
    expect(screen.getByText('Found keyword(s) in the URL: login, secure, verify.')).toBeInTheDocument();
    expect(
      screen.getByText("Navigate to the brand's official website directly instead of using this link."),
    ).toBeInTheDocument();
    expect(
      screen.getAllByText('Heuristic indicator · not a confirmed threat').length,
    ).toBeGreaterThanOrEqual(2);
  });

  it('shows backend validation errors in a readable alert', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        mockJsonResponse(
          {
            detail: {
              code: 'unsupported_scheme',
              message: "Unsupported URL scheme 'javascript'. Only http and https URLs are accepted.",
            },
          },
          422,
        ),
      ),
    );
    const user = userEvent.setup();
    renderApp('/url-scanner');

    await user.type(screen.getByLabelText('Web address to inspect'), 'javascript:alert(1)');
    await user.click(screen.getByRole('button', { name: 'Scan URL' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('We could not scan that URL');
    expect(alert).toHaveTextContent("Unsupported URL scheme 'javascript'");
    expect(screen.queryByRole('img', { name: /Safety score/ })).not.toBeInTheDocument();
    expect(loadHistory()).toHaveLength(0);
  });

  it('shows a friendly alert when the backend is unreachable', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('connection refused')));
    const user = userEvent.setup();
    renderApp('/url-scanner');

    await user.type(screen.getByLabelText('Web address to inspect'), 'https://example.com/');
    await user.click(screen.getByRole('button', { name: 'Scan URL' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Unable to reach the PHISHGUARD service.');
  });

  it('auto-scans a URL passed from the dashboard quick scan', async () => {
    const fetchMock = vi.fn().mockResolvedValue(mockJsonResponse(safeResult));
    vi.stubGlobal('fetch', fetchMock);

    renderApp('/url-scanner?url=https%3A%2F%2Fwww.example.com%2F');

    expect(
      await screen.findByRole('img', { name: 'Safety score: 100 out of 100' }),
    ).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/scan/url',
      expect.objectContaining({
        body: JSON.stringify({ url: 'https://www.example.com/' }),
      }),
    );
  });
});

describe('History, reports, and unfinished modules', () => {
  it('shows saved history, opens a detailed report, and removes a scan', async () => {
    seedHistory([
      makeStoredScan('scan-safe', safeResult, '2026-12-23T12:00:00.000Z'),
      makeStoredScan('scan-risk', suspiciousResult, '2026-12-23T12:05:00.000Z'),
    ]);
    const user = userEvent.setup();
    renderApp('/history');

    expect(screen.getByRole('heading', { level: 1, name: 'Scan History' })).toBeInTheDocument();
    expect(screen.getByText('2 scans stored locally on this device.')).toBeInTheDocument();

    await user.click(
      screen.getByRole('button', { name: 'Delete scan for https://www.example.com/' }),
    );

    expect(
      screen.queryByRole('link', { name: 'https://www.example.com/' }),
    ).not.toBeInTheDocument();
    expect(loadHistory()).toHaveLength(1);

    await user.click(screen.getByRole('button', { name: 'Clear history' }));
    expect(screen.getByRole('alertdialog')).toHaveTextContent('Clear all saved scans?');
    await user.click(screen.getByRole('button', { name: 'Confirm clear' }));

    expect(screen.getByText('Your scan history is empty')).toBeInTheDocument();
    expect(loadHistory()).toHaveLength(0);
  });

  it('renders a full detailed report for a saved scan', () => {
    seedHistory([makeStoredScan('scan-risk', suspiciousResult, '2026-12-23T12:05:00.000Z')]);

    renderApp('/reports/scan-risk');

    expect(
      screen.getByRole('heading', { level: 1, name: 'URL security report' }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('img', { name: 'Safety score: 45 out of 100' }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'Brand name used outside its official domain' }),
    ).toBeInTheDocument();
    expect(
      screen.getAllByText('https://paypal-login-secure.xyz/verify').length,
    ).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole('button', { name: 'Print report' })).toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent('PHISHGUARD did not visit the URL');
  });

  it('renders a helpful not-found state for an unknown report', () => {
    renderApp('/reports/does-not-exist');

    expect(screen.getByRole('heading', { level: 1, name: 'Report not found' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Back to reports' })).toHaveAttribute('href', '/reports');
  });

  it('lists reports from real scan history', () => {
    seedHistory([makeStoredScan('scan-risk', suspiciousResult)]);

    renderApp('/reports');

    expect(screen.getByRole('heading', { level: 1, name: 'Detailed Reports' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Open detailed report/i })).toHaveAttribute(
      'href',
      '/reports/scan-risk',
    );
  });

  it.each([
    ['/deep-scan', 'Deep Scan', 'This module is not available yet'],
    ['/file-scanner', 'File Scanner', 'This module is not available yet'],
    ['/apk-scanner', 'Android APK Scanner', 'This module is not available yet'],
  ])('labels %s as coming soon without fake functionality', (path, heading, message) => {
    renderApp(path);

    expect(screen.getByRole('heading', { level: 1, name: heading })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: message })).toBeInTheDocument();
    expect(screen.getAllByText('Coming soon').length).toBeGreaterThan(0);
    expect(document.querySelector('input[type="file"]')).toBeNull();
  });

  it('shows a disabled upload preview on the File Scanner page', () => {
    renderApp('/file-scanner');

    expect(screen.getByText('Drag-and-drop upload is coming soon')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Choose a file' })).toBeDisabled();
    expect(screen.getByText(/No files can be uploaded, stored, or analyzed yet/)).toBeInTheDocument();
  });
});
