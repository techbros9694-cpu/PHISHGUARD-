import { describe, expect, it, vi } from 'vitest';
import { ScanApiError, scanUrl } from './api';
import { mockJsonResponse, safeResult } from '../test/fixtures';

describe('scanUrl API client', () => {
  it('posts the URL to the backend scan endpoint and returns the report', async () => {
    const fetchMock = vi.fn().mockResolvedValue(mockJsonResponse(safeResult));
    vi.stubGlobal('fetch', fetchMock);

    const result = await scanUrl('https://www.example.com/');

    expect(result).toEqual(safeResult);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/scan/url',
      expect.objectContaining({
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'https://www.example.com/' }),
      }),
    );
  });

  it('surfaces backend validation messages with their error code', async () => {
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

    await expect(scanUrl('javascript:alert(1)')).rejects.toMatchObject({
      name: 'ScanApiError',
      message: "Unsupported URL scheme 'javascript'. Only http and https URLs are accepted.",
      code: 'unsupported_scheme',
      status: 422,
    });
  });

  it('returns a friendly error when the backend cannot be reached', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('Failed to fetch')));

    await expect(scanUrl('https://example.com/')).rejects.toMatchObject({
      code: 'network_error',
      status: 0,
      message: expect.stringContaining('Unable to reach the PHISHGUARD service'),
    });
  });

  it('does not wrap an aborted request as a network error', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new DOMException('The operation was aborted', 'AbortError')),
    );

    await expect(scanUrl('https://example.com/')).rejects.toMatchObject({ name: 'AbortError' });
  });

  it('rejects malformed successful responses without crashing the UI', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockJsonResponse({ unexpected: true })));

    await expect(scanUrl('https://example.com/')).rejects.toBeInstanceOf(ScanApiError);
    await expect(scanUrl('https://example.com/')).rejects.toMatchObject({
      code: 'invalid_response',
    });
  });

  it('handles non-JSON error responses with a fallback message', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 502,
        json: async () => {
          throw new Error('Invalid JSON');
        },
      } as unknown as Response),
    );

    await expect(scanUrl('https://example.com/')).rejects.toMatchObject({
      code: 'scan_failed',
      status: 502,
      message: expect.stringContaining('ran into a problem'),
    });
  });
});
