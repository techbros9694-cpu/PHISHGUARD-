import type { UrlScanResponse } from '../types/scan';

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/+$/, '');

export class ScanApiError extends Error {
  code: string;
  status: number;

  constructor(message: string, code: string, status: number) {
    super(message);
    this.name = 'ScanApiError';
    this.code = code;
    this.status = status;
  }
}

function extractErrorMessage(data: unknown, fallback: string): { message: string; code: string } {
  if (!data || typeof data !== 'object') {
    return { message: fallback, code: 'scan_failed' };
  }

  const detail = (data as { detail?: unknown }).detail;

  if (typeof detail === 'string' && detail.trim()) {
    return { message: detail, code: 'scan_failed' };
  }

  if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
    const record = detail as { message?: unknown; code?: unknown };
    if (typeof record.message === 'string' && record.message.trim()) {
      return {
        message: record.message,
        code: typeof record.code === 'string' ? record.code : 'scan_failed',
      };
    }
  }

  if (Array.isArray(detail)) {
    const first = detail[0] as { msg?: unknown; loc?: unknown } | undefined;
    if (first && typeof first.msg === 'string') {
      return { message: first.msg, code: 'validation_error' };
    }
  }

  return { message: fallback, code: 'scan_failed' };
}

function isUrlScanResponse(value: unknown): value is UrlScanResponse {
  if (!value || typeof value !== 'object') {
    return false;
  }
  const candidate = value as Partial<UrlScanResponse>;
  return (
    typeof candidate.original_url === 'string' &&
    typeof candidate.normalized_url === 'string' &&
    typeof candidate.safety_score === 'number' &&
    typeof candidate.risk_level === 'string' &&
    Array.isArray(candidate.findings) &&
    Array.isArray(candidate.recommended_actions)
  );
}

export async function scanUrl(url: string, signal?: AbortSignal): Promise<UrlScanResponse> {
  let response: Response;

  try {
    response = await fetch(`${API_BASE_URL}/api/v1/scan/url`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
      signal,
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') {
      throw error;
    }
    throw new ScanApiError(
      'Unable to reach the PHISHGUARD service. Check that the backend is running, then try again.',
      'network_error',
      0,
    );
  }

  let data: unknown = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    const fallback =
      response.status >= 500
        ? 'The PHISHGUARD service ran into a problem while analyzing this URL. Please try again.'
        : 'This URL could not be analyzed. Check the address and try again.';
    const { message, code } = extractErrorMessage(data, fallback);
    throw new ScanApiError(message, code, response.status);
  }

  if (!isUrlScanResponse(data)) {
    throw new ScanApiError(
      'The PHISHGUARD service returned an unexpected response. Please try again.',
      'invalid_response',
      response.status,
    );
  }

  return data;
}
