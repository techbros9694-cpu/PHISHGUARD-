import type { StoredScan, UrlScanResponse } from '../types/scan';

export const safeResult: UrlScanResponse = {
  scan_type: 'url',
  original_url: 'https://www.example.com/',
  normalized_url: 'https://www.example.com/',
  safety_score: 100,
  risk_level: 'safe',
  total_deduction: 0,
  assessment_type: 'static_heuristic_analysis',
  confirmed_threat: false,
  findings: [],
  recommended_actions: [
    'No heuristic risk indicators were detected. Still verify the domain and context before entering credentials or making payments.',
  ],
  disclaimer:
    'This result is based solely on static heuristics applied to the URL text. PHISHGUARD did not visit the URL, download content, resolve DNS, check domain age, or query threat-intelligence/reputation services. Findings are heuristic indicators, not confirmed threats; verify independently before acting.',
};

export const suspiciousResult: UrlScanResponse = {
  scan_type: 'url',
  original_url: 'https://paypal-login-secure.xyz/verify',
  normalized_url: 'https://paypal-login-secure.xyz/verify',
  safety_score: 45,
  risk_level: 'high',
  total_deduction: 55,
  assessment_type: 'static_heuristic_analysis',
  confirmed_threat: false,
  findings: [
    {
      id: 'brand_impersonation_host',
      title: 'Brand name used outside its official domain',
      category: 'brand_impersonation',
      severity: 'high',
      assessment_type: 'heuristic_indicator',
      deduction: 40,
      evidence:
        "Hostname 'paypal-login-secure.xyz' contains brand name(s) paypal but does not match known official domain(s) for that brand.",
      explanation:
        'Placing a well-known brand name in a domain or subdomain that is not operated by that brand is a common phishing pattern.',
    },
    {
      id: 'suspicious_keywords',
      title: 'Account or credential-related keywords in URL',
      category: 'social_engineering',
      severity: 'medium',
      assessment_type: 'heuristic_indicator',
      deduction: 15,
      evidence: 'Found keyword(s) in the URL: login, secure, verify.',
      explanation:
        'Phishing pages often include words such as login, verify, secure, or account to appear legitimate.',
    },
  ],
  recommended_actions: [
    "Navigate to the brand's official website directly instead of using this link.",
    'Avoid opening this link or interacting with it; if it claims to be an organization you know, contact that organization through an official channel.',
  ],
  disclaimer:
    'This result is based solely on static heuristics applied to the URL text. PHISHGUARD did not visit the URL, download content, resolve DNS, check domain age, or query threat-intelligence/reputation services. Findings are heuristic indicators, not confirmed threats; verify independently before acting.',
};

export function makeStoredScan(
  id: string,
  result: UrlScanResponse,
  createdAt = '2026-12-23T12:00:00.000Z',
): StoredScan {
  return { id, createdAt, result };
}

export function mockJsonResponse(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  } as Response;
}
