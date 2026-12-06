import type { ExternalCheckResult } from '../../../src/types/scam.ts';

export interface ReputationSummary {
  performed: boolean;
  reputationScore: number | null;
  flaggedMalicious: boolean;
  results: ExternalCheckResult[];
}

export async function checkExternalUrlReputation(
  targetUrl: string,
  enabled: boolean
): Promise<ReputationSummary> {
  if (!enabled) {
    return {
      performed: false,
      reputationScore: null,
      flaggedMalicious: false,
      results: [
        {
          provider: 'External Reputation Lookup',
          status: 'unavailable',
          detail: 'Disabled by user preference; only local structural and DNS inspection performed.',
        },
      ],
    };
  }

  const results: ExternalCheckResult[] = [];
  let performed = false;
  let flaggedMalicious = false;
  let maxThreatScore = 0;

  const safeBrowsingKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  if (safeBrowsingKey) {
    performed = true;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    try {
      const resp = await fetch(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(safeBrowsingKey)}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({
            client: { clientId: 'ai-scam-shield', clientVersion: '1.0.0' },
            threatInfo: {
              threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
              platformTypes: ['ANY_PLATFORM'],
              threatEntryTypes: ['URL'],
              threatEntries: [{ url: targetUrl }],
            },
          }),
        }
      );

      if (!resp.ok) {
        results.push({
          provider: 'Google Safe Browsing',
          status: 'error',
          detail: `Provider returned HTTP ${resp.status}.`,
          checkedAt: new Date().toISOString(),
        });
      } else {
        const data = (await resp.json()) as { matches?: Array<{ threatType?: string }> };
        if (data.matches && data.matches.length > 0) {
          flaggedMalicious = true;
          maxThreatScore = Math.max(maxThreatScore, 95);
          const types = data.matches.map((m) => m.threatType || 'THREAT').join(', ');
          results.push({
            provider: 'Google Safe Browsing',
            status: 'flagged',
            detail: `Matched threat list(s): ${types}.`,
            checkedAt: new Date().toISOString(),
          });
        } else {
          results.push({
            provider: 'Google Safe Browsing',
            status: 'clean',
            detail: 'No matches found in Safe Browsing threat lists (not a guarantee of legitimacy).',
            checkedAt: new Date().toISOString(),
          });
        }
      }
    } catch {
      results.push({
        provider: 'Google Safe Browsing',
        status: 'error',
        detail: 'Request timed out or encountered a network error.',
        checkedAt: new Date().toISOString(),
      });
    } finally {
      clearTimeout(timer);
    }
  } else {
    results.push({
      provider: 'Google Safe Browsing',
      status: 'unavailable',
      detail: 'API key not configured on server (GOOGLE_SAFE_BROWSING_API_KEY).',
    });
  }

  const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (vtKey) {
    performed = true;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    try {
      const urlId = Buffer.from(targetUrl).toString('base64url');
      const resp = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
        method: 'GET',
        headers: { 'x-apikey': vtKey },
        signal: controller.signal,
      });

      if (resp.status === 404) {
        results.push({
          provider: 'VirusTotal',
          status: 'clean',
          detail: 'No prior VirusTotal URL report found.',
          checkedAt: new Date().toISOString(),
        });
      } else if (!resp.ok) {
        results.push({
          provider: 'VirusTotal',
          status: 'error',
          detail: `Provider returned HTTP ${resp.status}.`,
          checkedAt: new Date().toISOString(),
        });
      } else {
        const json = (await resp.json()) as {
          data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number } } };
        };
        const stats = json.data?.attributes?.last_analysis_stats;
        const malicious = stats?.malicious ?? 0;
        const suspicious = stats?.suspicious ?? 0;
        if (malicious > 0 || suspicious >= 2) {
          flaggedMalicious = true;
          maxThreatScore = Math.max(maxThreatScore, Math.min(100, 65 + malicious * 10 + suspicious * 5));
          results.push({
            provider: 'VirusTotal',
            status: 'flagged',
            detail: `Flagged by ${malicious} malicious and ${suspicious} suspicious security vendors.`,
            checkedAt: new Date().toISOString(),
          });
        } else {
          results.push({
            provider: 'VirusTotal',
            status: 'clean',
            detail: '0 malicious vendor detections in latest report.',
            checkedAt: new Date().toISOString(),
          });
        }
      }
    } catch {
      results.push({
        provider: 'VirusTotal',
        status: 'error',
        detail: 'Request timed out or encountered a network error.',
        checkedAt: new Date().toISOString(),
      });
    } finally {
      clearTimeout(timer);
    }
  } else {
    results.push({
      provider: 'VirusTotal',
      status: 'unavailable',
      detail: 'API key not configured on server (VIRUSTOTAL_API_KEY).',
    });
  }

  return {
    performed,
    reputationScore: performed ? maxThreatScore : null,
    flaggedMalicious,
    results,
  };
}
