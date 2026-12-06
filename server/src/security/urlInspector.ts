import dns from 'dns/promises';
import http from 'http';
import https from 'https';
import net from 'net';
import type { ScamIndicator, UrlInspectionDetails } from '../../../src/types/scam.ts';

const HIGH_RISK_TLDS = new Set(['xyz', 'top', 'click', 'tk', 'ml', 'ga', 'cf', 'gq', 'buzz', 'work', 'loan', 'win']);
const URL_SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 'rb.gy', 't.co', 'cutt.ly', 'shorturl.at', 'is.gd', 'ow.ly']);
const PROTECTED_BRANDS = [
  'google', 'paypal', 'amazon', 'flipkart', 'microsoft', 'apple', 'netflix',
  'sbi', 'onlinesbi', 'hdfcbank', 'icicibank', 'axisbank', 'paytm', 'phonepe',
  'incometax', 'uidai', 'fedex', 'dhl', 'linkedin', 'whatsapp', 'instagram',
];

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, oct) => (acc << 8) + Number(oct), 0) >>> 0;
}

function inCidr4(ip: string, network: string, maskBits: number): boolean {
  const mask = maskBits === 0 ? 0 : (~0 << (32 - maskBits)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(network) & mask);
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const cleaned = ip.replace(/^::ffff:/i, '');
  if (net.isIPv4(cleaned)) {
    return (
      inCidr4(cleaned, '127.0.0.0', 8) ||
      inCidr4(cleaned, '10.0.0.0', 8) ||
      inCidr4(cleaned, '172.16.0.0', 12) ||
      inCidr4(cleaned, '192.168.0.0', 16) ||
      inCidr4(cleaned, '169.254.0.0', 16) ||
      inCidr4(cleaned, '100.64.0.0', 10) ||
      inCidr4(cleaned, '0.0.0.0', 8) ||
      inCidr4(cleaned, '224.0.0.0', 4) ||
      inCidr4(cleaned, '240.0.0.0', 4)
    );
  }
  if (net.isIPv6(cleaned)) {
    const lower = cleaned.toLowerCase();
    return (
      lower === '::1' ||
      lower === '::' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe80') ||
      lower.startsWith('ff')
    );
  }
  return true;
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function detectLookalikeBrand(hostname: string): string | null {
  const parts = hostname.toLowerCase().split('.');
  const core = parts.length >= 2 ? parts[parts.length - 2] : parts[0];
  if (!core) return null;

  const deobfuscated = core.replace(/1/g, 'l').replace(/0/g, 'o').replace(/rn/g, 'm');

  for (const brand of PROTECTED_BRANDS) {
    if (core === brand) return null;
    if (deobfuscated === brand && core !== brand) return brand;
    if (hostname.toLowerCase().includes(brand) && !hostname.toLowerCase().endsWith(`${brand}.com`) && !hostname.toLowerCase().endsWith(`${brand}.in`)) {
      return brand;
    }
    if (core.length >= 5 && Math.abs(core.length - brand.length) <= 2 && levenshtein(deobfuscated, brand) <= 1) {
      return brand;
    }
  }
  return null;
}

export function validateAndNormalizeUrl(rawInput: string): URL {
  const trimmed = rawInput.trim();
  const hasAnyScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
  const withScheme = hasAnyScheme ? trimmed : `https://${trimmed}`;
  const parsed = new URL(withScheme);

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs are permitted.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('URLs containing embedded credentials (user:pass@) are blocked.');
  }
  const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.localhost')) {
    throw new Error('Local and internal hostnames are blocked for security.');
  }
  const strippedIpv6 = host.replace(/^\[|\]$/g, '');
  if (net.isIP(strippedIpv6) && isPrivateOrReservedIp(strippedIpv6)) {
    throw new Error('Direct private, loopback, or reserved IP addresses are blocked (SSRF protection).');
  }
  if (parsed.port && !['80', '443', ''].includes(parsed.port)) {
    throw new Error(`Non-standard port (${parsed.port}) blocked during safe URL inspection.`);
  }
  return parsed;
}

export async function resolveSafePublicIps(
  hostname: string,
  lookupAll: (host: string) => Promise<Array<{ address: string }>> = (host) => dns.lookup(host, { all: true })
): Promise<string[]> {
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new Error('Direct private, loopback, or reserved IP addresses are blocked (SSRF protection).');
    }
    return [hostname];
  }
  const records = await lookupAll(hostname);
  if (!records.length) {
    throw new Error('Domain did not resolve to any IP address.');
  }
  const ips = records.map((r) => r.address);
  for (const ip of ips) {
    if (isPrivateOrReservedIp(ip)) {
      throw new Error(`Resolved address (${ip}) is private or reserved; connection blocked (SSRF protection).`);
    }
  }
  return Array.from(new Set(ips)).slice(0, 4);
}

export interface PinnedHeadResponse {
  statusCode: number;
  location: string | null;
}

/**
 * Creates a deterministic socket lookup function pinned strictly to pre-validated public IPs.
 * Prevents DNS rebinding TOCTOU because Node's TCP/TLS stack never re-queries OS DNS.
 */
export function createPinnedLookup(pinnedIps: string[]) {
  if (!pinnedIps.length) {
    throw new Error('Cannot create pinned lookup without validated public IPs (SSRF protection).');
  }
  for (const ip of pinnedIps) {
    if (isPrivateOrReservedIp(ip)) {
      throw new Error(`Refusing pinned socket connection to private/reserved IP ${ip} (SSRF protection).`);
    }
  }

  return function pinnedLookup(
    _hostname: string,
    options: unknown,
    callback: (err: NodeJS.ErrnoException | null, address: unknown, family?: number) => void
  ): void {
    const primary = pinnedIps[0];
    const family = net.isIPv6(primary) ? 6 : 4;
    if (isPrivateOrReservedIp(primary)) {
      callback(new Error(`Blocked private IP ${primary} during socket lookup (SSRF protection).`), '');
      return;
    }

    if (options && typeof options === 'object' && 'all' in options && (options as { all?: boolean }).all) {
      callback(
        null,
        pinnedIps.map((ip) => ({ address: ip, family: net.isIPv6(ip) ? 6 : 4 }))
      );
      return;
    }
    callback(null, primary, family);
  };
}

export async function sendPinnedHeadRequest(
  targetUrl: URL,
  pinnedIps: string[],
  timeoutMs = 3500
): Promise<PinnedHeadResponse> {
  if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
    throw new Error('Blocked unsupported protocol during pinned HEAD request (SSRF protection).');
  }

  const pinnedLookup = createPinnedLookup(pinnedIps);
  const transport = targetUrl.protocol === 'https:' ? https : http;
  const port = targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === 'https:' ? 443 : 80;

  return new Promise<PinnedHeadResponse>((resolve, reject) => {
    let settled = false;
    const finish = (err: Error | null, value?: PinnedHeadResponse) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      if (err) reject(err);
      else resolve(value!);
    };

    const req = transport.request(
      {
        protocol: targetUrl.protocol,
        hostname: targetUrl.hostname,
        port,
        path: `${targetUrl.pathname || '/'}${targetUrl.search || ''}`,
        method: 'HEAD',
        agent: false,
        lookup: pinnedLookup as unknown as http.RequestOptions['lookup'],
        ...(targetUrl.protocol === 'https:' ? { servername: targetUrl.hostname } : {}),
        headers: {
          Host: targetUrl.host,
          'User-Agent': 'AIScamShield-SafeInspector/1.0',
          Connection: 'close',
        },
      },
      (res) => {
        const rawLocation = res.headers.location;
        const location = Array.isArray(rawLocation) ? rawLocation[0] || null : rawLocation || null;
        const statusCode = res.statusCode ?? 0;
        res.resume();
        res.destroy();
        finish(null, { statusCode, location });
      }
    );

    const deadlineTimer = setTimeout(() => {
      req.destroy(new Error(`URL inspection timed out after ${timeoutMs}ms.`));
    }, timeoutMs);

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`URL socket connection timed out after ${timeoutMs}ms.`));
    });

    req.on('error', (err) => {
      finish(err instanceof Error ? err : new Error(String(err)));
    });

    req.end();
  });
}

export interface SafeUrlAnalysisResult {
  structuralScore: number;
  indicators: ScamIndicator[];
  inspection: UrlInspectionDetails;
}

export interface UrlInspectorDeps {
  resolveIps?: (hostname: string) => Promise<string[]>;
  sendHead?: (targetUrl: URL, pinnedIps: string[], timeoutMs?: number) => Promise<PinnedHeadResponse>;
}

export async function inspectUrlSafely(
  rawUrl: string,
  deps?: UrlInspectorDeps
): Promise<SafeUrlAnalysisResult> {
  const resolveIpsFn = deps?.resolveIps ?? ((host: string) => resolveSafePublicIps(host));
  const sendHeadFn = deps?.sendHead ?? sendPinnedHeadRequest;

  const parsed = validateAndNormalizeUrl(rawUrl);
  const hostname = parsed.hostname.toLowerCase();
  const indicators: ScamIndicator[] = [];
  let score = 0;

  if (parsed.protocol !== 'https:') {
    score += 18;
    indicators.push({
      name: 'Insecure HTTP Protocol',
      severity: 'medium',
      evidence: parsed.protocol,
      explanation: 'Uses unencrypted HTTP instead of HTTPS. Legitimate login and payment portals use HTTPS.',
      sourceLayer: 'url_reputation',
    });
  }

  if (net.isIP(hostname)) {
    score += 32;
    indicators.push({
      name: 'Raw IP Address Host',
      severity: 'high',
      evidence: hostname,
      explanation: 'Uses a raw IP address instead of a registered domain name, a common phishing evasion tactic.',
      sourceLayer: 'url_reputation',
    });
  }

  if (hostname.startsWith('xn--') || hostname.includes('.xn--')) {
    score += 28;
    indicators.push({
      name: 'Punycode / IDN Homograph Pattern',
      severity: 'high',
      evidence: hostname,
      explanation: 'Contains internationalized punycode (xn--) encoding that can disguise lookalike characters.',
      sourceLayer: 'url_reputation',
    });
  }

  const tld = hostname.split('.').pop() || '';
  if (HIGH_RISK_TLDS.has(tld)) {
    score += 20;
    indicators.push({
      name: 'High-Abuse Top-Level Domain',
      severity: 'medium',
      evidence: `.${tld}`,
      explanation: `Uses the .${tld} domain extension, frequently associated with disposable phishing pages.`,
      sourceLayer: 'url_reputation',
    });
  }

  if (URL_SHORTENERS.has(hostname)) {
    score += 18;
    indicators.push({
      name: 'URL Shortener Obfuscation',
      severity: 'medium',
      evidence: hostname,
      explanation: 'Uses a link shortener that hides the actual destination domain.',
      sourceLayer: 'url_reputation',
    });
  }

  const subdomainCount = hostname.split('.').length - 2;
  const hyphenCount = (hostname.match(/-/g) || []).length;
  if (subdomainCount >= 3 || hyphenCount >= 3) {
    score += 16;
    indicators.push({
      name: 'Complex / Deceptive Subdomain Structure',
      severity: 'medium',
      evidence: hostname,
      explanation: 'Excessive subdomains or hyphens are commonly used to mimic legitimate brand structures.',
      sourceLayer: 'url_reputation',
    });
  }

  const lookalikeTarget = detectLookalikeBrand(hostname);
  if (lookalikeTarget) {
    score += 34;
    indicators.push({
      name: 'Potential Brand Lookalike Domain',
      severity: 'critical',
      evidence: `${hostname} (resembles ${lookalikeTarget})`,
      explanation: `Domain structure closely resembles "${lookalikeTarget}" without matching the official primary domain.`,
      sourceLayer: 'url_reputation',
    });
  }

  if (/login|verify|kyc|update|secure|wallet|banking|refund|support/i.test(parsed.pathname + parsed.search) && score > 0) {
    score += 10;
  }

  let resolvedIps: string[] = [];
  const redirectChain: string[] = [parsed.toString()];
  let finalUrl = parsed.toString();
  let statusCode: number | null = null;
  let inspectionError: string | null = null;

  const assertPublicIps = (ips: string[]): string[] => {
    if (!ips.length) {
      throw new Error('Domain did not resolve to any IP address (SSRF protection).');
    }
    for (const ip of ips) {
      if (isPrivateOrReservedIp(ip)) {
        throw new Error(`Resolved address (${ip}) is private or reserved; connection blocked (SSRF protection).`);
      }
    }
    return ips;
  };

  try {
    let currentUrl = parsed;
    let currentIps = assertPublicIps(await resolveIpsFn(hostname));
    resolvedIps = currentIps;
    const MAX_REDIRECTS = 4;

    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const res = await sendHeadFn(currentUrl, currentIps, 3500);
      statusCode = res.statusCode;

      if (res.statusCode >= 300 && res.statusCode < 400 && res.location) {
        if (hop === MAX_REDIRECTS) {
          score += 15;
          indicators.push({
            name: 'Excessive Redirect Chain',
            severity: 'medium',
            evidence: `${redirectChain.length} hops`,
            explanation: 'Exceeded safe redirect inspection limit (>4 redirects).',
            sourceLayer: 'url_reputation',
          });
          break;
        }
        const nextUrl = validateAndNormalizeUrl(new URL(res.location, currentUrl).toString());
        const nextIps = assertPublicIps(await resolveIpsFn(nextUrl.hostname));
        redirectChain.push(nextUrl.toString());
        finalUrl = nextUrl.toString();
        currentUrl = nextUrl;
        currentIps = nextIps;

        if (nextUrl.hostname.toLowerCase() !== hostname) {
          score += 12;
          indicators.push({
            name: 'Cross-Domain Redirect',
            severity: 'medium',
            evidence: `${hostname} -> ${nextUrl.hostname}`,
            explanation: 'Redirects to a different domain name than initially entered.',
            sourceLayer: 'url_reputation',
          });
        }
      } else {
        break;
      }
    }
  } catch (err) {
    inspectionError = err instanceof Error ? err.message : 'Restricted network inspection failed';
    if (
      inspectionError.includes('SSRF protection') ||
      inspectionError.includes('blocked') ||
      inspectionError.includes('permitted')
    ) {
      throw new Error(inspectionError);
    }
  }

  return {
    structuralScore: Math.min(100, Math.round(score)),
    indicators,
    inspection: {
      submittedUrl: rawUrl,
      normalizedUrl: parsed.toString(),
      hostname,
      isHttps: parsed.protocol === 'https:',
      statusCode,
      redirectChain,
      finalUrl,
      lookalikeTarget,
      resolvedIps,
      inspectionError,
    },
  };
}
