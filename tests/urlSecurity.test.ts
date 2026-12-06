import { describe, expect, it } from 'vitest';
import { runRuleDetection } from '../server/src/ai/ruleDetector.ts';
import {
  createPinnedLookup,
  inspectUrlSafely,
  isPrivateOrReservedIp,
  resolveSafePublicIps,
  validateAndNormalizeUrl,
} from '../server/src/security/urlInspector.ts';

describe('SSRF & URL Inspection Security Guards', () => {
  it('blocks loopback, private RFC1918, cloud metadata, and IPv6 ULA addresses', () => {
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('10.0.0.15')).toBe(true);
    expect(isPrivateOrReservedIp('172.16.4.1')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.1.1')).toBe(true);
    expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true);
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('fe80::1')).toBe(true);
    expect(isPrivateOrReservedIp('::ffff:127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('8.8.8.8')).toBe(false);
    expect(isPrivateOrReservedIp('1.1.1.1')).toBe(false);
  });

  it('rejects non-HTTP schemes, localhost, trailing-dot hosts, IPv6 loopback, internal suffixes, embedded credentials, and custom ports', () => {
    expect(() => validateAndNormalizeUrl('javascript:alert(1)')).toThrow();
    expect(() => validateAndNormalizeUrl('file:///etc/passwd')).toThrow();
    expect(() => validateAndNormalizeUrl('http://localhost:3000/api')).toThrow();
    expect(() => validateAndNormalizeUrl('http://localhost./api')).toThrow();
    expect(() => validateAndNormalizeUrl('http://metadata.internal./latest')).toThrow();
    expect(() => validateAndNormalizeUrl('http://[::1]/admin')).toThrow();
    expect(() => validateAndNormalizeUrl('http://metadata.internal/latest')).toThrow();
    expect(() => validateAndNormalizeUrl('https://user:secret@example.com/')).toThrow();
    expect(() => validateAndNormalizeUrl('https://example.com:8443/admin')).toThrow();
  });

  it('normalizes valid public HTTPS URLs cleanly', () => {
    const parsed = validateAndNormalizeUrl('https://www.typescriptlang.org/docs/');
    expect(parsed.protocol).toBe('https:');
    expect(parsed.hostname).toBe('www.typescriptlang.org');
  });

  it('flags lookalike homoglyph domains (paypa1, rnicrosoft, onlinesbi-kyc) while sparing official domains', async () => {
    const mockDeps = {
      resolveIps: async () => ['93.184.216.34'],
      sendHead: async () => ({ statusCode: 200, location: null }),
    };

    const paypa1 = await inspectUrlSafely('https://paypa1.com/login', mockDeps);
    expect(paypa1.inspection.lookalikeTarget).toBe('paypal');
    expect(paypa1.indicators.some((i) => i.name === 'Potential Brand Lookalike Domain')).toBe(true);
    expect(paypa1.structuralScore).toBeGreaterThanOrEqual(34);

    const microsoftMimic = await inspectUrlSafely('https://rnicrosoft.com/auth', mockDeps);
    expect(microsoftMimic.inspection.lookalikeTarget).toBe('microsoft');
    expect(microsoftMimic.indicators.some((i) => i.name === 'Potential Brand Lookalike Domain')).toBe(true);

    const sbiPhish = await inspectUrlSafely('https://onlinesbi-kyc-update.xyz/verify', mockDeps);
    expect(sbiPhish.inspection.lookalikeTarget).toBeTruthy();
    expect(sbiPhish.indicators.some((i) => i.name === 'High-Abuse Top-Level Domain')).toBe(true);
    expect(sbiPhish.structuralScore).toBeGreaterThanOrEqual(50);

    const legitimate = await inspectUrlSafely('https://www.paypal.com/us/home', mockDeps);
    expect(legitimate.inspection.lookalikeTarget).toBeNull();
    expect(legitimate.indicators).toHaveLength(0);
    expect(legitimate.structuralScore).toBe(0);
  });

  it('detects URL shorteners and raw public IP URLs structurally and in message rules', async () => {
    const mockDeps = {
      resolveIps: async () => ['93.184.216.34'],
      sendHead: async () => ({ statusCode: 301, location: 'https://login-check.top/verify' }),
    };

    const shortened = await inspectUrlSafely('https://bit.ly/3xKycTrap', mockDeps);
    expect(shortened.indicators.some((i) => i.name === 'URL Shortener Obfuscation')).toBe(true);
    expect(shortened.indicators.some((i) => i.name === 'Cross-Domain Redirect')).toBe(true);
    expect(shortened.structuralScore).toBeGreaterThanOrEqual(30);

    const rawIpUrl = await inspectUrlSafely('http://45.12.34.56/banking/login', {
      resolveIps: async (host) => [host],
      sendHead: async () => ({ statusCode: 200, location: null }),
    });
    expect(rawIpUrl.indicators.some((i) => i.name === 'Raw IP Address Host')).toBe(true);
    expect(rawIpUrl.indicators.some((i) => i.name === 'Insecure HTTP Protocol')).toBe(true);
    expect(rawIpUrl.structuralScore).toBeGreaterThanOrEqual(50);

    const msgWithShortener = runRuleDetection('Update KYC fast at https://tinyurl.com/sbi-verify-now');
    expect(msgWithShortener.indicators.some((i) => i.name === 'Shortened or High-Risk Link Pattern')).toBe(true);

    const msgWithSuspiciousTld = runRuleDetection('Confirm parcel delivery at http://indiapost-fee.click/pay');
    expect(msgWithSuspiciousTld.indicators.some((i) => i.name === 'Shortened or High-Risk Link Pattern')).toBe(true);
  });

  it('pins socket lookup strictly to pre-validated public IPs and rejects private pinned IPs', async () => {
    expect(() => createPinnedLookup([])).toThrow(/SSRF protection/);
    expect(() => createPinnedLookup(['127.0.0.1'])).toThrow(/SSRF protection/);
    expect(() => createPinnedLookup(['169.254.169.254'])).toThrow(/SSRF protection/);

    const lookup = createPinnedLookup(['93.184.216.34']);

    await new Promise<void>((resolve, reject) => {
      lookup('evil-rebind.example', {}, (err, address, family) => {
        if (err) return reject(err);
        expect(address).toBe('93.184.216.34');
        expect(family).toBe(4);
        resolve();
      });
    });

    await new Promise<void>((resolve, reject) => {
      lookup('evil-rebind.example', { all: true }, (err, addresses) => {
        if (err) return reject(err);
        expect(addresses).toEqual([{ address: '93.184.216.34', family: 4 }]);
        resolve();
      });
    });
  });

  it('blocks DNS rebinding on initial lookup or redirect hops without contacting private IPs', async () => {
    await expect(
      resolveSafePublicIps('rebind.example', async () => [{ address: '93.184.216.34' }, { address: '127.0.0.1' }])
    ).rejects.toThrow(/SSRF protection/);

    const contactedTargets: Array<{ url: string; ips: string[] }> = [];
    await expect(
      inspectUrlSafely('https://entry.example.com/start', {
        resolveIps: async (host) => {
          if (host === 'entry.example.com') return ['93.184.216.34'];
          // Simulated DNS rebinding redirect target resolving to cloud metadata IP
          return ['169.254.169.254'];
        },
        sendHead: async (targetUrl, pinnedIps) => {
          contactedTargets.push({ url: targetUrl.toString(), ips: pinnedIps });
          return {
            statusCode: 302,
            location: 'https://metadata-rebind.example.com/latest/meta-data/',
          };
        },
      })
    ).rejects.toThrow(/SSRF protection/);

    expect(contactedTargets).toHaveLength(1);
    expect(contactedTargets[0].ips).toEqual(['93.184.216.34']);
  });
});
