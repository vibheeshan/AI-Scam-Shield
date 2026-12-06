import fs from 'fs';
import path from 'path';

export interface EnvAuditSummary {
  requiredMissing: string[];
  optionalUnset: string[];
  demoMode: boolean;
}

export function parseEnvExampleKeys(envExamplePath: string): string[] {
  if (!fs.existsSync(envExamplePath)) return [];
  const raw = fs.readFileSync(envExamplePath, 'utf8');
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#') && line.includes('='))
    .map((line) => line.slice(0, line.indexOf('=')).trim())
    .filter(Boolean);
}

export function validateStartupEnvironment(
  env: Record<string, string | undefined> = process.env,
  envExamplePath = path.resolve(process.cwd(), '.env.example')
): EnvAuditSummary {
  const documentedKeys = parseEnvExampleKeys(envExamplePath);
  const demoMode = env.DEMO_MODE === 'true';

  const requiredKeys = demoMode ? [] : ['GEMINI_API_KEY'];
  const requiredMissing = requiredKeys.filter((k) => !env[k]?.trim());

  const optionalKeys = documentedKeys.filter(
    (k) => !requiredKeys.includes(k) && k !== 'DEMO_MODE' && k !== 'VITE_DEMO_MODE'
  );
  const optionalUnset = optionalKeys.filter((k) => !env[k]?.trim());

  return { requiredMissing, optionalUnset, demoMode };
}

export function logStartupEnvWarnings(summary: EnvAuditSummary): void {
  if (summary.demoMode) {
    console.warn(
      '[AI Scam Shield] DEMO_MODE=true is active (sandboxed offline evaluation enabled; not for production).'
    );
  }
  if (summary.requiredMissing.length > 0) {
    console.warn(
      `[AI Scam Shield] Warning: Required environment key(s) unset: ${summary.requiredMissing.join(', ')}. Live Gemini AI/OCR scans will return HTTP 500 until configured (or set DEMO_MODE=true for offline evaluation).`
    );
  }
  if (summary.optionalUnset.length > 0) {
    console.warn(
      `[AI Scam Shield] Info: Optional environment key(s) unset: ${summary.optionalUnset.join(', ')}. Affected checks will transparently report "unavailable".`
    );
  }
}
