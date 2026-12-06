import type { PersistedScanRecord } from '../types/scam';

export type DateRangePreset = 'all' | '7d' | '30d' | 'custom';

export function filterScansByDateRange(
  scans: PersistedScanRecord[],
  options: {
    preset: DateRangePreset;
    startDate?: string;
    endDate?: string;
    nowMs?: number;
  }
): PersistedScanRecord[] {
  const { preset, startDate, endDate } = options;
  if (preset === 'all' && !startDate && !endDate) {
    return scans;
  }

  const now = options.nowMs ?? Date.now();
  let minMs: number | null = null;
  let maxMs: number | null = null;

  if (preset === '7d') {
    minMs = now - 7 * 24 * 60 * 60 * 1000;
  } else if (preset === '30d') {
    minMs = now - 30 * 24 * 60 * 60 * 1000;
  } else if (preset === 'custom') {
    if (startDate) {
      const parsedStart = Date.parse(`${startDate}T00:00:00.000Z`);
      if (!Number.isNaN(parsedStart)) minMs = parsedStart;
    }
    if (endDate) {
      const parsedEnd = Date.parse(`${endDate}T23:59:59.999Z`);
      if (!Number.isNaN(parsedEnd)) maxMs = parsedEnd;
    }
  }

  return scans.filter((scan) => {
    const ts = Date.parse(scan.createdAt);
    if (Number.isNaN(ts)) return false;
    if (minMs !== null && ts < minMs) return false;
    if (maxMs !== null && ts > maxMs) return false;
    return true;
  });
}
