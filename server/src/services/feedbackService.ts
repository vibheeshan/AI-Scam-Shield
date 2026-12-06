import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type { DetectionFeedbackRecord, FeedbackVerdict, RiskLevel, ScanInputType } from '../../../src/types/scam.ts';
import { createSafePreview } from '../utils/sanitizer.ts';

function getFeedbackFilePath(): string {
  const override = process.env.FEEDBACK_STORE_PATH?.trim();
  if (override) return override;
  return path.resolve(process.cwd(), 'ml/feedback/user_feedback.jsonl');
}

export function saveDetectionFeedback(params: {
  userId: string;
  scanHash: string;
  inputType: ScanInputType;
  reportedRiskLevel: RiskLevel;
  expectedVerdict: FeedbackVerdict;
  notes: string;
  samplePreview?: string;
}): DetectionFeedbackRecord {
  const filePath = getFeedbackFilePath();
  fs.mkdirSync(path.dirname(filePath), { recursive: true });

  const record: DetectionFeedbackRecord = {
    id: `fb_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
    userId: params.userId,
    scanHash: params.scanHash,
    inputType: params.inputType,
    reportedRiskLevel: params.reportedRiskLevel,
    expectedVerdict: params.expectedVerdict,
    notes: createSafePreview(params.notes, true, 500),
    samplePreview: params.samplePreview ? createSafePreview(params.samplePreview, true, 200) : undefined,
    createdAt: new Date().toISOString(),
  };

  fs.appendFileSync(filePath, `${JSON.stringify(record)}\n`, 'utf8');
  return record;
}

export function listUserDetectionFeedback(userId: string): DetectionFeedbackRecord[] {
  const filePath = getFeedbackFilePath();
  if (!fs.existsSync(filePath)) return [];

  const raw = fs.readFileSync(filePath, 'utf8');
  const records: DetectionFeedbackRecord[] = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as DetectionFeedbackRecord;
      if (parsed.userId === userId) {
        records.push(parsed);
      }
    } catch {
      // Skip malformed line without failing
    }
  }
  return records.sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, 50);
}
