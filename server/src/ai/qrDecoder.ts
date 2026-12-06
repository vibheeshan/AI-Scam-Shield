import jsQR from 'jsqr';
import jpeg from 'jpeg-js';
import { PNG } from 'pngjs';
import type { QrDecodedDetails, ScamIndicator } from '../../../src/types/scam.ts';

export function detectImageSignature(buffer: Buffer): 'image/png' | 'image/jpeg' | null {
  if (buffer.length < 8) return null;
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return 'image/png';
  }
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'image/jpeg';
  }
  return null;
}

export function decodeQrFromImageBuffer(
  buffer: Buffer,
  mimeType: 'image/png' | 'image/jpeg'
): string | null {
  let width = 0;
  let height = 0;
  let rgba: Uint8ClampedArray;

  if (mimeType === 'image/png') {
    const parsed = PNG.sync.read(buffer);
    width = parsed.width;
    height = parsed.height;
    rgba = new Uint8ClampedArray(parsed.data);
  } else {
    const parsed = jpeg.decode(buffer, { useTArray: true, formatAsRGBA: true });
    width = parsed.width;
    height = parsed.height;
    rgba = new Uint8ClampedArray(parsed.data);
  }

  if (width <= 0 || height <= 0) return null;
  const code = jsQR(rgba, width, height, { inversionAttempts: 'attemptBoth' });
  return code?.data?.trim() || null;
}

export interface QrClassificationResult {
  qrDetails: QrDecodedDetails;
  extractedUrls: string[];
  qrIndicators: ScamIndicator[];
  qrRuleBoost: number;
}

export function classifyDecodedQrPayload(rawPayload: string): QrClassificationResult {
  const trimmed = rawPayload.trim().slice(0, 2048);
  const lower = trimmed.toLowerCase();
  const qrIndicators: ScamIndicator[] = [];
  const extractedUrls: string[] = [];
  let qrRuleBoost = 0;

  let payloadType: QrDecodedDetails['payloadType'] = 'text';
  let upiDetails: QrDecodedDetails['upiDetails'];

  if (lower.startsWith('http://') || lower.startsWith('https://')) {
    payloadType = 'url';
    extractedUrls.push(trimmed);
  } else if (lower.startsWith('upi://')) {
    payloadType = 'upi';
    try {
      const normalized = trimmed.replace(/^upi:\/\//i, 'https://upi.local/');
      const parsed = new URL(normalized);
      const pa = parsed.searchParams.get('pa');
      const pn = parsed.searchParams.get('pn');
      const am = parsed.searchParams.get('am');
      const tn = parsed.searchParams.get('tn');
      upiDetails = {
        payeeAddress: pa,
        payeeName: pn,
        amount: am,
        note: tn,
      };
      qrRuleBoost += 22;
      qrIndicators.push({
        name: 'UPI Outgoing Payment QR URI',
        severity: 'high',
        evidence: `${pa || 'upi://pay'}${am ? ` (Amount: ${am})` : ''}`,
        explanation:
          'Scanning and confirming a UPI payment QR always DEBITS money from your account—it can never be used to receive a refund, prize, or cashback.',
        sourceLayer: 'ocr',
      });
      if (am && Number(am) > 0) {
        qrRuleBoost += 14;
        qrIndicators.push({
          name: 'Pre-filled QR Payment Amount',
          severity: 'high',
          evidence: `am=${am}`,
          explanation: `This QR pre-fills an outgoing transfer of ${am} to "${pn || pa || 'unknown payee'}".`,
          sourceLayer: 'ocr',
        });
      }
      if (tn && /\b(refund|prize|lottery|cashback|kyc|claim|win)\b/i.test(tn)) {
        qrRuleBoost += 25;
        qrIndicators.push({
          name: 'Deceptive UPI Refund/Prize Note',
          severity: 'critical',
          evidence: tn.slice(0, 120),
          explanation: 'Payment QR note claims a refund, prize, or KYC claim to trick the victim into authorizing an outgoing debit.',
          sourceLayer: 'ocr',
        });
      }
    } catch {
      qrRuleBoost += 15;
    }
  } else if (lower.startsWith('tel:')) {
    payloadType = 'tel';
  } else if (lower.startsWith('sms:') || lower.startsWith('smsto:')) {
    payloadType = 'sms';
    qrRuleBoost += 15;
  } else if (lower.startsWith('wifi:')) {
    payloadType = 'wifi';
  }

  return {
    qrDetails: {
      decodedPayload: trimmed,
      payloadType,
      ...(upiDetails ? { upiDetails } : {}),
      neverOpenedNotice:
        'QR payload was decoded strictly offline in memory. AI Scam Shield never opens or navigates to QR destinations.',
    },
    extractedUrls,
    qrIndicators,
    qrRuleBoost,
  };
}
