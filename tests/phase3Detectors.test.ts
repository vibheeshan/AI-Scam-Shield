import zlib from 'zlib';
import QRCode from 'qrcode';
import { describe, expect, it } from 'vitest';
import { detectBrandImpersonation } from '../server/src/ai/brandDetector.ts';
import {
  analyzeDocumentForensics,
  detectDocumentSignature,
  extractTextFromPdfBuffer,
} from '../server/src/ai/documentExtractor.ts';
import { classifyDecodedQrPayload, decodeQrFromImageBuffer } from '../server/src/ai/qrDecoder.ts';
import { runRuleDetection } from '../server/src/ai/ruleDetector.ts';

describe('Phase 3 Detection Engines (Features 6, 7, 8, 10)', () => {
  it('Feature 6: matches multi-signal scam pattern families and prevents isolated urgency false positives', () => {
    // Isolated single urgency word without link/credential/payment must stay low risk (<= 16)
    const benignUrgent = runRuleDetection('Urgent: our weekly engineering sync moved to 4 PM.');
    expect(benignUrgent.ruleScore).toBeLessThanOrEqual(16);
    expect(benignUrgent.matchedPatternFamilies.map((f) => f.id)).toContain('urgency_pressure');

    // Full multi-signal phishing message matches urgency + fear + otp_credential_harvest + authority_impersonation
    const fullPhishing = runRuleDetection(
      'URGENT: Your SBI account will be blocked within 2 hours. Share OTP 123456 at http://sbi-kyc.xyz'
    );
    expect(fullPhishing.ruleScore).toBeGreaterThanOrEqual(70);
    const familyIds = fullPhishing.matchedPatternFamilies.map((f) => f.id);
    expect(familyIds).toContain('urgency_pressure');
    expect(familyIds).toContain('fear_threat');
    expect(familyIds).toContain('otp_credential_harvest');
    expect(familyIds).toContain('authority_impersonation');
  });

  it('Feature 7: detects lookalike/mismatched brand domains while keeping official domains & bare mentions benign', () => {
    const bareMention = detectBrandImpersonation({
      text: 'I paid my friend using PayPal earlier today.',
    });
    expect(bareMention.impersonationScore).toBe(0);
    expect(bareMention.findings[0]?.status).toBe('uncorroborated_mention');

    const officialSite = detectBrandImpersonation({
      text: 'Visit official SBI portal https://www.onlinesbi.sbi/ for statements.',
    });
    expect(officialSite.impersonationScore).toBe(0);
    expect(officialSite.findings.some((f) => f.status === 'official_match')).toBe(true);

    const mismatchSender = detectBrandImpersonation({
      text: 'Update KYC today to avoid penalty.',
      senderName: 'HDFC Bank Security Desk',
      senderEmail: 'hdfc.kyc.team@gmail.com',
    });
    expect(mismatchSender.impersonationScore).toBeGreaterThan(20);
    expect(mismatchSender.findings[0]?.status).toBe('mismatch');

    const lookalikeUrl = detectBrandImpersonation({
      text: 'Sign in immediately at http://paypa1-verify-account.xyz/login',
    });
    expect(lookalikeUrl.impersonationScore).toBeGreaterThanOrEqual(30);
    expect(lookalikeUrl.findings[0]?.status).toBe('lookalike');
  });

  it('Feature 8: decodes QR PNG offline with jsQR and classifies UPI payment traps safely', async () => {
    const upiUri = 'upi://pay?pa=claim-refund@okicici&pn=Prize%20Support&am=4999&tn=Claim%20Refund';
    const pngBuf = await QRCode.toBuffer(upiUri, { type: 'png', width: 220, margin: 2 });

    const decoded = decodeQrFromImageBuffer(pngBuf, 'image/png');
    expect(decoded).toBe(upiUri);

    const classified = classifyDecodedQrPayload(decoded!);
    expect(classified.qrDetails.payloadType).toBe('upi');
    expect(classified.qrDetails.upiDetails?.payeeAddress).toBe('claim-refund@okicici');
    expect(classified.qrDetails.upiDetails?.amount).toBe('4999');
    expect(classified.qrRuleBoost).toBeGreaterThanOrEqual(50);
    expect(classified.qrDetails.neverOpenedNotice).toMatch(/never opens/i);

    const urlClassified = classifyDecodedQrPayload('https://example.org/help');
    expect(urlClassified.qrDetails.payloadType).toBe('url');
    expect(urlClassified.extractedUrls).toEqual(['https://example.org/help']);
  });

  it('Feature 10: validates document signatures, inflates compressed PDF streams, and flags invoice fraud', () => {
    // Reject binary executable / ZIP magic bytes even with spoofed MIME
    expect(detectDocumentSignature(Buffer.from('MZ\x90\x00\x03\x00'), 'text/plain')).toBeNull();
    expect(detectDocumentSignature(Buffer.from('PK\x03\x04\x14\x00\x00\x00'), 'text/plain')).toBeNull();
    expect(detectDocumentSignature(Buffer.from('%PDF-1.7\n1 0 obj'), 'application/pdf')).toBe(
      'application/pdf'
    );

    // Extract literal and FlateDecode compressed text from synthetic PDF
    const compressedPayload = zlib.deflateSync(
      Buffer.from('BT (INVOICE #991 OVERDUE Pay via personal UPI fraudster@okicici within 2 hours) Tj ET', 'latin1')
    );
    const pdfBuffer = Buffer.concat([
      Buffer.from('%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n', 'latin1'),
      compressedPayload,
      Buffer.from('\nendstream\nendobj\n%%EOF', 'latin1'),
    ]);

    const pdfText = extractTextFromPdfBuffer(pdfBuffer);
    expect(pdfText).toContain('INVOICE #991 OVERDUE');
    expect(pdfText).toContain('fraudster@okicici');

    const forensics = analyzeDocumentForensics(
      'INVOICE #991 OVERDUE Norton Security billing-claims@gmail.com pay via billing@okicici or Google Play Gift Card. Pay within 2 hours to avoid legal seizure.',
      'renewal.pdf'
    );
    expect(forensics.forensicScore).toBeGreaterThanOrEqual(70);
    expect(forensics.anomalies.length).toBeGreaterThanOrEqual(4);

    const legitForensics = analyzeDocumentForensics(
      'TAX INVOICE #2026-10 Kaveri Office Supplies Pvt Ltd GSTIN 29ABCDE1234F1Z5 Total INR 2124 payable Net 15 via NEFT to billing@kaverisupplies.co.in',
      'office-supply-invoice.pdf'
    );
    expect(legitForensics.forensicScore).toBe(0);
    expect(legitForensics.anomalies).toHaveLength(0);
  });
});
