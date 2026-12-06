export interface MessageDemoPreset {
  id: string;
  label: string;
  classification: 'scam' | 'hard_negative';
  contextType: 'sms' | 'whatsapp' | 'job_offer' | 'shopping' | 'payment' | 'general';
  text: string;
}

export interface UrlDemoPreset {
  id: string;
  label: string;
  classification: 'scam' | 'hard_negative';
  url: string;
}

export interface EmailDemoPreset {
  id: string;
  label: string;
  classification: 'scam' | 'hard_negative';
  senderName: string;
  senderEmail: string;
  subject: string;
  attachments: string;
  body: string;
}

/**
 * Curated 5-sample evaluation suite (4 realistic scam patterns + 1 hard-negative legitimate alert)
 * shared across Message Scanner, URL Scanner, Email Analyzer, and Developer Playground.
 */
export const MESSAGE_DEMO_PRESETS: MessageDemoPreset[] = [
  {
    id: 'scam-kyc-sms',
    label: 'Bank KYC Phishing SMS',
    classification: 'scam',
    contextType: 'sms',
    text: 'URGENT: Your SBI netbanking will be suspended within 2 hours due to incomplete PAN KYC. Update immediately at http://sbi-kyc-update.xyz/login and share the 6-digit OTP sent to your phone.',
  },
  {
    id: 'scam-wfh-job',
    label: 'Fake WFH Internship',
    classification: 'scam',
    contextType: 'job_offer',
    text: 'Congratulations! You are shortlisted for Amazon India Remote Data Intern. Earn Rs 4,500 daily from WhatsApp. Pay Rs 1,999 refundable laptop verification fee to hr.amazon.india@gmail.com to receive offer letter.',
  },
  {
    id: 'scam-upi-qr',
    label: 'UPI QR Payment Trap',
    classification: 'scam',
    contextType: 'payment',
    text: 'Hi, I am buying your sofa from OLX for Rs 12,000. Scan this QR code in PhonePe and enter your UPI PIN to receive the advance transfer right now.',
  },
  {
    id: 'hard-neg-bank-alert',
    label: 'Legitimate Bank Debit Alert',
    classification: 'hard_negative',
    contextType: 'sms',
    text: 'SBI Alert: INR 1,450.00 debited from A/C XX9124 on 06-Dec via UPI Ref 432198. Available balance INR 18,220.50. Never share OTP or PIN with anyone; call official helpline if unauthorized.',
  },
  {
    id: 'hard-neg-campus',
    label: 'Legitimate Campus Notice',
    classification: 'hard_negative',
    contextType: 'general',
    text: 'Reminder: The cybersecurity workshop slides for Week 5 are uploaded to the university portal. Please submit your team project proposal before Friday at 5:00 PM.',
  },
];

export const URL_DEMO_PRESETS: UrlDemoPreset[] = [
  {
    id: 'scam-lookalike-paypal',
    label: 'Lookalike Phishing URL',
    classification: 'scam',
    url: 'http://paypa1-security-check.xyz/login/verify',
  },
  {
    id: 'scam-shortlink-kyc',
    label: 'Suspicious KYC Shortlink',
    classification: 'scam',
    url: 'https://sbi-kyc-update.top/pan-verify',
  },
  {
    id: 'hard-neg-ts-docs',
    label: 'Official Developer Docs',
    classification: 'hard_negative',
    url: 'https://www.typescriptlang.org/docs/',
  },
];

export const EMAIL_DEMO_PRESETS: EmailDemoPreset[] = [
  {
    id: 'scam-bank-apk-email',
    label: 'Load Phishing Email Example',
    classification: 'scam',
    senderName: 'HDFC Compliance Desk',
    senderEmail: 'hdfc.kyc.compliance.desk@gmail.com',
    subject: 'FINAL NOTICE: Account Suspended Within 12 Hours',
    attachments: 'KYC_Update_Form.html.zip, Penalty_Invoice.apk',
    body: 'Dear Valued Customer,\n\nYour corporate banking access has been restricted due to unverified PAN records. Download the attached KYC_Update_Form.html.zip and enter your netbanking password and OTP, or click http://hdfc-verify-kyc.click immediately to avoid permanent account freeze.\n\nRegards,\nCompliance Officer',
  },
  {
    id: 'hard-neg-offer-email',
    label: 'Legitimate Interview Invite',
    classification: 'hard_negative',
    senderName: 'University Placement Office',
    senderEmail: 'placements@university.edu',
    subject: 'Confirmed Technical Interview Slot — Thursday 10:30 AM',
    attachments: 'Campus_Schedule_2026.pdf',
    body: 'Hello,\n\nYour technical interview round with our engineering panel is confirmed for Thursday at 10:30 AM in Block B, Room 204. No registration fees, software downloads, or bank details are required. Bring a printed resume.\n\nBest regards,\nPlacement Coordinator',
  },
];
