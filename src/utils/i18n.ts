import type { RiskLevel, SupportedLanguage } from '../types/scam';

export type PageId =
  | 'landing'
  | 'dashboard'
  | 'scan-message'
  | 'scan-url'
  | 'scan-email'
  | 'scan-screenshot'
  | 'scan-qr'
  | 'scan-document'
  | 'scan-transcript'
  | 'assistant'
  | 'history'
  | 'intelligence'
  | 'awareness'
  | 'safety-plan'
  | 'family-safety'
  | 'reporting'
  | 'playground'
  | 'settings';

export const RISK_META: Record<
  RiskLevel,
  {
    label: string;
    range: string;
    textColor: string;
    borderColor: string;
    barColor: string;
    surfaceBg: string;
  }
> = {
  low: {
    label: 'Low Risk',
    range: '0–24',
    textColor: 'text-emerald-400',
    borderColor: 'border-emerald-500/40',
    barColor: 'bg-emerald-500',
    surfaceBg: 'bg-emerald-950/25',
  },
  medium: {
    label: 'Medium Risk',
    range: '25–49',
    textColor: 'text-amber-400',
    borderColor: 'border-amber-500/40',
    barColor: 'bg-amber-500',
    surfaceBg: 'bg-amber-950/25',
  },
  high: {
    label: 'High Risk',
    range: '50–74',
    textColor: 'text-orange-400',
    borderColor: 'border-orange-500/40',
    barColor: 'bg-orange-500',
    surfaceBg: 'bg-orange-950/25',
  },
  critical: {
    label: 'Critical Risk',
    range: '75–100',
    textColor: 'text-red-400',
    borderColor: 'border-red-500/40',
    barColor: 'bg-red-500',
    surfaceBg: 'bg-red-950/25',
  },
};

export const RISK_LABELS_BY_LANG: Record<SupportedLanguage, Record<RiskLevel, string>> = {
  en: {
    low: 'Low Risk',
    medium: 'Medium Risk',
    high: 'High Risk',
    critical: 'Critical Risk',
  },
  hi: {
    low: 'कम जोखिम',
    medium: 'मध्यम जोखिम',
    high: 'उच्च जोखिम',
    critical: 'गंभीर जोखिम',
  },
  ta: {
    low: 'குறைந்த ஆபத்து',
    medium: 'நடுத்தர ஆபத்து',
    high: 'அதிக ஆபத்து',
    critical: 'மிக அதிக ஆபத்து',
  },
};

export const UI_COPY: Record<
  SupportedLanguage,
  {
    tagline: string;
    openWorkspace: string;
    signInGoogle: string;
    analyzeNow: string;
    analyzing: string;
    nav: Record<PageId, string>;
    headers: {
      dashboardTitle: string;
      dashboardSubtitle: string;
      messageTitle: string;
      messageSubtitle: string;
      urlTitle: string;
      urlSubtitle: string;
      emailTitle: string;
      emailSubtitle: string;
      screenshotTitle: string;
      screenshotSubtitle: string;
      qrTitle: string;
      qrSubtitle: string;
      documentTitle: string;
      documentSubtitle: string;
      transcriptTitle: string;
      transcriptSubtitle: string;
      safetyPlanTitle: string;
      safetyPlanSubtitle: string;
      familyTitle: string;
      familySubtitle: string;
      historyTitle: string;
      historySubtitle: string;
      intelTitle: string;
      intelSubtitle: string;
    };
  }
> = {
  en: {
    tagline: 'Detect. Explain. Prevent. A Safer Digital Tomorrow.',
    openWorkspace: 'Open Workspace',
    signInGoogle: 'Sign in with Google',
    analyzeNow: 'Run Security Analysis',
    analyzing: 'Analyzing Signals...',
    nav: {
      landing: 'Overview',
      dashboard: 'Dashboard',
      'scan-message': 'Message Scanner',
      'scan-url': 'URL Scanner',
      'scan-email': 'Email Analyzer',
      'scan-screenshot': 'Screenshot OCR',
      'scan-qr': 'QR Code Scanner',
      'scan-document': 'Document Forensics',
      'scan-transcript': 'Call Transcript Analyzer',
      assistant: 'AI Safety Assistant',
      history: 'Scan History',
      intelligence: 'Threat Intelligence',
      awareness: 'Awareness Center',
      'safety-plan': 'Safety Plan & Alerts',
      'family-safety': 'Family Safety Hub',
      reporting: 'Reporting & Safety',
      playground: 'Developer Dashboard',
      settings: 'Settings & Profile',
    },
    headers: {
      dashboardTitle: 'Security Overview',
      dashboardSubtitle: 'Personal scan summary, risk distribution, and quick access to analysis modules.',
      messageTitle: 'AI Message Scanner',
      messageSubtitle: 'Inspect SMS, WhatsApp messages, job offers, shopping promos, and payment requests across rule, ML, and AI layers.',
      urlTitle: 'Website & URL Scanner',
      urlSubtitle: 'Safely inspect domain structure, typosquatting, HTTPS status, redirect chains, and available reputation feeds without opening the link.',
      emailTitle: 'Email Scam Analyzer',
      emailSubtitle: 'Inspect email sender domains, brand impersonation, urgent payment demands, links, and suspicious attachment filenames without executing files.',
      screenshotTitle: 'Screenshot OCR Analyzer',
      screenshotSubtitle: 'Upload PNG, JPG, or JPEG screenshots of suspicious messages, fake payment receipts, or job offers. Server-side OCR extracts readable text before running the multi-layer scam engine.',
      qrTitle: 'QR Code Scam & UPI Scanner',
      qrSubtitle: 'Safely decode PNG/JPEG QR codes offline in memory to catch deceptive UPI refund requests and phishing links without ever opening the destination.',
      documentTitle: 'Fake Invoice & Document Forensics',
      documentSubtitle: 'Upload PDF, PNG, JPEG, or TXT/CSV invoices and notices to inspect payment rail mismatches, free webmail billing contacts, and coercive renewal demands.',
      transcriptTitle: 'Call Scam Transcript Analyzer',
      transcriptSubtitle: 'Paste phone call or voicemail transcripts to detect Digital Arrest intimidation, *401* call-forwarding tricks, RBI escrow fraud, and remote-control scams.',
      safetyPlanTitle: 'Safe Browsing Checklist & Smart Scam Alerts',
      safetyPlanSubtitle: 'Maintain your personal digital hygiene checklist and track cited cyber-safety advisories across India and global agencies.',
      familyTitle: 'Consent-Based Family Safety Dashboard',
      familySubtitle: 'Track shared digital safety habits for parents, seniors, and teens without exposing anyone’s private messages or credentials.',
      historyTitle: 'Scan History & Vault',
      historySubtitle: 'Review, filter by date, inspect, or permanently delete your private scam analysis records.',
      intelTitle: 'Threat Intelligence Dashboard',
      intelSubtitle: 'Real analytics and warning indicators derived strictly from your persisted scan records, paired with verified ML evaluation metrics.',
    },
  },
  hi: {
    tagline: 'पहचानें. समझें. रोकें. एक सुरक्षित डिजिटल कल।',
    openWorkspace: 'वर्कस्पेस खोलें',
    signInGoogle: 'Google से साइन इन करें',
    analyzeNow: 'सुरक्षा विश्लेषण चलाएं',
    analyzing: 'जांच हो रही है...',
    nav: {
      landing: 'मुख्य पृष्ठ',
      dashboard: 'डैशबोर्ड',
      'scan-message': 'संदेश स्कैनर',
      'scan-url': 'URL स्कैनर',
      'scan-email': 'ईमेल विश्लेषक',
      'scan-screenshot': 'स्क्रीनशॉट OCR',
      'scan-qr': 'QR कोड स्कैनर',
      'scan-document': 'दस्तावेज़ फोरेंसिक',
      'scan-transcript': 'कॉल ट्रांसक्रिप्ट जांच',
      assistant: 'AI सुरक्षा सहायक',
      history: 'स्कैन इतिहास',
      intelligence: 'खतरा विश्लेषण',
      awareness: 'जागरूकता केंद्र',
      'safety-plan': 'सुरक्षा योजना और अलर्ट',
      'family-safety': 'परिवार सुरक्षा हब',
      reporting: 'रिपोर्टिंग और सुरक्षा',
      playground: 'डेवलपर डैशबोर्ड',
      settings: 'सेटिंग्स और प्रोफ़ाइल',
    },
    headers: {
      dashboardTitle: 'सुरक्षा अवलोकन',
      dashboardSubtitle: 'आपके व्यक्तिगत स्कैन का सारांश, जोखिम वितरण और सुरक्षा टूल्स तक त्वरित पहुंच।',
      messageTitle: 'AI संदेश स्कैनर',
      messageSubtitle: 'नियम, ML और AI परतों के माध्यम से संदिग्ध SMS, WhatsApp संदेश, नौकरी और भुगतान अनुरोध की जांच करें।',
      urlTitle: 'वेबसाइट और URL स्कैनर',
      urlSubtitle: 'लिंक खोले बिना डोमेन संरचना, नकली ब्रांड और रीडायरेक्ट श्रृंखला की सुरक्षित जांच करें।',
      emailTitle: 'ईमेल धोखाधड़ी विश्लेषक',
      emailSubtitle: 'फ़ाइलें चलाए बिना प्रेषक डोमेन, नकली पहचान और संदिग्ध अटैचमेंट नामों की जांच करें।',
      screenshotTitle: 'स्क्रीनशॉट OCR विश्लेषक',
      screenshotSubtitle: 'संदिग्ध संदेश या भुगतान रसीद का PNG/JPG स्क्रीनशॉट अपलोड करें और AI विश्लेषण चलाएं।',
      qrTitle: 'QR कोड और UPI स्कैनर',
      qrSubtitle: 'लिंक या भुगतान खोले बिना नकली UPI रिफंड QR और फ़िशिंग लिंक की सुरक्षित जांच करें।',
      documentTitle: 'नकली चालान और दस्तावेज़ जांच',
      documentSubtitle: 'PDF, छवि या टेक्स्ट चालान अपलोड करें और संदिग्ध भुगतान मांग या नकली बिलिंग विवरण पहचानें।',
      transcriptTitle: 'कॉल धोखाधड़ी ट्रांसक्रिप्ट विश्लेषक',
      transcriptSubtitle: 'डिजिटल अरेस्ट धमकी, *401* कॉल फ़ॉरवर्डिंग और नकली बैंक कॉल पहचानने के लिए कॉल टेक्स्ट चिपकाएं।',
      safetyPlanTitle: 'सुरक्षित ब्राउज़िंग चेकलिस्ट और स्मार्ट अलर्ट',
      safetyPlanSubtitle: 'अपनी डिजिटल सुरक्षा आदतों को सहेजें और सत्यापित साइबर सुरक्षा सलाह पढ़ें।',
      familyTitle: 'सहमति-आधारित परिवार सुरक्षा डैशबोर्ड',
      familySubtitle: 'किसी के निजी संदेश देखे बिना परिवार के सदस्यों की सुरक्षा तैयारी को ट्रैक करें।',
      historyTitle: 'स्कैन इतिहास और वॉल्ट',
      historySubtitle: 'तिथि, प्रकार और कीवर्ड द्वारा अपने सहेजे गए स्कैन रिकॉर्ड देखें या हटाएं।',
      intelTitle: 'खतरा इंटेलिजेंस डैशबोर्ड',
      intelSubtitle: 'आपके सहेजे गए स्कैन और बहुभाषी ML मॉडल मूल्यांकन से प्राप्त वास्तविक विश्लेषण।',
    },
  },
  ta: {
    tagline: 'கண்டறி. விளக்கு. தடு. பாதுகாப்பான டிஜிட்டல் நாளை.',
    openWorkspace: 'பணியிடத்தைத் திற',
    signInGoogle: 'Google உடன் உள்நுழைக',
    analyzeNow: 'பாதுகாப்பு பகுப்பாய்வு செய்க',
    analyzing: 'ஆய்வு செய்யப்படுகிறது...',
    nav: {
      landing: 'முகப்பு',
      dashboard: 'டாஷ்போர்டு',
      'scan-message': 'செய்தி ஸ்கேனர்',
      'scan-url': 'URL ஸ்கேனர்',
      'scan-email': 'மின்னஞ்சல் பகுப்பாய்வி',
      'scan-screenshot': 'ஸ்கிரீன்ஷாட் OCR',
      'scan-qr': 'QR குறியீடு ஸ்கேனர்',
      'scan-document': 'ஆவண தடயவியல்',
      assistant: 'AI பாதுகாப்பு உதவியாளர்',
      history: 'ஸ்கேன் வரலாறு',
      intelligence: 'அச்சுறுத்தல் நுண்ணறிவு',
      awareness: 'விழிப்புணர்வு மையம்',
      'safety-plan': 'பாதுகாப்பு திட்டம் & எச்சரிக்கைகள்',
      reporting: 'புகார் & பாதுகாப்பு',
      playground: 'டெவலப்பர் டாஷ்போர்டு',
      settings: 'அமைப்புகள் & சுயவிவரம்',
    },
    headers: {
      dashboardTitle: 'பாதுகாப்பு சுருக்கம்',
      dashboardSubtitle: 'உங்கள் ஸ்கேன் சுருக்கம், ஆபத்து அளவு மற்றும் ஆய்வு கருவிகளுக்கான விரைவான அணுகல்.',
      messageTitle: 'AI செய்தி ஸ்கேனர்',
      messageSubtitle: 'SMS, WhatsApp செய்திகள், வேலை வாய்ப்புகள் மற்றும் கட்டண கோரிக்கைகளை விதி, ML மற்றும் AI மூலம் ஆய்வு செய்யுங்கள்.',
      urlTitle: 'இணையதள & URL ஸ்கேனர்',
      urlSubtitle: 'இணைப்பைத் திறக்காமல் டொமைன் அமைப்பு, போலி பிராண்டுகள் மற்றும் வழிமாற்றுகளை பாதுகாப்பாகச் சரிபார்க்கவும்.',
      emailTitle: 'மின்னஞ்சல் மோசடி பகுப்பாய்வி',
      emailSubtitle: 'கோப்புகளைத் திறக்காமல் அனுப்புநர் டொமைன் மற்றும் சந்தேகத்திற்கிடமான இணைப்பு பெயர்களை ஆய்வு செய்யவும்.',
      screenshotTitle: 'ஸ்கிரீன்ஷாட் OCR பகுப்பாய்வி',
      screenshotSubtitle: 'சந்தேகத்திற்குரிய செய்திகள் அல்லது கட்டண ரசீதுகளின் PNG/JPG படங்களை பதிவேற்றி உரை பிரித்தெடுத்து ஆய்வு செய்யவும்.',
      qrTitle: 'QR குறியீடு & UPI ஸ்கேனர்',
      qrSubtitle: 'இணைப்பைத் திறக்காமல் போலி UPI பணம் பெறுதல் மற்றும் ஃபிஷிங் QR குறியீடுகளைப் பாதுகாப்பாகச் சரிபார்க்கவும்.',
      documentTitle: 'போலி ரசீது & ஆவண ஆய்வு',
      documentSubtitle: 'PDF, படம் அல்லது உரை ஆவணங்களைப் பதிவேற்றி போலி பில்லிங் மற்றும் மோசடி கட்டண கோரிக்கைகளைக் கண்டறியவும்.',
      safetyPlanTitle: 'பாதுகாப்பான உலாவல் பட்டியல் & எச்சரிக்கைகள்',
      safetyPlanSubtitle: 'உங்கள் தனிப்பட்ட பாதுகாப்பு பழக்கங்களைக் கண்காணித்து சரிபார்க்கப்பட்ட சைபர் எச்சரிக்கைகளைப் பார்க்கவும்.',
      historyTitle: 'ஸ்கேன் வரலாறு & பாதுகாப்பு பெட்டகம்',
      historySubtitle: 'தேதி மற்றும் வகை அடிப்படையில் உங்கள் ஸ்கேன் பதிவுகளைப் பார்க்கவும் அல்லது நீக்கவும்.',
      intelTitle: 'அச்சுறுத்தல் நுண்ணறிவு டாஷ்போர்டு',
      intelSubtitle: 'உங்கள் ஸ்கேன் பதிவுகளிலிருந்து நேரடியாகப் பெறப்பட்ட பகுப்பாய்வு மற்றும் பன்மொழி ML மதிப்பீடுகள்.',
    },
  },
};
