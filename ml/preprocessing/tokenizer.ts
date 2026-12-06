const ENGLISH_STOPWORDS = new Set([
  'the', 'is', 'at', 'which', 'on', 'a', 'an', 'and', 'or', 'to', 'of', 'in',
  'for', 'with', 'this', 'that', 'it', 'by', 'from', 'be', 'are', 'was', 'were',
  'as', 'will', 'can', 'if', 'we', 'our', 'you', 'your', 'me', 'my', 'have', 'has',
]);

const HINDI_STOPWORDS = new Set([
  'है', 'हैं', 'था', 'थे', 'थी', 'का', 'की', 'के', 'को', 'में', 'से', 'पर',
  'और', 'या', 'यह', 'वह', 'इस', 'उस', 'एक', 'भी', 'ही', 'तो', 'कि', 'ने', 'हूं',
]);

const TAMIL_STOPWORDS = new Set([
  'ஒரு', 'இது', 'அது', 'மற்றும்', 'என்று', 'ஆகும்', 'உள்ள', 'உள்ளது', 'இந்த',
  'அந்த', 'என', 'நான்', 'நீங்கள்', 'எமது', 'உங்கள்', 'மட்டும்',
]);

function isStopword(token: string): boolean {
  return ENGLISH_STOPWORDS.has(token) || HINDI_STOPWORDS.has(token) || TAMIL_STOPWORDS.has(token);
}

export function preprocessAndTokenize(input: string): string[] {
  const nfkc = input.normalize('NFKC');
  const features: string[] = [];

  if (/https?:\/\/[^\s]*\.(?:xyz|top|click|tk|buzz|gq|ml)/i.test(nfkc)) {
    features.push('__feat_suspicious_tld__');
  }
  if (/https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i.test(nfkc)) {
    features.push('__feat_ip_url__');
  }
  if (/\b(?:bit\.ly|tinyurl\.com|rb\.gy|cutt\.ly|shorturl\.at)\b/i.test(nfkc)) {
    features.push('__feat_short_url__');
  }
  if (
    /\b(?:otp|pin|cvv|mpin|password|aadhaar|kyc|pan|khata|kanakku|kattanam)\b/i.test(nfkc) ||
    /(?:ओटीपी|पिन|केवाईसी|पासवर्ड|आधार|सीवीवी|पैन|खाता|ஓடிபி|பின்|கேஒய்சி|கடவுச்சொல்|ஆதார்|கணக்கு|கட்டணம்)/u.test(nfkc)
  ) {
    features.push('__feat_cred_keyword__');
  }
  if (
    /(?:\b(?:rs\.?|inr|usdt|rupees|paise|panam)\s*\d|\$\s*\d|₹\s*\d|\d[\d,]*\s*(?:रुपये|रुपए|ரூபாய்|rupaye))/iu.test(nfkc)
  ) {
    features.push('__feat_money__');
  }
  if (
    /(?:\b(?:urgent|immediately|arrest|warrant|suspended|blocked|deactivate|penalty|lucky\s*draw|lottery|turant|bhejo|batao|giraftar|udane|anuppunga|mudakkappadum|sollunga)\b|गिरफ्तार|वारंट|ब्लॉक|तुरंत|बंद|बिजली\s*कट|मुடக்கப்படும்|கைது|துண்டிக்கப்படும்|மின்\s*இணைப்பு|உடனே|அவசரம்)/iu.test(
      nfkc
    ) &&
    !/(?:1930|cybercrime\.gov\.in)/i.test(nfkc)
  ) {
    features.push('__feat_threat_urgency__');
  }
  if (
    /(?:\b(?:prepaid\s+(?:orders?\s+)?only|no\s+cash\s+on\s+delivery|\d{2}%\s*discount|flash\s+sale)\b|कैश\s+ऑन\s+डिलीवरी\s+उपलब्ध\s+नहीं|प्रीपेड\s+यूपीआई|सीमित\s+समय|கேஷ்\s+ஆன்\s+டெலிவரி\s+இல்லை)/iu.test(
      nfkc
    )
  ) {
    features.push('__feat_prepaid_flash__');
  }
  if (
    /(?:\b(?:stuck\s+at|lost\s+my\s+wallet|hospital\s+bill|return\s+tomorrow)\b)/iu.test(nfkc)
  ) {
    features.push('__feat_emergency_money__');
  }
  if (
    /(?:\b(?:digital\s*arrest|anydesk|teamviewer|quicksupport|rbi\s*escrow|call\s*forwarding)\b|\*401\*|\*21\*|डिजिटल\s*अरेस्ट|एनीडेस्क|டிஜிட்டல்\s*கைது)/iu.test(
      nfkc
    )
  ) {
    features.push('__feat_vishing_remote__');
  }
  if (
    /(?:\b(?:never\s+(?:ask|share)|do\s+not\s+share|don't\s+share|no\s+fees?\s+apply|available\s+balance|was\s+successful|cybercrime\.gov\.in)\b|helpline\s*1930|1930\s*हेल्पलाइन|साझा\s*न\s*करें|कभी\s*नहीं\s*मांगते|सफलतापूर्वक|பகிர\s*வேண்டாம்|ஒருபோதும்\s*கேட்காது|கட்டணம்\s*இல்லை|வெற்றிகரமாக)/iu.test(
      nfkc
    )
  ) {
    features.push('__feat_advisory_disclaimer__');
  }
  if (
    /(?:(?:only\s+(?:upon\s+receiving|at\s+the\s+time\s+of\s+physical\s+handover)|out\s+for\s+delivery)|केवल\s*(?:पार्सल|पैकेट)\s*(?:लेते\s*समय|हाथ\s*में\s*लेने\s*पर)|பார்சல்\s*பெறும்போது\s*மட்டுமே)/iu.test(
      nfkc
    )
  ) {
    features.push('__feat_delivery_handover__');
  }

  const normalized = nfkc
    .toLowerCase()
    .replace(
      /https?:\/\/([^\s/]+)([^\s]*)/g,
      (_, host: string) => ` __url__ host_${host.replace(/[^a-z0-9.-]/g, '')} `
    )
    .replace(/\p{Nd}+(?:,\p{Nd}+)*(?:\.\p{Nd}+)?/gu, ' __num__ ')
    .replace(/[^\p{L}\p{M}\p{N}_\s]/gu, ' ');

  const rawTokens = normalized
    .split(/\s+/)
    .map((w) => w.trim())
    .filter((w) => w.length >= 2 && !isStopword(w));

  const lexicalWords = rawTokens.filter(
    (w) => !w.startsWith('__') && !w.startsWith('host_')
  );

  const bigrams: string[] = [];
  for (let i = 0; i < lexicalWords.length - 1; i++) {
    bigrams.push(`bi:${lexicalWords[i]}_${lexicalWords[i + 1]}`);
  }

  // Lightweight Indic root prefix stems for agglutinative Hindi/Tamil morphology
  const stems: string[] = [];
  for (const w of lexicalWords) {
    if (/[^\u0000-\u007F]/.test(w)) {
      const chars = Array.from(w);
      if (chars.length >= 5) {
        stems.push(`stem:${chars.slice(0, 4).join('')}`);
      }
    }
  }

  return [...features, ...rawTokens, ...bigrams, ...stems];
}
