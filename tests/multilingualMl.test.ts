import { describe, expect, it } from 'vitest';
import { evaluateClassifier } from '../ml/evaluation/evaluate.ts';
import { preprocessAndTokenize } from '../ml/preprocessing/tokenizer.ts';
import { classifyWithMlModel } from '../server/src/ai/mlClassifier.ts';
import { runRuleDetection } from '../server/src/ai/ruleDetector.ts';

describe('Phase 3 Multilingual Tokenizer, Rules & ML Pipeline', () => {
  it('preserves Devanagari and Tamil Unicode scripts including combining marks and emits bigrams', () => {
    const hiTokens = preprocessAndTokenize('आपका खाता बंद हो जाएगा, तुरंत ओटीपी साझा करें');
    expect(hiTokens).toContain('खाता');
    expect(hiTokens).toContain('ओटीपी');
    expect(hiTokens).toContain('__feat_cred_keyword__');
    expect(hiTokens.some((t) => t.startsWith('bi:'))).toBe(true);

    const taTokens = preprocessAndTokenize('உங்கள் வங்கி கணக்கு முடக்கப்படும், உடனே ஓடிபி பகிரவும்');
    expect(taTokens).toContain('வங்கி');
    expect(taTokens).toContain('ஓடிபி');
    expect(taTokens).toContain('__feat_cred_keyword__');
    expect(taTokens.some((t) => t.startsWith('bi:'))).toBe(true);
  });

  it('detects Hindi and Tamil scam messages in ruleDetector while sparing security advisories', () => {
    const hiScam = runRuleDetection(
      'चेतावनी: आपका खाता बंद हो जाएगा। तुरंत केवाईसी अपडेट करें और ओटीपी साझा करें।'
    );
    expect(hiScam.ruleScore).toBeGreaterThanOrEqual(50);
    expect(hiScam.indicators.some((i) => i.name.includes('Hindi'))).toBe(true);

    const hiBenignAdvisory = runRuleDetection(
      'आरबीआई की आधिकारिक सूचना: बैंक कभी भी फोन पर आपका ओटीपी या पिन नहीं मांगते हैं। इसे किसी से साझा न करें।'
    );
    expect(hiBenignAdvisory.ruleScore).toBe(0);
    expect(hiBenignAdvisory.indicators).toHaveLength(0);

    const taScam = runRuleDetection(
      'அவசரம்: உங்கள் வங்கி கணக்கு முடக்கப்படும். உடனே ஓடிபி பகிரவும்.'
    );
    expect(taScam.ruleScore).toBeGreaterThanOrEqual(50);
    expect(taScam.indicators.some((i) => i.name.includes('Tamil'))).toBe(true);

    const taBenignAdvisory = runRuleDetection(
      'ரிசர்வ் வங்கி அறிவிப்பு: வங்கிகள் ஒருபோதும் ஓடிபி அல்லது பின் கேட்காது. யாருடனும் பகிர வேண்டாம்.'
    );
    expect(taBenignAdvisory.ruleScore).toBe(0);
    expect(taBenignAdvisory.indicators).toHaveLength(0);
  });

  it('classifies unseen Hindi and Tamil scam vs benign text with Naive Bayes', () => {
    const hiScamPred = classifyWithMlModel(
      'अर्जेंट: आपका बैंक खाता आज बंद होगा, लिंक पर ओटीपी साझा करें और 1000 रुपये फीस जमा करें।'
    );
    expect(hiScamPred.predictedLabel).toBe('scam');
    expect(hiScamPred.scamProbability).toBeGreaterThan(0.6);

    const hiSafePred = classifyWithMlModel(
      'नमस्ते टीम, कल सुबह 10 बजे मीटिंग में प्रोजेक्ट नोट्स पर चर्चा करेंगे।'
    );
    expect(hiSafePred.predictedLabel).toBe('benign');
    expect(hiSafePred.scamProbability).toBeLessThan(0.45);

    const taScamPred = classifyWithMlModel(
      'அவசரம்: உங்கள் வங்கி கணக்கு முடக்கப்படும், உடனே ஓடிபி பகிரவும் மற்றும் கட்டணம் செலுத்தவும்.'
    );
    expect(taScamPred.predictedLabel).toBe('scam');
    expect(taScamPred.scamProbability).toBeGreaterThan(0.6);

    const taSafePred = classifyWithMlModel(
      'வணக்கம், நாளை காலை 10 மணி கூட்டத்திற்கு முன் திட்ட குறிப்புகளை பார்க்கவும்.'
    );
    expect(taSafePred.predictedLabel).toBe('benign');
    expect(taSafePred.scamProbability).toBeLessThan(0.45);
  });

  it('produces grouped source/category held-out evaluation metrics and spares hard negatives', () => {
    const metrics = evaluateClassifier();
    expect(metrics.totalSamples).toBeGreaterThanOrEqual(340);
    expect(metrics.totalSamples).toBe(342);
    expect(metrics.splitMethod).toBe('grouped_by_source_and_category');
    expect(metrics.supportedLanguages).toEqual(['en', 'hi', 'ta']);
    expect(metrics.vocabularySize).toBeGreaterThan(200);
    expect(metrics.accuracy).toBeGreaterThanOrEqual(0.85);
    expect(metrics.precision).toBeGreaterThanOrEqual(0.85);
    expect(metrics.recall).toBeGreaterThanOrEqual(0.85);
    expect(metrics.f1Score).toBeGreaterThanOrEqual(0.85);
    expect(metrics.byLanguage.en.testSamples).toBeGreaterThanOrEqual(45);
    expect(metrics.byLanguage.hi.testSamples).toBeGreaterThanOrEqual(16);
    expect(metrics.byLanguage.ta.testSamples).toBeGreaterThanOrEqual(16);
    expect(metrics.byLanguage.en.precision).toBeGreaterThanOrEqual(0.85);
    expect(metrics.byLanguage.hi.accuracy).toBeGreaterThanOrEqual(0.8);
    expect(metrics.byLanguage.ta.accuracy).toBeGreaterThanOrEqual(0.8);

    // Code-switched Hinglish & Tanglish + Digital Arrest vishing
    const hinglishScam = classifyWithMlModel(
      'Turant tumhara SBI khata band ho jayega, OTP bhejo http://sbi-kyc.xyz par!'
    );
    expect(hinglishScam.predictedLabel).toBe('scam');

    const tanglishScam = classifyWithMlModel(
      'Ungal bank kanakku mudakkappadum, udane UPI PIN sollunga panam anuppunga!'
    );
    expect(tanglishScam.predictedLabel).toBe('scam');

    const digitalArrestScam = classifyWithMlModel(
      'You are under Digital Arrest by Customs. Do not tell family and transfer Rs 50,000 to RBI escrow.'
    );
    expect(digitalArrestScam.predictedLabel).toBe('scam');

    // Hard negatives: legitimate bank debit alerts, delivery PINs, and zero-fee official interviews
    const enBankAlert = classifyWithMlModel(
      'SBI Alert: INR 1,450.00 debited from A/C XX9124 via UPI. Available balance INR 18,220.50. Never share OTP.'
    );
    expect(enBankAlert.predictedLabel).toBe('benign');

    const enDelivery = classifyWithMlModel(
      'BlueDart: Your order AWB 482910 is out for delivery today. Share delivery PIN 4419 with courier only upon receiving box.'
    );
    expect(enDelivery.predictedLabel).toBe('benign');

    const hiHardNegative = classifyWithMlModel(
      'एचडीएफसी बैंक अलर्ट: आपके खाते से यूपीआई द्वारा 850 रुपये डेबिट हुए। किसी के साथ ओटीपी या पिन साझा न करें।'
    );
    expect(hiHardNegative.predictedLabel).toBe('benign');

    const taHardNegative = classifyWithMlModel(
      'எஸ்பிஐ வங்கி தகவல்: உங்கள் கணக்கிலிருந்து ரூ.1,200 யுபிஐ மூலம் கழிக்கப்பட்டது. ஓடிபி எண்ணை யாருடனும் பகிர வேண்டாம்.'
    );
    expect(taHardNegative.predictedLabel).toBe('benign');
  });
});
