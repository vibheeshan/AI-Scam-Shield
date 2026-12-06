import dataset from '../datasets/scam_dataset.json' with { type: 'json' };
import { NaiveBayesScamClassifier, type DatasetSample } from '../../server/src/ai/mlClassifier.ts';
import type { SupportedLanguage } from '../../src/types/scam.ts';

export interface LanguageMetricsSummary {
  totalSamples: number;
  testSamples: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
}

export interface EvaluationMetrics {
  modelName: string;
  splitMethod: string;
  supportedLanguages: SupportedLanguage[];
  vocabularySize: number;
  totalSamples: number;
  trainSamples: number;
  testSamples: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  falsePositiveRate: number;
  falseNegativeRate: number;
  confusionMatrix: {
    truePositives: number;
    falsePositives: number;
    trueNegatives: number;
    falseNegatives: number;
  };
  byLanguage: Record<SupportedLanguage, LanguageMetricsSummary>;
}

function computeBinaryRates(
  preds: Array<{ predicted: number; actual: number }>
): {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  fpr: number;
  fnr: number;
} {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  for (const row of preds) {
    if (row.predicted === 1 && row.actual === 1) tp++;
    else if (row.predicted === 1 && row.actual === 0) fp++;
    else if (row.predicted === 0 && row.actual === 0) tn++;
    else if (row.predicted === 0 && row.actual === 1) fn++;
  }

  const totalTest = Math.max(1, preds.length);
  const accuracy = (tp + tn) / totalTest;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
  const fnr = fn + tp > 0 ? fn / (fn + tp) : 0;

  return {
    tp,
    fp,
    tn,
    fn,
    accuracy: Number(accuracy.toFixed(4)),
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1Score: Number(f1Score.toFixed(4)),
    fpr: Number(fpr.toFixed(4)),
    fnr: Number(fnr.toFixed(4)),
  };
}

function hashGroupKey(key: string): number {
  let h = 2166136261;
  for (let i = 0; i < key.length; i++) {
    h ^= key.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export function evaluateClassifier(): EvaluationMetrics {
  const samples = dataset as DatasetSample[];
  const languages: SupportedLanguage[] = ['en', 'hi', 'ta'];

  // Grouped stratified split by (language, label, category, sourceGroup):
  // Whole source/template groups are held out together so near-duplicate campaign phrasing
  // cannot leak across train and test splits.
  const trainSet: DatasetSample[] = [];
  const testSet: DatasetSample[] = [];

  for (const lang of languages) {
    for (const label of [1, 0]) {
      const bucket = samples.filter(
        (s) => (s.language ?? 'en') === lang && s.label === label
      );

      const groupMap = new Map<string, DatasetSample[]>();
      bucket.forEach((sample, idx) => {
        const groupKey = `${sample.category}::${sample.sourceGroup || `sample_${idx}`}`;
        const list = groupMap.get(groupKey) ?? [];
        list.push(sample);
        groupMap.set(groupKey, list);
      });

      const orderedGroups = Array.from(groupMap.entries()).sort(
        (a, b) => hashGroupKey(a[0]) - hashGroupKey(b[0]) || a[0].localeCompare(b[0])
      );

      orderedGroups.forEach(([, groupSamples], gIdx) => {
        if (gIdx % 4 === 0) {
          testSet.push(...groupSamples);
        } else {
          trainSet.push(...groupSamples);
        }
      });
    }
  }

  const model = new NaiveBayesScamClassifier(trainSet);

  const scored = testSet.map((sample) => {
    const pred = model.predict(sample.text);
    const predicted = pred.scamProbability >= 0.5 ? 1 : 0;
    return {
      language: (sample.language ?? 'en') as SupportedLanguage,
      predicted,
      actual: sample.label,
    };
  });

  const overall = computeBinaryRates(scored);

  const byLanguage = {} as Record<SupportedLanguage, LanguageMetricsSummary>;
  for (const lang of languages) {
    const langSamples = samples.filter((s) => (s.language ?? 'en') === lang);
    const langScored = scored.filter((s) => s.language === lang);
    const langRates = computeBinaryRates(langScored);
    byLanguage[lang] = {
      totalSamples: langSamples.length,
      testSamples: langScored.length,
      accuracy: langRates.accuracy,
      precision: langRates.precision,
      recall: langRates.recall,
      f1Score: langRates.f1Score,
    };
  }

  return {
    modelName: 'Multinomial Naive Bayes (Unicode Unigram + Bigram Laplace)',
    splitMethod: 'grouped_by_source_and_category',
    supportedLanguages: languages,
    vocabularySize: model.getVocabularySize(),
    totalSamples: samples.length,
    trainSamples: trainSet.length,
    testSamples: testSet.length,
    accuracy: overall.accuracy,
    precision: overall.precision,
    recall: overall.recall,
    f1Score: overall.f1Score,
    falsePositiveRate: overall.fpr,
    falseNegativeRate: overall.fnr,
    confusionMatrix: {
      truePositives: overall.tp,
      falsePositives: overall.fp,
      trueNegatives: overall.tn,
      falseNegatives: overall.fn,
    },
    byLanguage,
  };
}
