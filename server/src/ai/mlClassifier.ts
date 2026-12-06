import dataset from '../../../ml/datasets/scam_dataset.json' with { type: 'json' };
import { preprocessAndTokenize } from '../../../ml/preprocessing/tokenizer.ts';

export interface DatasetSample {
  text: string;
  label: number;
  category: string;
  language?: 'en' | 'hi' | 'ta';
  sourceGroup?: string;
}

export interface MlPredictionResult {
  scamProbability: number;
  topTokens: Array<{ token: string; weight: number }>;
  predictedLabel: 'scam' | 'benign';
}

function formatDisplayToken(token: string): string {
  if (token.startsWith('bi:')) {
    return token.slice(3).replace(/_/g, ' ');
  }
  return token;
}

export class NaiveBayesScamClassifier {
  private scamCounts = new Map<string, number>();
  private benignCounts = new Map<string, number>();
  private totalScamTokens = 0;
  private totalBenignTokens = 0;
  private vocab = new Set<string>();
  private priorScam = 0.5;
  private priorBenign = 0.5;
  private alpha = 0.45;

  constructor(samples: DatasetSample[]) {
    this.train(samples);
  }

  public getVocabularySize(): number {
    return this.vocab.size;
  }

  private train(samples: DatasetSample[]): void {
    let scamDocs = 0;
    let benignDocs = 0;
    const tokenizedSamples: Array<{ label: number; tokens: string[] }> = [];
    const totalTokenFreq = new Map<string, number>();

    for (const sample of samples) {
      const tokens = preprocessAndTokenize(sample.text);
      tokenizedSamples.push({ label: sample.label, tokens });
      for (const t of tokens) {
        totalTokenFreq.set(t, (totalTokenFreq.get(t) ?? 0) + 1);
      }
    }

    for (const item of tokenizedSamples) {
      const filteredTokens = item.tokens.filter(
        (t) => !t.startsWith('bi:') || (totalTokenFreq.get(t) ?? 0) >= 2
      );
      if (item.label === 1) {
        scamDocs++;
        for (const t of filteredTokens) {
          this.vocab.add(t);
          this.scamCounts.set(t, (this.scamCounts.get(t) ?? 0) + 1);
          this.totalScamTokens++;
        }
      } else {
        benignDocs++;
        for (const t of filteredTokens) {
          this.vocab.add(t);
          this.benignCounts.set(t, (this.benignCounts.get(t) ?? 0) + 1);
          this.totalBenignTokens++;
        }
      }
    }

    const total = Math.max(1, scamDocs + benignDocs);
    this.priorScam = scamDocs / total;
    this.priorBenign = benignDocs / total;
  }

  public predict(text: string): MlPredictionResult {
    const tokens = preprocessAndTokenize(text);
    const vocabSize = Math.max(1, this.vocab.size);

    let logProbScam = Math.log(this.priorScam || 0.5);
    let logProbBenign = Math.log(this.priorBenign || 0.5);

    const tokenContributions = new Map<string, number>();

    for (const token of tokens) {
      if (token.startsWith('bi:') && !this.vocab.has(token)) {
        continue;
      }

      const cScam = this.scamCounts.get(token) ?? 0;
      const cBenign = this.benignCounts.get(token) ?? 0;

      const pTokenScam = (cScam + this.alpha) / (this.totalScamTokens + this.alpha * vocabSize);
      const pTokenBenign = (cBenign + this.alpha) / (this.totalBenignTokens + this.alpha * vocabSize);

      const llr = Math.log(pTokenScam) - Math.log(pTokenBenign);
      logProbScam += Math.log(pTokenScam);
      logProbBenign += Math.log(pTokenBenign);

      if (this.vocab.has(token) && !token.startsWith('stem:')) {
        tokenContributions.set(token, (tokenContributions.get(token) ?? 0) + llr);
      }
    }

    // Numerically stable softmax of [logProbScam, logProbBenign]
    const maxLog = Math.max(logProbScam, logProbBenign);
    const expScam = Math.exp(logProbScam - maxLog);
    const expBenign = Math.exp(logProbBenign - maxLog);
    const scamProbability = Number((expScam / (expScam + expBenign)).toFixed(4));

    const topTokens = Array.from(tokenContributions.entries())
      .map(([token, weight]) => ({ token: formatDisplayToken(token), weight: Number(weight.toFixed(3)) }))
      .sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight))
      .slice(0, 6);

    return {
      scamProbability,
      topTokens,
      predictedLabel: scamProbability >= 0.5 ? 'scam' : 'benign',
    };
  }
}

const defaultClassifier = new NaiveBayesScamClassifier(dataset as DatasetSample[]);

export function classifyWithMlModel(text: string): MlPredictionResult {
  return defaultClassifier.predict(text);
}

export function getDefaultMlVocabularySize(): number {
  return defaultClassifier.getVocabularySize();
}
