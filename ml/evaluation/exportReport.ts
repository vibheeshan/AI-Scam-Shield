import fs from 'fs';
import path from 'path';
import { evaluateClassifier } from './evaluate.ts';

function main(): void {
  const metrics = evaluateClassifier();
  const modelsDir = path.resolve(process.cwd(), 'ml/models');
  fs.mkdirSync(modelsDir, { recursive: true });
  const outputPath = path.join(modelsDir, 'ts_nb_evaluation_report.json');
  const payload = {
    generatedAt: new Date().toISOString(),
    datasetPath: 'ml/datasets/scam_dataset.json',
    ...metrics,
  };
  fs.writeFileSync(outputPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify(payload, null, 2));
}

main();
