"""
AI Scam Shield — Offline / Experimental Scikit-learn Reference Script
NOTE: The active production ML classifier is the TypeScript Unicode Naive Bayes engine
in server/src/ai/mlClassifier.ts (evaluated via npm run ml:evaluate).
This Python script is retained as an offline benchmark/export reference and is NOT
invoked by the Node/Express server at runtime.
"""
import json
from pathlib import Path
import re
import unicodedata
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
import joblib


TOKEN_PATTERN = re.compile(r"[^\s.,!?;:\"'()\[\]{}<>/\\|+=*&^%$#@~`]+", re.UNICODE)


def unicode_analyzer(text: str) -> list[str]:
    normalized = unicodedata.normalize("NFKC", text).lower()
    raw_words = [
        w.strip("_-")
        for w in TOKEN_PATTERN.findall(normalized)
        if len(w.strip("_-")) >= 2
    ]
    bigrams = [f"{raw_words[i]} {raw_words[i + 1]}" for i in range(len(raw_words) - 1)]
    return raw_words + bigrams


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    dataset_path = root / "datasets" / "scam_dataset.json"
    models_dir = root / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    with dataset_path.open("r", encoding="utf-8") as f:
        rows = json.load(f)

    texts = [r["text"] for r in rows]
    labels = [r["label"] for r in rows]
    langs = [r.get("language", "en") for r in rows]
    strata = [f"{lang}_{lbl}" for lang, lbl in zip(langs, labels)]

    x_train, x_test, y_train, y_test, _, lang_test = train_test_split(
        texts, labels, langs, test_size=0.25, random_state=42, stratify=strata
    )

    pipeline = Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                analyzer=unicode_analyzer,
                sublinear_tf=True,
                min_df=1,
            ),
        ),
        ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
    ])
    pipeline.fit(x_train, y_train)
    preds = pipeline.predict(x_test)

    acc = accuracy_score(y_test, preds)
    precision, recall, f1, _ = precision_recall_fscore_support(y_test, preds, average="binary")
    cm = confusion_matrix(y_test, preds).tolist()

    by_language = {}
    for lang in sorted(set(langs)):
        idx = [i for i, lt in enumerate(lang_test) if lt == lang]
        if not idx:
            continue
        ly = [y_test[i] for i in idx]
        lp = [preds[i] for i in idx]
        l_acc = accuracy_score(ly, lp)
        _, _, l_f1, _ = precision_recall_fscore_support(ly, lp, average="binary", zero_division=0)
        by_language[lang] = {
            "testSamples": len(idx),
            "accuracy": round(float(l_acc), 4),
            "f1Score": round(float(l_f1), 4),
        }

    report = {
        "model": "Unicode TF-IDF (Unigram + Bigram) + LogisticRegression (scikit-learn)",
        "trainSamples": len(x_train),
        "testSamples": len(x_test),
        "accuracy": round(float(acc), 4),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1Score": round(float(f1), 4),
        "confusionMatrix": {"tn_fp": cm[0], "fn_tp": cm[1]},
        "byLanguage": by_language,
    }

    joblib.dump(pipeline, models_dir / "scam_classifier.joblib")
    with (models_dir / "sklearn_evaluation_report.json").open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(json.dumps(report, indent=2))
    print(classification_report(y_test, preds, target_names=["benign", "scam"]))


if __name__ == "__main__":
    main()
