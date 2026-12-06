# AI Scam Shield

**Detect. Explain. Prevent. A Safer Digital Tomorrow.**

AI Scam Shield is a full-stack cybersecurity platform that analyzes suspicious SMS/WhatsApp messages, websites/URLs, phishing emails, and scam screenshots across **English (`en`)**, **Hindi (`hi`)**, and **Tamil (`ta`)**, producing calibrated risk scores, verbatim evidence highlights, numeric layer/indicator point attribution, and actionable recovery checklists.

## Contents

- [Key Capabilities](#key-capabilities)
- [Architecture at a Glance](#architecture-at-a-glance)
- [Tech Stack](#tech-stack)
- [Setup & Installation](#setup--installation)
- [Running & Testing Commands](#running--testing-commands)
- [Architecture Notes](#architecture-notes)
- [Model Evaluation](#model-evaluation-summary--honest-scope)
- [Known Limitations](#known-limitations)
- [Demo Walkthrough](#90-second-judge-demo-script)

---

## Key Capabilities

- **4 Multimodal Scanners:** Message Scanner (`SMS` / `WhatsApp` / `Social`), Website & URL Scanner, Email Scam Detector, and Screenshot OCR Analyzer (5 MB PNG/JPEG magic-byte validated).
- **Calibrated Multi-Layer Risk Engine:** Combines deterministic rules (`server/src/ai/ruleDetector.ts`), an active Unicode Naive Bayes classifier (`server/src/ai/mlClassifier.ts`), SSRF-hardened IP-pinned URL inspection (`server/src/security/urlInspector.ts`), optional Google Safe Browsing / VirusTotal reputation checks, and structured `@google/genai` semantic analysis (`server/src/ai/geminiAnalyzer.ts`).
- **Explainable AI ("Scam DNA") & Score Attribution:**
  - Separates `riskScore` (`0–100`), `confidence` (`0–1`), and `evidenceStrength` (`weak` / `moderate` / `strong`).
  - Verifies AI `indicators[].evidence` verbatim against submitted text before contributing to score (`verifyEvidenceAgainstSource()`).
  - Surfaces per-layer `+X.X pts` (`layerContributions`), per-indicator `+X.X pts` (`contributionPoints`), **"What We Checked & Could Not Verify"**, and **"Known Limitations"** disclosures on every report.
- **Safety Workspace:** AI Safety Assistant (`POST /api/assistant/chat`), Scan History with persistent checklists, Threat Intelligence analytics (date-range filters + Common Warning Indicators + live ML evaluation), Scam Awareness Center + interactive quiz, Regional Scam Reporting Guidance (`IN`, `US`, `UK`, `EU`, `GLOBAL`), and Dev Test Lab (`ScanPlaygroundPage`).

## Architecture at a Glance

The processing path varies by scanner: screenshots are OCR-processed, QR images are decoded offline, and URL checks use the server-side URL inspector. A typical scan follows this flow:

```mermaid
flowchart LR
    A[Submitted content] --> B[Validate and preprocess]
    B --> C[Rules and ML]
    C -->|URL present| D[SSRF-safe URL inspection]
    C -->|Gemini configured or demo mode| E[Gemini analysis or demo fallback]
    C --> F[Evidence verification and risk calibration]
    D --> F
    E --> F
    F --> G[Explainable report and safety actions]
```

External reputation lookups are optional and depend on server-side API keys. Findings and risk scores are decision support, not a guarantee that content is safe or fraudulent.

---

## Tech Stack

| Layer | Technology | Notes |
|---|---|---|
| **Frontend** | React 19, TypeScript, Vite 8, Tailwind CSS v4, Recharts, Lucide React | 13 workspace/scanner/diagnostic views |
| **Backend** | Node.js 22+, Express 4, Zod, Multer, Helmet, `express-rate-limit` | Single server (`server.ts`, port `3000`) |
| **AI & Vision OCR** | `@google/genai` | Model configured via `GEMINI_MODEL` (default `gemini-4-hydrogen`) |
| **Active ML Classifier** | TypeScript Multinomial Naive Bayes (`server/src/ai/mlClassifier.ts`) | Unicode unigram + bigram + Indic stem tokenizer on 312 EN/HI/TA samples (`ml/training/train_scam_classifier.py` is an offline experimental reference only) |
| **Auth & Database** | Firebase Authentication (Google Sign-In) + Cloud Firestore | Strict owner-only `firestore.rules` + `firebase-blueprint.json` |
| **Testing** | Vitest, Supertest, React Testing Library, `@firebase/rules-unit-testing` | Automated suite + GitHub Actions CI |

---

## Setup & Installation

### 1. Prerequisites
- **Node.js 20+** (tested on Node 22)
- **Java 17+** *(only required to run live Firestore Emulator security rule tests via `npm run test:rules`)*

### 2. Install Dependencies
```bash
npm install
```

### 3. Configure Environment Variables
Set the server-side values in `.env` (use `.env.example` as a reference; never commit real secrets):

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `GEMINI_API_KEY` | Recommended (required unless `DEMO_MODE=true`) | — | Server-side Google Gemini key for semantic scam analysis, screenshot OCR, and Safety Assistant chat |
| `GEMINI_MODEL` | Optional | `gemini-4-hydrogen` | Gemini model ID used across text, OCR, and chat (`server/src/ai/geminiAnalyzer.ts`) |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Optional | — | Server-side Safe Browsing v4 reputation check (reported cleanly as unconfigured when unset) |
| `VIRUSTOTAL_API_KEY` | Optional | — | Server-side VirusTotal v3 reputation check (reported cleanly as unconfigured when unset) |
| `APP_URL` | Optional | — | Hosted app URL metadata |
| `DEMO_MODE` | Optional | `false` | Opt-in server offline evaluation flag (`true` allows `demo-offline-token` & deterministic offline fallback **only** when `GEMINI_API_KEY` is unset) |
| `VITE_DEMO_MODE` | Optional | `false` | Shows the secondary **"Enter Offline Demo Mode"** button in the sign-in gate |

> At startup, `server/src/config/envCheck.ts` checks `.env.example` variables and logs clear non-secret warnings when optional or required keys are unset without crashing the server.

### 4. Firebase Client Configuration

The app loads Firebase configuration from the root `firebase-applet-config.json`. This project-specific file is intentionally ignored by Git so your local configuration is not committed. Create it from the committed template:

```powershell
Copy-Item firebase-applet-config.example.json firebase-applet-config.json
```

Replace the `YOUR_...` placeholders with the Firebase web app settings and Firestore database ID for your project. The config has a Firebase web API key and client identifiers. These are not service-account credentials, and client-side values cannot be made secret by putting them in frontend environment variables; this project nevertheless keeps its local config file out of Git.

- Keep service-account JSON files, private keys, and server API tokens out of this file and out of source control. Gemini, Safe Browsing, and VirusTotal credentials belong in server-side environment variables. `.gitignore` excludes common local Firebase Admin key filenames, but ignore rules do not remove files already tracked.
- Restrict the Firebase API key in Google Cloud to the required APIs and your deployed site's HTTP referrers. Add only the local development origins you need.
- Restrict the OAuth client's authorized origins/domains to the sites that should support sign-in. Review these settings when deploying to a new domain.
- Treat Firestore Security Rules as the authorization boundary for client database access; a Firebase API key does not grant document access by itself.

If configuring a different Firebase project, update your local config and deploy the rules in `firestore.rules` to the matching Firestore database. Do not use a service-account key in the frontend. If the real config was committed before, `.gitignore` alone will not remove it from Git history; remove it from tracking and rotate any credentials that were exposed.

---

## Running & Testing Commands

```bash
# Start full-stack dev server (Express + Vite middleware on http://localhost:3000)
npm run dev

# Build production frontend bundle (dist/) and start production server
npm run build
npm start

# Type-check TypeScript (client, backend, tests)
npm run lint

# Lint Firestore security rules (@firebase/eslint-plugin-security-rules)
npm run lint:rules

# Run grouped EN/HI/TA Naive Bayes evaluation -> ml/models/ts_nb_evaluation_report.json
npm run ml:evaluate

# Run full Vitest unit + API E2E + React Testing Library suite
npm test

# Export JSON test telemetry to docs/test-results.json (read by Test Coverage Dashboard)
npm run test:report

# Run Firestore security rule tests against the Firebase Emulator (requires Java 17+ and Firebase CLI)
npm run test:rules
```

---

## Architecture Notes

### Persistence Paths (Direct Firestore SDK vs Backend REST Routes)
- **Live UI Persistence:** The React client persists and queries private scan records (`/scans/{scanId}`), indicators, action checklists, chat sessions, and user settings directly through `src/services/firestoreService.ts` using Firebase Client SDK under strict owner-only `firestore.rules` (`request.auth.uid == resource.data.userId` + `email_verified == true`).
- **Backend REST Parity Routes:** `server/src/routes/apiRoutes.ts` also exposes `GET /api/scans`, `GET /api/scans/:id`, `DELETE /api/scans/:id`, `GET /api/dashboard/stats`, and `GET /api/threat-intelligence`, backed by `server/src/database/firestoreRestClient.ts` forwarding the caller's Firebase ID token. These endpoints exist for REST API parity and automated E2E verification (`tests/apiAuthE2E.test.ts`), while the SPA uses direct Firestore SDK subscriptions.
- **Retention Cleanup:** User-configured `dataRetentionDays` (`7–365` days) triggers `purgeExpiredScans(uid, retentionDays)` in `firestoreService.ts` whenever an authenticated session loads (`useAuth.tsx`), deleting scans older than the retention window for that user. Background server-side Cloud Function/Firestore TTL is not provisioned in this app.

### Security Controls
- **Firebase client config:** `firebase-applet-config.json` contains public web-app settings, not a private service credential. Restrict its API key by API and HTTP referrer, and limit OAuth authorized domains. Keep server secrets in `.env` or your deployment's secret manager.
- **Firestore authorization:** `firestore.rules` defaults to deny, requires verified sign-in for private records, checks document ownership and allowed fields/ranges, and validates parent ownership for nested scan/chat records. Scan records can only be archived by their owner; archived records cannot be reactivated or edited. The rules emulator tests cover unauthenticated access, cross-user access, malformed data, and valid owner operations.
- **SSRF Protection:** `server/src/security/urlInspector.ts` rejects non-HTTP(S) schemes, embedded credentials, custom ports, and private/loopback/metadata IPs, pinning validated public IP addresses directly into Node HTTP/HTTPS socket lookups on initial request and every redirect (`<=4` hops).
- **LLM Prompt Isolation & Grounding:** Untrusted payloads are wrapped in per-request nonce delimiters (`<UNTRUSTED_DATA_${nonce}>`) with user tag escaping, and AI-claimed quotes are checked verbatim against the input before scoring.
- **Browser Headers:** Helmet enforces `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `COOP: same-origin-allow-popups`.

---

## Model Evaluation

The active runtime ML classifier (`server/src/ai/mlClassifier.ts`) uses Unicode `\p{L}\p{M}\p{N}` unigrams, word bigrams, 4-character Indic prefix stems, and domain risk tokens trained on `ml/datasets/scam_dataset.json`.

- **Dataset:** **312 curated/synthetic labeled samples** (`180` English, `66` Hindi, `66` Tamil), balanced with real-world **hard negatives** (official bank debit alerts, genuine interview invitations, legitimate delivery OTP/tracking SMS, UPI merchant receipts, RBI advisories).
- **Leakage-Safe Evaluation (`splitMethod: "grouped_by_source_and_category"`):** Near-duplicate templates grouped by `sourceGroup` and category are never split across train (`230`) and held-out test (`82`) sets.
- **Latest Verified Run (`npm run ml:evaluate`, `82` held-out samples):**
  - **Overall:** Accuracy **90.24%** · Precision **92.31%** · Recall **87.80%** · F1 **90.00%** (`TP: 36, FP: 3, TN: 38, FN: 5`)
  - **Per-Language Held-Out:** English (`46` test): `91.3%` Acc / `91.3%` F1 · Hindi (`18` test): `88.9%` Acc / `88.9%` F1 · Tamil (`18` test): `88.9%` Acc / `87.5%` F1

> **Scope Caveat:** These figures reflect controlled evaluation on our 312-sample benchmark dataset—not generalization across unseen production phishing traffic.

---

## Known Limitations

1. **Synthetic / Curated ML Benchmark:** The 312-sample EN/HI/TA dataset covers common scam families and hard negatives, so novel zero-day social-engineering templates may still trigger false negatives or require Gemini semantic inspection.
2. **External URL Reputation Requires Keys:** Google Safe Browsing and VirusTotal lookups run only when `GOOGLE_SAFE_BROWSING_API_KEY` and `VIRUSTOTAL_API_KEY` are configured on the server; otherwise URL scans rely on structural inspection + ML + Gemini and disclose `"not configured"`—they never confirm domain legitimacy or official ownership.
3. **Screenshot Analysis Scope:** Screenshot scanning accepts PNG/JPG/JPEG uploads up to 5 MB and uses Gemini Vision for OCR (`extractScreenshotTextWithGemini`); there is no standalone offline Tesseract fallback, and image-only QR/graphical lures without readable text may miss URL checks.
4. **Offline Python Trainer:** `ml/training/train_scam_classifier.py` is kept strictly as an offline experimental reference (`scikit-learn` TF-IDF + Logistic Regression) and is not loaded by the Node.js runtime.
5. **Session-Based Retention Enforcement:** `dataRetentionDays` deletes expired scans client-side when the signed-in user opens the app rather than via a server cron or Firestore TTL policy.
6. **Awareness/Reporting Educational Copy:** Primary workspace headers, risk badges, and scanners support EN/HI/TA, whereas long-form Awareness Center articles and Reporting checklists remain in English.

---

## 90-Second Judge Demo Script

You can run the full walkthrough either signed in with Google + `GEMINI_API_KEY`, **or** in zero-key offline evaluation mode with `DEMO_MODE=true VITE_DEMO_MODE=true npm run dev`:

1. **0:00–0:15 — Sign-In / Safe Entry (`LandingPage` -> `AuthGateCard`):**
   Open `http://localhost:3000`, click **Launch Security Scanner**, and either sign in with Google or click **Enter Offline Demo Mode** (if `VITE_DEMO_MODE=true`). Note the clean startup console with zero Firebase permission probe errors.
2. **0:15–0:40 — Phishing vs Hard Negative (`MessageScannerPage`):**
   - Click preset **"Bank KYC Phishing SMS"** -> click **Scan Message**. Point out High/Critical Risk, `+X.X pts` per-layer & per-indicator attribution, highlighted verbatim quotes, **"What We Checked & Could Not Verify"**, and **"Known Limitations"**.
   - Click **"Legitimate Bank Debit Alert"** (hard negative) -> re-scan and verify Low Risk without false positive escalation.
3. **0:40–1:05 — SSRF-Safe URL & Phishing Email (`UrlScannerPage` + `EmailAnalyzerPage`):**
   - Open **Website & URL Scanner**, click **"Lookalike Phishing URL"** (`paypa1` typosquat), scan, and point out the `"This is not official confirmation"` external check disclosure.
   - Open **Email Analyzer**, load the phishing preset, scan, and toggle an action item in the **Personal Safety Action Planner**.
4. **1:05–1:30 — Analytics, Benchmarks & Diagnostics (`DashboardPage`, `ThreatIntelligencePage`, `ScanPlaygroundPage`):**
   - Open **Dashboard**, switch the **Date Range** filter (`All Time`, `7 Days`, `30 Days`).
   - Open **Threat Intelligence**, inspect the grouped-split **312-Sample EN/HI/TA ML Benchmark** (Precision, Recall, F1, Confusion Matrix) and **Common Warning Indicators**.
   - Open **Dev Test Lab** (`ScanPlaygroundPage`) to inspect live **API Health Monitor** (`GET /api/health`) and **Test Coverage Dashboard** (`docs/test-results.json`).
