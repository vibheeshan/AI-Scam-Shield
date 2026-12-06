# AI Scam Shield — Architecture & Risk Scoring Documentation

## 1. System Architecture
AI Scam Shield uses a multi-layer detection pipeline backed by Express.js, Zod validation, Google Gemini (`@google/genai`), an active TypeScript Naive Bayes classifier, and Firebase Auth + Cloud Firestore persistence:

1. **Client Layer (`src/`)**: React 19 + TypeScript + Tailwind CSS v4 + Recharts + Lucide icons across 13 workspace, scanner, guidance, and diagnostic views. Authenticated users persist and query private scans, indicators, action checklists, chat sessions, and settings directly via `src/services/firestoreService.ts` using Firebase Client SDK under strict owner-only `firestore.rules`. On session start (`useAuth.tsx`), `purgeExpiredScans()` deletes scan records older than the user's configured `dataRetentionDays`.
2. **Backend API Layer (`server.ts`, `server/src/`)**: Express server verifying Firebase Auth ID tokens (`requireAuth` via `verifyIdToken`; opt-in `DEMO_MODE=true` offline token only when explicitly enabled), checking `.env.example` startup variables (`envCheck.ts`), enforcing per-route rate limits, Helmet Content Security Policy headers (`securityHeaders.ts`), Multer 5 MB + PNG/JPEG magic-byte screenshot validation, and Zod request/response schemas.
3. **REST Parity Routes (`server/src/database/firestoreRestClient.ts`)**: `GET /api/scans`, `GET /api/scans/:id`, `DELETE /api/scans/:id`, `GET /api/dashboard/stats`, and `GET /api/threat-intelligence` mirror owner-isolated Firestore queries via the caller's Firebase ID token for API parity and Supertest E2E coverage (`tests/apiAuthE2E.test.ts`), while the React SPA primarily reads/writes directly through `firestoreService.ts`.
4. **Multi-Layer Detection Engine (`server/src/ai/`, `server/src/security/`)**:
   - **Rule Engine (`ruleDetector.ts`)**: Multilingual deterministic pattern matching (`en`, `hi`, `ta`) for urgency, digital-arrest intimidation, OTP/PIN/CVV requests, reverse-UPI QR tricks, fake job fees, brand impersonation, and dangerous email attachments (`.apk`, `.exe`, etc.).
   - **Active ML Classifier (`mlClassifier.ts`)**: In-memory TypeScript Multinomial Naive Bayes (`alpha = 0.2`) using Unicode `\p{L}\p{M}\p{N}` unigrams, word bigrams, 4-char Indic prefix stems, and domain tokens trained at boot on `ml/datasets/scam_dataset.json` (312 EN/HI/TA samples with grouped source/category evaluation in `ml/evaluation/evaluate.ts`). *Note: `ml/training/train_scam_classifier.py` is preserved solely as an offline experimental Python `scikit-learn` reference and is not executed at runtime.*
   - **SSRF-Safe URL Inspector (`urlInspector.ts`)**: Rejects non-HTTP(S) schemes, embedded credentials, custom ports, and private/loopback/metadata IPv4/IPv6 ranges before outbound requests, pinning pre-resolved public IPs into Node HTTP/HTTPS sockets across initial lookup and up to 4 redirect hops.
   - **External Reputation Service (`urlReputationService.ts`)**: Queries Google Safe Browsing API v4 and VirusTotal API v3 when server-side keys are configured; transparently reports `not configured` / `unavailable` otherwise (never presented as confirmation of domain legitimacy).
   - **Gemini Semantic & Vision OCR Layer (`geminiAnalyzer.ts`)**: Reads `GEMINI_MODEL` (default `gemini-4-hydrogen`), escapes nested delimiter tags, wraps untrusted payloads inside per-request cryptographic nonce delimiters (`<UNTRUSTED_DATA_${nonce}>...</UNTRUSTED_DATA_${nonce}>`), validates structured JSON via `GeminiSemanticOutputSchema`, and verifies quoted `indicators[].evidence` verbatim against the source input (`verifyEvidenceAgainstSource()` in `riskEngine.ts`).

## 2. Calibrated Risk Scoring & Numeric Attribution
- **Text / Email / Screenshot (without embedded URL)**:
  `riskScore = 0.35 * ruleScore + 0.25 * (mlProbability * 100) + 0.40 * aiSemanticScore`
- **Text / Email / Screenshot (with embedded URL)**:
  `riskScore = 0.32 * ruleScore + 0.23 * (mlProbability * 100) + 0.33 * aiSemanticScore + 0.12 * embeddedUrlScore`
- **URL Scan**:
  `riskScore = 0.45 * urlStructure + 0.35 * aiSemanticScore + 0.20 * (mlProbability * 100)` (or `0.35 / 0.30 / 0.25 / 0.10` when external reputation returns a verdict, with a minimum floor of `82` when externally flagged malicious and `60` when critical rules + multi-signal alerts fire).
- **Per-Layer & Per-Indicator Attribution (`riskEngine.ts`)**:
  Computes `signalBreakdown.layerContributions` (including `safetyFloorBoost` when deterministic escalation floors apply), distributes layer points proportionally across supporting `indicators[].contributionPoints`, and emits `verificationSummary` (`checked` and `couldNotVerify`) for transparent UI reporting.

### Risk Thresholds
- `0–24`: Low Risk (never presented as an official guarantee of legitimacy)
- `25–49`: Medium Risk
- `50–74`: High Risk
- `75–100`: Critical Risk

## 3. API Endpoints
- `GET /api/health` — Returns service availability matrix, active `geminiModel`, and `demoMode` flag
- `GET /api/ml-evaluation` — Returns grouped-split evaluation telemetry on `ml/datasets/scam_dataset.json`
- `GET /api/diagnostics/tests` — Serves latest `docs/test-results.json` test suite metrics
- `POST /api/scan/message` (Auth required)
- `POST /api/scan/url` (Auth required)
- `POST /api/scan/email` (Auth required)
- `POST /api/scan/screenshot` (Auth required, multipart PNG/JPEG <= 5 MB, magic-byte validated)
- `POST /api/assistant/chat` (Auth required)
- `GET /api/scans`, `GET /api/scans/:id`, `DELETE /api/scans/:id` (Auth required, REST parity)
- `GET /api/dashboard/stats`, `GET /api/threat-intelligence` (Auth required, REST parity)
- `GET /api/feedback`, `POST /api/feedback` (Auth required, UID-isolated false-positive/negative reports)
