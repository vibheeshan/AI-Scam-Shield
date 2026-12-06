export type SupportedLanguage = 'en' | 'hi' | 'ta';
export type RegionCode = 'IN' | 'US' | 'UK' | 'EU' | 'GLOBAL';
export type ScanInputType =
  | 'message'
  | 'url'
  | 'email'
  | 'screenshot'
  | 'qr'
  | 'document'
  | 'transcript';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type EvidenceStrength = 'weak' | 'moderate' | 'strong';
export type IndicatorSeverity = 'low' | 'medium' | 'high' | 'critical';
export type SignalSourceLayer = 'rule' | 'ml' | 'url_reputation' | 'ai_semantic' | 'ocr';

export interface ScamIndicator {
  name: string;
  severity: IndicatorSeverity;
  evidence: string;
  explanation: string;
  sourceLayer: SignalSourceLayer;
  contributionPoints?: number;
}

export interface ExternalCheckResult {
  provider: string;
  status: 'clean' | 'flagged' | 'unavailable' | 'error';
  detail: string;
  checkedAt?: string;
}

export interface ExplainableBreakdown {
  whatDetected: string;
  whySuspicious: string;
  concerningParts: string;
  potentialRisk: string;
  nextSteps: string;
}

export interface PatternFamilyMatch {
  id: string;
  name: string;
  confidence: number;
  matchedSignals: string[];
  explanation: string;
}

export interface BrandImpersonationFinding {
  claimedBrand: string;
  officialDomains: string[];
  observedDomain: string | null;
  status: 'mismatch' | 'lookalike' | 'official_match' | 'uncorroborated_mention';
  explanation: string;
}

export interface QrDecodedDetails {
  decodedPayload: string;
  payloadType: 'url' | 'upi' | 'tel' | 'sms' | 'wifi' | 'text';
  upiDetails?: {
    payeeAddress: string | null;
    payeeName: string | null;
    amount: string | null;
    note: string | null;
  };
  neverOpenedNotice: string;
}

export interface DocumentForensicsDetails {
  fileName: string;
  mimeType: string;
  extractionMethod: 'pdf_text_stream' | 'gemini_multimodal_ocr' | 'utf8_text';
  extractedLength: number;
  anomalies: string[];
}

export interface SignalBreakdown {
  ruleScore: number;
  mlProbability: number;
  urlReputationScore: number | null;
  aiSemanticScore: number;
  weightsUsed: Record<string, number>;
  layerContributions?: Record<string, number>;
  topMlTokens: Array<{ token: string; weight: number }>;
  verifiedAiIndicatorsCount?: number;
  rejectedAiIndicatorsCount?: number;
  matchedPatternFamilies?: PatternFamilyMatch[];
  brandImpersonations?: BrandImpersonationFinding[];
}

export interface UrlInspectionDetails {
  submittedUrl: string;
  normalizedUrl: string;
  hostname: string;
  isHttps: boolean;
  statusCode: number | null;
  redirectChain: string[];
  finalUrl: string;
  lookalikeTarget: string | null;
  resolvedIps: string[];
  inspectionError: string | null;
}

export interface VerificationSummary {
  checked: string[];
  couldNotVerify: string[];
}

export interface ScamAnalysisResponse {
  riskScore: number;
  riskLevel: RiskLevel;
  confidence: number;
  evidenceStrength: EvidenceStrength;
  inputType: ScanInputType;
  scamCategory: string;
  summary: string;
  indicators: ScamIndicator[];
  recommendedActions: string[];
  explainableBreakdown: ExplainableBreakdown;
  signalBreakdown: SignalBreakdown;
  verificationSummary?: VerificationSummary;
  externalChecks: {
    performed: boolean;
    results: ExternalCheckResult[];
  };
  language: SupportedLanguage;
  extractedText?: string;
  urlInspection?: UrlInspectionDetails;
  qrDetails?: QrDecodedDetails;
  documentDetails?: DocumentForensicsDetails;
  sanitizedPreview: string;
  sanitizedHash: string;
  disclaimer: string;
}

export interface PersistedScanRecord {
  id: string;
  userId: string;
  inputType: ScanInputType;
  scamCategory: string;
  inputPreview: string;
  sanitizedHash: string;
  riskScore: number;
  riskLevel: RiskLevel;
  confidence: number;
  evidenceStrength: EvidenceStrength;
  summary: string;
  explanationWhat: string;
  explanationWhy: string;
  explanationConcern: string;
  explanationRisk: string;
  explanationNext: string;
  language: SupportedLanguage;
  indicatorsCount: number;
  recommendationsCount: number;
  externalChecksPerformed: boolean;
  externalStatus: string;
  status: 'active' | 'archived';
  createdAt: string;
  updatedAt: string;
  indicators?: Array<ScamIndicator & { id: string; scanId: string }>;
  recommendations?: Array<{
    id: string;
    scanId: string;
    actionText: string;
    priority: number;
    completed: boolean;
  }>;
}

export interface UserSettingsData {
  userId: string;
  preferredLanguage: SupportedLanguage;
  region: RegionCode;
  dataRetentionDays: number;
  autoRedactSensitive: boolean;
  externalReputationEnabled: boolean;
  updatedAt?: string;
}

export type ServiceAvailability = 'operational' | 'disabled' | 'unavailable';

export interface ServiceHealthStatus {
  name: string;
  category: 'core' | 'ai' | 'ml' | 'external' | 'database';
  status: ServiceAvailability;
  detail: string;
  checkedAt: string;
  latencyMs?: number;
  lastSuccessfulCheck?: string | null;
  verificationMethod?: string;
}

export interface HealthMonitorResponse {
  status: 'ok';
  timestamp: string;
  demoMode?: boolean;
  geminiModel?: string;
  integrations: {
    geminiConfigured: boolean;
    safeBrowsingConfigured: boolean;
    virusTotalConfigured: boolean;
  };
  services: ServiceHealthStatus[];
}

export interface TestSuiteFileSummary {
  file: string;
  status: 'passed' | 'failed';
  passed: number;
  failed: number;
  skipped: number;
  durationMs: number;
}

export interface TestCoverageDashboardResponse {
  available: boolean;
  generatedAt: string | null;
  totalSuites: number;
  totalTests: number;
  passedTests: number;
  failedTests: number;
  skippedTests: number;
  suites: TestSuiteFileSummary[];
  notes: string[];
}

export type FeedbackVerdict = 'false_positive' | 'false_negative' | 'category_mismatch';

export interface DetectionFeedbackRecord {
  id: string;
  userId: string;
  scanHash: string;
  inputType: ScanInputType;
  reportedRiskLevel: RiskLevel;
  expectedVerdict: FeedbackVerdict;
  notes: string;
  samplePreview?: string;
  createdAt: string;
}

export type SecurityAuditEventType =
  | 'auth_failure'
  | 'developer_access_denied'
  | 'developer_access_granted'
  | 'ssrf_blocked'
  | 'scan_failure'
  | 'rate_limit_blocked'
  | 'feedback_submitted'
  | 'health_probe';

export type SecurityAuditSeverity = 'info' | 'warning' | 'critical';

export interface SecurityAuditEvent {
  id: string;
  timestamp: string;
  eventType: SecurityAuditEventType;
  severity: SecurityAuditSeverity;
  route: string;
  statusCode: number;
  actorSummary: string;
  detail: string;
}

export interface AuthSessionResponse {
  uid: string;
  email: string | null;
  isDeveloper: boolean;
  role: 'developer' | 'user';
}

export interface SafetyChecklistState {
  userId: string;
  completedItemIds: string[];
  alertCategories: string[];
  highRiskAlertsEnabled: boolean;
  updatedAt?: string;
}

export type FamilyMemberRole = 'senior' | 'teen' | 'parent' | 'dependent';

export interface FamilySafetyProfileRecord {
  id: string;
  userId: string;
  memberAlias: string;
  roleLabel: FamilyMemberRole;
  consentConfirmed: boolean;
  completedModulesCount: number;
  notes?: string;
  createdAt: string;
  updatedAt: string;
}


