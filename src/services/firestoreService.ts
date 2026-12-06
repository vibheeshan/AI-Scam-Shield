import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  writeBatch,
} from 'firebase/firestore';
import { db, handleFirestoreError, OperationType } from '../lib/firebase';
import type {
  FamilyMemberRole,
  FamilySafetyProfileRecord,
  IndicatorSeverity,
  PersistedScanRecord,
  RegionCode,
  SafetyChecklistState,
  ScamAnalysisResponse,
  SupportedLanguage,
  UserSettingsData,
} from '../types/scam';

export function getRecommendationDocId(index: number): string {
  return `rec_step_${index + 1}`;
}

export interface AggregatedWarningIndicator {
  name: string;
  count: number;
  severity: IndicatorSeverity;
  sourceLayer: string;
}

function clampStr(value: string | undefined | null, max: number, fallback = ''): string {
  const clean = (value ?? fallback).trim();
  if (!clean) return fallback.slice(0, max);
  return clean.length > max ? `${clean.slice(0, max - 3)}...` : clean;
}

function makeId(prefix: string): string {
  const rand = crypto.randomUUID().replace(/-/g, '').slice(0, 16);
  return `${prefix}_${Date.now()}_${rand}`;
}

export async function ensureUserDocuments(params: {
  uid: string;
  displayName: string;
  email: string;
  photoURL?: string | null;
}): Promise<UserSettingsData> {
  const userPath = `users/${params.uid}`;
  const settingsPath = `user_settings/${params.uid}`;

  try {
    const userRef = doc(db, 'users', params.uid);
    const userSnap = await getDoc(userRef);

    if (!userSnap.exists()) {
      await setDoc(userRef, {
        uid: params.uid,
        displayName: clampStr(params.displayName, 120, 'Security Analyst'),
        email: clampStr(params.email, 254, 'user@example.com'),
        ...(params.photoURL ? { photoURL: clampStr(params.photoURL, 1024) } : {}),
        region: 'IN',
        preferredLanguage: 'en',
        retentionDays: 90,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }

    const settingsRef = doc(db, 'user_settings', params.uid);
    const settingsSnap = await getDoc(settingsRef);

    if (!settingsSnap.exists()) {
      const defaults: UserSettingsData = {
        userId: params.uid,
        preferredLanguage: 'en',
        region: 'IN',
        dataRetentionDays: 90,
        autoRedactSensitive: true,
        externalReputationEnabled: true,
      };
      await setDoc(settingsRef, {
        ...defaults,
        updatedAt: serverTimestamp(),
      });
      return defaults;
    }

    const data = settingsSnap.data();
    return {
      userId: params.uid,
      preferredLanguage: (data.preferredLanguage as SupportedLanguage) || 'en',
      region: (data.region as RegionCode) || 'IN',
      dataRetentionDays: Number(data.dataRetentionDays) || 90,
      autoRedactSensitive: Boolean(data.autoRedactSensitive ?? true),
      externalReputationEnabled: Boolean(data.externalReputationEnabled ?? true),
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, `${userPath} / ${settingsPath}`);
  }
}

export async function saveUserSettings(
  uid: string,
  settings: Omit<UserSettingsData, 'userId' | 'updatedAt'>
): Promise<void> {
  const path = `user_settings/${uid}`;
  try {
    await updateDoc(doc(db, 'user_settings', uid), {
      preferredLanguage: settings.preferredLanguage,
      region: settings.region,
      dataRetentionDays: Math.min(365, Math.max(7, Math.round(settings.dataRetentionDays))),
      autoRedactSensitive: settings.autoRedactSensitive,
      externalReputationEnabled: settings.externalReputationEnabled,
      updatedAt: serverTimestamp(),
    });
    await updateDoc(doc(db, 'users', uid), {
      preferredLanguage: settings.preferredLanguage,
      region: settings.region,
      retentionDays: Math.min(365, Math.max(7, Math.round(settings.dataRetentionDays))),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function saveScanToFirestore(
  uid: string,
  analysis: ScamAnalysisResponse
): Promise<string> {
  if (uid === 'demo_evaluator') {
    const scanId = makeId('demo_scan');
    const nowIso = new Date().toISOString();
    const record: PersistedScanRecord = {
      id: scanId,
      userId: uid,
      inputType: analysis.inputType,
      scamCategory: clampStr(analysis.scamCategory, 80, 'General Assessment'),
      inputPreview: clampStr(analysis.sanitizedPreview, 500, 'Submitted content'),
      sanitizedHash: clampStr(analysis.sanitizedHash, 128, '0'.repeat(64)),
      riskScore: Math.min(100, Math.max(0, Number(analysis.riskScore))),
      riskLevel: analysis.riskLevel,
      confidence: Math.min(1, Math.max(0, Number(analysis.confidence))),
      evidenceStrength: analysis.evidenceStrength,
      summary: clampStr(analysis.summary, 1000, 'Analysis completed.'),
      explanationWhat: clampStr(analysis.explainableBreakdown.whatDetected, 1200),
      explanationWhy: clampStr(analysis.explainableBreakdown.whySuspicious, 1200),
      explanationConcern: clampStr(analysis.explainableBreakdown.concerningParts, 1200),
      explanationRisk: clampStr(analysis.explainableBreakdown.potentialRisk, 1200),
      explanationNext: clampStr(analysis.explainableBreakdown.nextSteps, 1200),
      language: analysis.language,
      indicatorsCount: analysis.indicators.length,
      recommendationsCount: analysis.recommendedActions.length,
      externalChecksPerformed: analysis.externalChecks.performed,
      externalStatus: analysis.externalChecks.results.map((r) => `${r.provider}: ${r.status}`).join('; ') || 'Not performed',
      status: 'active',
      createdAt: nowIso,
      updatedAt: nowIso,
      indicators: analysis.indicators.map((ind, idx) => ({
        ...ind,
        id: `demo_ind_${idx + 1}`,
        scanId,
      })),
      recommendations: analysis.recommendedActions.map((actionText, idx) => ({
        id: getRecommendationDocId(idx),
        scanId,
        actionText,
        priority: idx + 1,
        completed: false,
      })),
    };
    writeDemoScans([record, ...readDemoScans()]);
    return scanId;
  }
  const scanId = makeId('scan');
  const path = `scans/${scanId}`;

  try {
    const batch = writeBatch(db);
    const scanRef = doc(db, 'scans', scanId);

    const externalStatusText =
      analysis.externalChecks.results.length > 0
        ? analysis.externalChecks.results.map((r) => `${r.provider}: ${r.status}`).join('; ')
        : 'Not performed';

    const cappedIndicators = analysis.indicators.slice(0, 12);
    const cappedRecs = analysis.recommendedActions.slice(0, 10);

    batch.set(scanRef, {
      userId: uid,
      inputType: analysis.inputType,
      scamCategory: clampStr(analysis.scamCategory, 80, 'General Assessment'),
      inputPreview: clampStr(analysis.sanitizedPreview, 500, 'Submitted content'),
      sanitizedHash: clampStr(analysis.sanitizedHash, 128, '0'.repeat(64)),
      riskScore: Math.min(100, Math.max(0, Number(analysis.riskScore))),
      riskLevel: analysis.riskLevel,
      confidence: Math.min(1, Math.max(0, Number(analysis.confidence))),
      evidenceStrength: analysis.evidenceStrength,
      summary: clampStr(analysis.summary, 1000, 'Analysis completed.'),
      explanationWhat: clampStr(analysis.explainableBreakdown.whatDetected, 1200, 'Analyzed submitted content.'),
      explanationWhy: clampStr(analysis.explainableBreakdown.whySuspicious, 1200, 'Evaluated patterns and semantics.'),
      explanationConcern: clampStr(analysis.explainableBreakdown.concerningParts, 1200, 'Reviewed key phrases.'),
      explanationRisk: clampStr(analysis.explainableBreakdown.potentialRisk, 1200, 'Potential fraud impact assessed.'),
      explanationNext: clampStr(analysis.explainableBreakdown.nextSteps, 1200, 'Verify through official channels.'),
      language: analysis.language,
      indicatorsCount: cappedIndicators.length,
      recommendationsCount: cappedRecs.length,
      externalChecksPerformed: analysis.externalChecks.performed,
      externalStatus: clampStr(externalStatusText, 160, 'Unavailable'),
      status: 'active',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    cappedIndicators.forEach((ind, idx) => {
      const indId = `ind_${idx + 1}_${makeId('i').slice(-8)}`;
      const indRef = doc(db, 'scans', scanId, 'indicators', indId);
      batch.set(indRef, {
        scanId,
        userId: uid,
        name: clampStr(ind.name, 120, 'Suspicious Signal'),
        severity: ind.severity,
        evidence: clampStr(ind.evidence, 400, 'Pattern matched'),
        explanation: clampStr(ind.explanation, 600, 'Flagged by analysis layer.'),
        sourceLayer: ind.sourceLayer,
        createdAt: serverTimestamp(),
      });
    });

    cappedRecs.forEach((recText, idx) => {
      const recId = getRecommendationDocId(idx);
      const recRef = doc(db, 'scans', scanId, 'recommendations', recId);
      batch.set(recRef, {
        scanId,
        userId: uid,
        actionText: clampStr(recText, 500, 'Verify independently.'),
        priority: idx + 1,
        completed: false,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    });

    await batch.commit();
    return scanId;
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

const DEMO_FAMILY_KEY = 'scam_shield_demo_family_v1';

export async function listFamilyProfiles(uid: string): Promise<FamilySafetyProfileRecord[]> {
  if (uid === 'demo_evaluator') {
    try {
      const raw = localStorage.getItem(DEMO_FAMILY_KEY);
      return raw ? (JSON.parse(raw) as FamilySafetyProfileRecord[]) : [];
    } catch {
      return [];
    }
  }
  const path = 'family_safety_profiles';
  try {
    const q = query(collection(db, 'family_safety_profiles'), where('userId', '==', uid), limit(25));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        const createdAt = data.createdAt?.toDate ? data.createdAt.toDate().toISOString() : new Date().toISOString();
        const updatedAt = data.updatedAt?.toDate ? data.updatedAt.toDate().toISOString() : createdAt;
        return {
          id: d.id,
          userId: String(data.userId),
          memberAlias: String(data.memberAlias),
          roleLabel: data.roleLabel as FamilyMemberRole,
          consentConfirmed: Boolean(data.consentConfirmed),
          completedModulesCount: Number(data.completedModulesCount) || 0,
          ...(data.notes ? { notes: String(data.notes) } : {}),
          createdAt,
          updatedAt,
        };
      })
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function saveFamilyProfile(
  uid: string,
  input: {
    id?: string;
    memberAlias: string;
    roleLabel: FamilyMemberRole;
    consentConfirmed: boolean;
    completedModulesCount: number;
    notes?: string;
  }
): Promise<FamilySafetyProfileRecord> {
  if (!input.consentConfirmed) {
    throw new Error('Explicit consent confirmation is required before storing a family safety profile.');
  }
  const cleanAlias = clampStr(input.memberAlias, 80, 'Family Member');
  const cleanCount = Math.min(50, Math.max(0, Math.round(input.completedModulesCount || 0)));
  const cleanNotes = input.notes?.trim() ? clampStr(input.notes, 300) : undefined;
  const nowIso = new Date().toISOString();

  if (uid === 'demo_evaluator') {
    const existing = await listFamilyProfiles(uid);
    const id = input.id || makeId('demo_fam');
    const prev = existing.find((p) => p.id === id);
    const record: FamilySafetyProfileRecord = {
      id,
      userId: uid,
      memberAlias: cleanAlias,
      roleLabel: input.roleLabel,
      consentConfirmed: true,
      completedModulesCount: cleanCount,
      ...(cleanNotes ? { notes: cleanNotes } : {}),
      createdAt: prev?.createdAt || nowIso,
      updatedAt: nowIso,
    };
    const next = [record, ...existing.filter((p) => p.id !== id)].slice(0, 25);
    try {
      localStorage.setItem(DEMO_FAMILY_KEY, JSON.stringify(next));
    } catch {
      // Ignore
    }
    return record;
  }

  const profileId = input.id || makeId('fam');
  const path = `family_safety_profiles/${profileId}`;
  try {
    const ref = doc(db, 'family_safety_profiles', profileId);
    if (!input.id) {
      await setDoc(ref, {
        userId: uid,
        memberAlias: cleanAlias,
        roleLabel: input.roleLabel,
        consentConfirmed: true,
        completedModulesCount: cleanCount,
        ...(cleanNotes ? { notes: cleanNotes } : {}),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(ref, {
        memberAlias: cleanAlias,
        roleLabel: input.roleLabel,
        consentConfirmed: true,
        completedModulesCount: cleanCount,
        ...(cleanNotes !== undefined ? { notes: cleanNotes } : {}),
        updatedAt: serverTimestamp(),
      });
    }
    return {
      id: profileId,
      userId: uid,
      memberAlias: cleanAlias,
      roleLabel: input.roleLabel,
      consentConfirmed: true,
      completedModulesCount: cleanCount,
      ...(cleanNotes ? { notes: cleanNotes } : {}),
      createdAt: nowIso,
      updatedAt: nowIso,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function deleteFamilyProfile(uid: string, profileId: string): Promise<void> {
  if (uid === 'demo_evaluator') {
    const existing = await listFamilyProfiles(uid);
    try {
      localStorage.setItem(DEMO_FAMILY_KEY, JSON.stringify(existing.filter((p) => p.id !== profileId)));
    } catch {
      // Ignore
    }
    return;
  }
  const path = `family_safety_profiles/${profileId}`;
  try {
    await deleteDoc(doc(db, 'family_safety_profiles', profileId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function listUserScansFromFirestore(uid: string): Promise<PersistedScanRecord[]> {
  if (uid === 'demo_evaluator') {
    return readDemoScans().sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }
  const path = 'scans';
  try {
    const q = query(collection(db, 'scans'), where('userId', '==', uid), limit(100));
    const snap = await getDocs(q);
    const items: PersistedScanRecord[] = snap.docs.map((d) => {
      const data = d.data();
      const createdAt = data.createdAt?.toDate ? data.createdAt.toDate().toISOString() : new Date().toISOString();
      const updatedAt = data.updatedAt?.toDate ? data.updatedAt.toDate().toISOString() : createdAt;
      return {
        id: d.id,
        userId: String(data.userId),
        inputType: data.inputType,
        scamCategory: String(data.scamCategory),
        inputPreview: String(data.inputPreview),
        sanitizedHash: String(data.sanitizedHash),
        riskScore: Number(data.riskScore),
        riskLevel: data.riskLevel,
        confidence: Number(data.confidence),
        evidenceStrength: data.evidenceStrength,
        summary: String(data.summary),
        explanationWhat: String(data.explanationWhat),
        explanationWhy: String(data.explanationWhy),
        explanationConcern: String(data.explanationConcern),
        explanationRisk: String(data.explanationRisk),
        explanationNext: String(data.explanationNext),
        language: data.language,
        indicatorsCount: Number(data.indicatorsCount),
        recommendationsCount: Number(data.recommendationsCount),
        externalChecksPerformed: Boolean(data.externalChecksPerformed),
        externalStatus: String(data.externalStatus),
        status: data.status,
        createdAt,
        updatedAt,
      };
    });
    return items.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function getScanDetailsFromFirestore(scanId: string): Promise<PersistedScanRecord | null> {
  if (scanId.startsWith('demo_scan_')) {
    return readDemoScans().find((s) => s.id === scanId) ?? null;
  }
  const path = `scans/${scanId}`;
  try {
    const snap = await getDoc(doc(db, 'scans', scanId));
    if (!snap.exists()) return null;
    const data = snap.data();

    const [indSnap, recSnap] = await Promise.all([
      getDocs(query(collection(db, 'scans', scanId, 'indicators'), where('userId', '==', data.userId), limit(50))),
      getDocs(query(collection(db, 'scans', scanId, 'recommendations'), where('userId', '==', data.userId), limit(50))),
    ]);

    const indicators = indSnap.docs.map((d) => ({
      id: d.id,
      scanId,
      name: String(d.data().name),
      severity: d.data().severity,
      evidence: String(d.data().evidence),
      explanation: String(d.data().explanation),
      sourceLayer: d.data().sourceLayer,
    }));

    const recommendations = recSnap.docs
      .map((d) => ({
        id: d.id,
        scanId,
        actionText: String(d.data().actionText),
        priority: Number(d.data().priority),
        completed: Boolean(d.data().completed),
      }))
      .sort((a, b) => a.priority - b.priority);

    const createdAt = data.createdAt?.toDate ? data.createdAt.toDate().toISOString() : new Date().toISOString();
    const updatedAt = data.updatedAt?.toDate ? data.updatedAt.toDate().toISOString() : createdAt;

    return {
      id: snap.id,
      userId: String(data.userId),
      inputType: data.inputType,
      scamCategory: String(data.scamCategory),
      inputPreview: String(data.inputPreview),
      sanitizedHash: String(data.sanitizedHash),
      riskScore: Number(data.riskScore),
      riskLevel: data.riskLevel,
      confidence: Number(data.confidence),
      evidenceStrength: data.evidenceStrength,
      summary: String(data.summary),
      explanationWhat: String(data.explanationWhat),
      explanationWhy: String(data.explanationWhy),
      explanationConcern: String(data.explanationConcern),
      explanationRisk: String(data.explanationRisk),
      explanationNext: String(data.explanationNext),
      language: data.language,
      indicatorsCount: Number(data.indicatorsCount),
      recommendationsCount: Number(data.recommendationsCount),
      externalChecksPerformed: Boolean(data.externalChecksPerformed),
      externalStatus: String(data.externalStatus),
      status: data.status,
      createdAt,
      updatedAt,
      indicators,
      recommendations,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }
}

export async function toggleRecommendationCompleted(
  scanId: string,
  recommendationId: string,
  completed: boolean
): Promise<void> {
  if (scanId.startsWith('demo_scan_')) {
    const next = readDemoScans().map((scan) => {
      if (scan.id !== scanId) return scan;
      return {
        ...scan,
        recommendations: (scan.recommendations || []).map((rec) =>
          rec.id === recommendationId ? { ...rec, completed } : rec
        ),
      };
    });
    writeDemoScans(next);
    return;
  }
  const path = `scans/${scanId}/recommendations/${recommendationId}`;
  try {
    await updateDoc(doc(db, 'scans', scanId, 'recommendations', recommendationId), {
      completed,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteScanFromFirestore(uid: string, scanId: string): Promise<void> {
  if (uid === 'demo_evaluator') {
    writeDemoScans(readDemoScans().filter((s) => s.id !== scanId));
    return;
  }
  const path = `scans/${scanId}`;
  try {
    const [indSnap, recSnap] = await Promise.all([
      getDocs(query(collection(db, 'scans', scanId, 'indicators'), where('userId', '==', uid), limit(50))),
      getDocs(query(collection(db, 'scans', scanId, 'recommendations'), where('userId', '==', uid), limit(50))),
    ]);

    const batch = writeBatch(db);
    indSnap.docs.forEach((d) => batch.delete(d.ref));
    recSnap.docs.forEach((d) => batch.delete(d.ref));
    batch.delete(doc(db, 'scans', scanId));
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function createOrLoadChatSession(
  uid: string,
  language: SupportedLanguage
): Promise<{ sessionId: string; messages: Array<{ id: string; role: 'user' | 'assistant'; content: string }> }> {
  if (uid === 'demo_evaluator') {
    const sessions = readDemoChatSessions();
    if (sessions.length > 0) {
      const latest = sessions[0];
      return {
        sessionId: latest.sessionId,
        messages: latest.messages.map(({ id, role, content }) => ({ id, role, content })),
      };
    }
    const created: DemoChatSession = {
      sessionId: makeId('demo_chat'),
      language,
      updatedAt: new Date().toISOString(),
      messages: [],
    };
    writeDemoChatSessions([created]);
    return { sessionId: created.sessionId, messages: [] };
  }
  const path = 'chat_sessions';
  try {
    const q = query(
      collection(db, 'chat_sessions'),
      where('userId', '==', uid),
      orderBy('updatedAt', 'desc'),
      limit(1)
    );
    const snap = await getDocs(q);
    if (!snap.empty) {
      const sessionDoc = snap.docs[0];
      const msgSnap = await getDocs(
        query(
          collection(db, 'chat_sessions', sessionDoc.id, 'messages'),
          where('userId', '==', uid),
          limit(50)
        )
      );
      const messages = msgSnap.docs
        .map((m) => ({
          id: m.id,
          role: m.data().role as 'user' | 'assistant',
          content: String(m.data().content),
          ts: m.data().createdAt?.toMillis ? m.data().createdAt.toMillis() : 0,
        }))
        .sort((a, b) => a.ts - b.ts)
        .map(({ id, role, content }) => ({ id, role, content }));
      return { sessionId: sessionDoc.id, messages };
    }

    const sessionId = makeId('chat');
    await setDoc(doc(db, 'chat_sessions', sessionId), {
      userId: uid,
      title: 'Safety Consultation',
      language,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    return { sessionId, messages: [] };
  } catch {
    // Fallback query without orderBy index if composite index isn't built yet
    try {
      const fallbackQ = query(collection(db, 'chat_sessions'), where('userId', '==', uid), limit(5));
      const snap = await getDocs(fallbackQ);
      if (!snap.empty) {
        const sessionDoc = snap.docs[0];
        const msgSnap = await getDocs(
          query(collection(db, 'chat_sessions', sessionDoc.id, 'messages'), where('userId', '==', uid), limit(50))
        );
        const messages = msgSnap.docs
          .map((m) => ({
            id: m.id,
            role: m.data().role as 'user' | 'assistant',
            content: String(m.data().content),
            ts: m.data().createdAt?.toMillis ? m.data().createdAt.toMillis() : 0,
          }))
          .sort((a, b) => a.ts - b.ts)
          .map(({ id, role, content }) => ({ id, role, content }));
        return { sessionId: sessionDoc.id, messages };
      }
      const sessionId = makeId('chat');
      await setDoc(doc(db, 'chat_sessions', sessionId), {
        userId: uid,
        title: 'Safety Consultation',
        language,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      return { sessionId, messages: [] };
    } catch (innerErr) {
      handleFirestoreError(innerErr, OperationType.WRITE, path);
    }
  }
}

export async function appendChatMessages(
  uid: string,
  sessionId: string,
  userText: string,
  assistantText: string,
  language: SupportedLanguage
): Promise<void> {
  if (uid === 'demo_evaluator') {
    const sessions = readDemoChatSessions();
    const existing = sessions.find((s) => s.sessionId === sessionId) ?? {
      sessionId,
      language,
      updatedAt: new Date().toISOString(),
      messages: [],
    };
    const nextMessages: DemoChatSession['messages'] = [
      ...existing.messages,
      { id: makeId('msg_u'), role: 'user' as const, content: clampStr(userText, 6000, 'Question') },
      { id: makeId('msg_a'), role: 'assistant' as const, content: clampStr(assistantText, 6000, 'Guidance provided.') },
    ].slice(-50);
    const updated: DemoChatSession = {
      ...existing,
      language,
      updatedAt: new Date().toISOString(),
      messages: nextMessages,
    };
    writeDemoChatSessions([updated, ...sessions.filter((s) => s.sessionId !== sessionId)]);
    return;
  }
  const path = `chat_sessions/${sessionId}/messages`;
  try {
    const batch = writeBatch(db);
    const uId = makeId('msg_u');
    const aId = makeId('msg_a');
    batch.set(doc(db, 'chat_sessions', sessionId, 'messages', uId), {
      sessionId,
      userId: uid,
      role: 'user',
      content: clampStr(userText, 6000, 'Question'),
      createdAt: serverTimestamp(),
    });
    batch.set(doc(db, 'chat_sessions', sessionId, 'messages', aId), {
      sessionId,
      userId: uid,
      role: 'assistant',
      content: clampStr(assistantText, 6000, 'Guidance provided.'),
      createdAt: serverTimestamp(),
    });
    batch.update(doc(db, 'chat_sessions', sessionId), {
      language,
      updatedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function startNewChatSession(
  uid: string,
  language: SupportedLanguage
): Promise<string> {
  if (uid === 'demo_evaluator') {
    const sessionId = makeId('demo_chat');
    const sessions = readDemoChatSessions();
    writeDemoChatSessions([
      {
        sessionId,
        language,
        updatedAt: new Date().toISOString(),
        messages: [],
      },
      ...sessions,
    ]);
    return sessionId;
  }
  const sessionId = makeId('chat');
  const path = `chat_sessions/${sessionId}`;
  try {
    await setDoc(doc(db, 'chat_sessions', sessionId), {
      userId: uid,
      title: `Safety Consultation (${new Date().toLocaleDateString()})`,
      language,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    return sessionId;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function fetchCommonIndicatorsForScans(
  uid: string,
  scans: PersistedScanRecord[]
): Promise<AggregatedWarningIndicator[]> {
  if (!scans.length) return [];
  const severityRank: Record<IndicatorSeverity, number> = {
    low: 1,
    medium: 2,
    high: 3,
    critical: 4,
  };
  const targetScans = scans.filter((s) => s.indicatorsCount > 0).slice(0, 20);
  if (!targetScans.length) return [];

  const counts = new Map<string, AggregatedWarningIndicator>();

  if (uid === 'demo_evaluator') {
    const storedById = new Map(readDemoScans().map((s) => [s.id, s]));
    for (const scan of targetScans) {
      const inds = scan.indicators ?? storedById.get(scan.id)?.indicators ?? [];
      for (const ind of inds.slice(0, 15)) {
        const name = String(ind.name || 'Suspicious Signal').trim();
        const severity = (ind.severity as IndicatorSeverity) || 'medium';
        const sourceLayer = String(ind.sourceLayer || 'rule');
        const existing = counts.get(name);
        if (existing) {
          existing.count += 1;
          if (severityRank[severity] > severityRank[existing.severity]) {
            existing.severity = severity;
          }
        } else {
          counts.set(name, { name, count: 1, severity, sourceLayer });
        }
      }
    }
    return Array.from(counts.values())
      .sort((a, b) => b.count - a.count || severityRank[b.severity] - severityRank[a.severity])
      .slice(0, 8);
  }

  const snaps = await Promise.all(
    targetScans.map((scan) =>
      getDocs(
        query(collection(db, 'scans', scan.id, 'indicators'), where('userId', '==', uid), limit(15))
      ).catch(() => null)
    )
  );

  for (const snap of snaps) {
    if (!snap) continue;
    for (const d of snap.docs) {
      const data = d.data();
      const name = String(data.name || 'Suspicious Signal').trim();
      const severity = (data.severity as IndicatorSeverity) || 'medium';
      const sourceLayer = String(data.sourceLayer || 'rule');
      const existing = counts.get(name);
      if (existing) {
        existing.count += 1;
        if (severityRank[severity] > severityRank[existing.severity]) {
          existing.severity = severity;
        }
      } else {
        counts.set(name, { name, count: 1, severity, sourceLayer });
      }
    }
  }

  return Array.from(counts.values())
    .sort((a, b) => b.count - a.count || severityRank[b.severity] - severityRank[a.severity])
    .slice(0, 8);
}

export async function clearAllUserScans(uid: string): Promise<number> {
  if (uid === 'demo_evaluator') {
    const existing = readDemoScans();
    writeDemoScans([]);
    return existing.length;
  }
  const scans = await listUserScansFromFirestore(uid);
  for (const s of scans) {
    await deleteScanFromFirestore(uid, s.id);
  }
  return scans.length;
}

/**
 * Deletes saved scans older than `retentionDays` during an active user session.
 * Note: Firestore runs without a server-side background TTL job, so retention runs at session start.
 */
export async function purgeExpiredScans(uid: string, retentionDays: number): Promise<number> {
  const clampedDays = Math.min(365, Math.max(7, Math.round(retentionDays || 90)));
  const cutoffMs = Date.now() - clampedDays * 24 * 60 * 60 * 1000;
  const scans = await listUserScansFromFirestore(uid);
  const expired = scans.filter((scan) => {
    const ts = Date.parse(scan.createdAt);
    return Number.isFinite(ts) && ts < cutoffMs;
  });

  for (const scan of expired) {
    await deleteScanFromFirestore(uid, scan.id);
  }
  return expired.length;
}

export async function deleteSingleDoc(col: string, id: string): Promise<void> {
  try {
    await deleteDoc(doc(db, col, id));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, `${col}/${id}`);
  }
}

const DEMO_SCANS_KEY = 'scam_shield_demo_scans_v1';
const DEMO_SETTINGS_KEY = 'scam_shield_demo_settings_v1';
const DEMO_CHAT_SESSIONS_KEY = 'scam_shield_demo_chats_v1';

interface DemoChatSession {
  sessionId: string;
  language: SupportedLanguage;
  updatedAt: string;
  messages: Array<{ id: string; role: 'user' | 'assistant'; content: string }>;
}

function readDemoChatSessions(): DemoChatSession[] {
  try {
    const raw = localStorage.getItem(DEMO_CHAT_SESSIONS_KEY);
    return raw ? (JSON.parse(raw) as DemoChatSession[]) : [];
  } catch {
    return [];
  }
}

function writeDemoChatSessions(sessions: DemoChatSession[]): void {
  try {
    localStorage.setItem(DEMO_CHAT_SESSIONS_KEY, JSON.stringify(sessions.slice(0, 10)));
  } catch {
    // Ignore storage quota errors in ephemeral demo sandbox
  }
}

export function readDemoScans(): PersistedScanRecord[] {
  try {
    const raw = localStorage.getItem(DEMO_SCANS_KEY);
    return raw ? (JSON.parse(raw) as PersistedScanRecord[]) : [];
  } catch {
    return [];
  }
}

export function writeDemoScans(scans: PersistedScanRecord[]): void {
  try {
    localStorage.setItem(DEMO_SCANS_KEY, JSON.stringify(scans.slice(0, 50)));
  } catch {
    // Ignore storage quota errors in ephemeral demo sandbox
  }
}

export function readDemoSettings(): UserSettingsData {
  try {
    const raw = localStorage.getItem(DEMO_SETTINGS_KEY);
    if (raw) return JSON.parse(raw) as UserSettingsData;
  } catch {
    // Ignore parse error
  }
  return {
    userId: 'demo_evaluator',
    preferredLanguage: 'en',
    region: 'IN',
    dataRetentionDays: 90,
    autoRedactSensitive: true,
    externalReputationEnabled: true,
  };
}

export function writeDemoSettings(settings: UserSettingsData): void {
  try {
    localStorage.setItem(DEMO_SETTINGS_KEY, JSON.stringify(settings));
  } catch {
    // Ignore
  }
}

const DEMO_CHECKLIST_KEY = 'scam_shield_demo_checklist_v1';

export async function readSafetyChecklist(uid: string): Promise<SafetyChecklistState> {
  const defaultState: SafetyChecklistState = {
    userId: uid,
    completedItemIds: [],
    alertCategories: ['UPI & Banking', 'KYC & Authority Impersonation', 'Fake Jobs & Loans'],
    highRiskAlertsEnabled: true,
  };

  if (uid === 'demo_evaluator') {
    try {
      const raw = localStorage.getItem(DEMO_CHECKLIST_KEY);
      if (raw) {
        return { ...defaultState, ...(JSON.parse(raw) as Partial<SafetyChecklistState>), userId: uid };
      }
    } catch {
      // Ignore
    }
    return defaultState;
  }

  const path = `safety_checklists/${uid}`;
  try {
    const snap = await getDoc(doc(db, 'safety_checklists', uid));
    if (!snap.exists()) return defaultState;
    const data = snap.data();
    return {
      userId: uid,
      completedItemIds: Array.isArray(data.completedItemIds)
        ? data.completedItemIds.map((x: unknown) => String(x)).slice(0, 30)
        : [],
      alertCategories: Array.isArray(data.alertCategories)
        ? data.alertCategories.map((x: unknown) => String(x)).slice(0, 15)
        : defaultState.alertCategories,
      highRiskAlertsEnabled: Boolean(data.highRiskAlertsEnabled ?? true),
      updatedAt: data.updatedAt?.toDate ? data.updatedAt.toDate().toISOString() : undefined,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }
}

export async function saveSafetyChecklist(
  uid: string,
  state: Omit<SafetyChecklistState, 'userId' | 'updatedAt'>
): Promise<void> {
  const cleanItems = Array.from(new Set(state.completedItemIds.map((id) => clampStr(id, 60)).filter(Boolean))).slice(0, 30);
  const cleanCategories = Array.from(
    new Set(state.alertCategories.map((cat) => clampStr(cat, 60)).filter(Boolean))
  ).slice(0, 15);

  if (uid === 'demo_evaluator') {
    try {
      localStorage.setItem(
        DEMO_CHECKLIST_KEY,
        JSON.stringify({
          userId: uid,
          completedItemIds: cleanItems,
          alertCategories: cleanCategories,
          highRiskAlertsEnabled: Boolean(state.highRiskAlertsEnabled),
          updatedAt: new Date().toISOString(),
        })
      );
    } catch {
      // Ignore
    }
    return;
  }

  const path = `safety_checklists/${uid}`;
  try {
    const ref = doc(db, 'safety_checklists', uid);
    const existingSnap = await getDoc(ref);
    if (!existingSnap.exists()) {
      await setDoc(ref, {
        userId: uid,
        completedItemIds: cleanItems,
        alertCategories: cleanCategories,
        highRiskAlertsEnabled: Boolean(state.highRiskAlertsEnabled),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(ref, {
        completedItemIds: cleanItems,
        alertCategories: cleanCategories,
        highRiskAlertsEnabled: Boolean(state.highRiskAlertsEnabled),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

