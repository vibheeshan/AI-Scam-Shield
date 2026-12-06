import firebaseConfig from '../../../firebase-applet-config.json' with { type: 'json' };
import type { PersistedScanRecord } from '../../../src/types/scam.ts';

interface FirestoreValue {
  stringValue?: string;
  integerValue?: string;
  doubleValue?: number;
  booleanValue?: boolean;
  timestampValue?: string;
  nullValue?: null;
}

interface FirestoreDocument {
  name: string;
  fields?: Record<string, FirestoreValue>;
}

function getBaseUrl(): string {
  const dbId = firebaseConfig.firestoreDatabaseId || '(default)';
  return `https://firestore.googleapis.com/v1/projects/${firebaseConfig.projectId}/databases/${dbId}/documents`;
}

function readVal(v?: FirestoreValue): unknown {
  if (!v) return undefined;
  if ('stringValue' in v) return v.stringValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return Number(v.doubleValue);
  if ('booleanValue' in v) return v.booleanValue;
  if ('timestampValue' in v) return v.timestampValue;
  return null;
}

function parseDocFields(doc: FirestoreDocument): Record<string, unknown> {
  const id = doc.name.split('/').pop() || '';
  const result: Record<string, unknown> = { id };
  if (doc.fields) {
    for (const [k, v] of Object.entries(doc.fields)) {
      result[k] = readVal(v);
    }
  }
  return result;
}

export async function listUserScansViaRest(idToken: string, uid: string): Promise<PersistedScanRecord[]> {
  const baseUrl = getBaseUrl();
  const res = await fetch(`${baseUrl}:runQuery`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${idToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: 'scans' }],
        where: {
          fieldFilter: {
            field: { fieldPath: 'userId' },
            op: 'EQUAL',
            value: { stringValue: uid },
          },
        },
        limit: 200,
      },
    }),
  });

  if (!res.ok) {
    throw new Error(`Firestore query returned ${res.status}`);
  }

  const rows = (await res.json()) as Array<{ document?: FirestoreDocument }>;
  const scans = rows
    .filter((r) => Boolean(r.document))
    .map((r) => parseDocFields(r.document!) as unknown as PersistedScanRecord);

  return scans.sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
}

export async function getUserScanByIdViaRest(
  idToken: string,
  scanId: string
): Promise<PersistedScanRecord | null> {
  const baseUrl = getBaseUrl();
  const safeId = encodeURIComponent(scanId);
  const res = await fetch(`${baseUrl}/scans/${safeId}`, {
    headers: { Authorization: `Bearer ${idToken}` },
  });

  if (res.status === 404 || res.status === 403) return null;
  if (!res.ok) throw new Error(`Firestore read returned ${res.status}`);

  const doc = (await res.json()) as FirestoreDocument;
  const scan = parseDocFields(doc) as unknown as PersistedScanRecord;

  const [indRes, recRes] = await Promise.all([
    fetch(`${baseUrl}/scans/${safeId}/indicators?pageSize=50`, {
      headers: { Authorization: `Bearer ${idToken}` },
    }),
    fetch(`${baseUrl}/scans/${safeId}/recommendations?pageSize=50`, {
      headers: { Authorization: `Bearer ${idToken}` },
    }),
  ]);

  if (indRes.ok) {
    const indJson = (await indRes.json()) as { documents?: FirestoreDocument[] };
    scan.indicators = (indJson.documents || []).map((d) => parseDocFields(d) as never);
  }
  if (recRes.ok) {
    const recJson = (await recRes.json()) as { documents?: FirestoreDocument[] };
    scan.recommendations = (recJson.documents || []).map((d) => parseDocFields(d) as never);
  }

  return scan;
}

export async function deleteUserScanViaRest(idToken: string, scanId: string): Promise<boolean> {
  const baseUrl = getBaseUrl();
  const safeId = encodeURIComponent(scanId);

  const [indRes, recRes] = await Promise.all([
    fetch(`${baseUrl}/scans/${safeId}/indicators?pageSize=50`, {
      headers: { Authorization: `Bearer ${idToken}` },
    }),
    fetch(`${baseUrl}/scans/${safeId}/recommendations?pageSize=50`, {
      headers: { Authorization: `Bearer ${idToken}` },
    }),
  ]);

  const deleteTargets: string[] = [];
  if (indRes.ok) {
    const indJson = (await indRes.json()) as { documents?: FirestoreDocument[] };
    for (const d of indJson.documents || []) {
      const subId = d.name.split('/').pop();
      if (subId) deleteTargets.push(`${baseUrl}/scans/${safeId}/indicators/${encodeURIComponent(subId)}`);
    }
  }
  if (recRes.ok) {
    const recJson = (await recRes.json()) as { documents?: FirestoreDocument[] };
    for (const d of recJson.documents || []) {
      const subId = d.name.split('/').pop();
      if (subId) deleteTargets.push(`${baseUrl}/scans/${safeId}/recommendations/${encodeURIComponent(subId)}`);
    }
  }

  await Promise.all(
    deleteTargets.map((url) =>
      fetch(url, { method: 'DELETE', headers: { Authorization: `Bearer ${idToken}` } })
    )
  );

  const res = await fetch(`${baseUrl}/scans/${safeId}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${idToken}` },
  });

  if (res.status === 404 || res.status === 403) return false;
  if (!res.ok) throw new Error(`Firestore delete returned ${res.status}`);
  return true;
}
