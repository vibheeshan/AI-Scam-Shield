import fs from 'fs';
import path from 'path';
import { describe, expect, it } from 'vitest';

const rulesPath = path.resolve(process.cwd(), 'firestore.rules');
const rulesText = fs.readFileSync(rulesPath, 'utf8');

describe('Firestore Security Rules Static Dirty-Dozen Spec Verification', () => {
  it('enforces default-deny catch-all and strict email_verified ownership gates', () => {
    expect(rulesText).toMatch(/match\s+\/\{document=\*\*\}\s*\{\s*allow read, write: if false;\s*\}/);
    expect(rulesText).toContain('request.auth != null');
    expect(rulesText).toContain('isSignedIn() && request.auth.token.email_verified == true');
    expect(rulesText).toContain('allow list: if false;');
  });

  it('enforces all Dirty Dozen structural invariants across collections and subcollections', () => {
    // ID sanitization regex
    expect(rulesText).toContain("id.matches('^[a-zA-Z0-9_\\\\-]+$')");
    // Immutable timestamp & ownership enforcement
    expect(rulesText).toContain('incoming().createdAt == request.time');
    expect(rulesText).toContain('incoming().updatedAt == request.time');
    expect(rulesText).toContain('incoming().userId == existing().userId');
    // Terminal archived lock
    expect(rulesText).toContain("existing().status != 'archived'");
    expect(rulesText).toContain("incoming().status == 'archived'");
    // Bounded numeric & string checks (Dirty Dozen #12)
    expect(rulesText).toContain('data.riskScore >= 0');
    expect(rulesText).toContain('data.riskScore <= 100');
    expect(rulesText).toContain('data.inputPreview.size() <= 500');
    // Master gate relational parent ownership on subcollections
    expect(rulesText).toContain('isScanOwner(scanId)');
    expect(rulesText).toContain('isScanOwnerAfter(scanId)');
    expect(rulesText).toContain('isChatOwner(sessionId)');
    expect(rulesText).toContain('isChatOwnerAfter(sessionId)');
    // Shadow-field resistance via strict hasAll + hasOnly
    expect(rulesText).toContain('data.keys().hasAll(');
    expect(rulesText).toContain('data.keys().hasOnly(');
  });
});
