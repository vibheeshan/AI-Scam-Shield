# AI Scam Shield — Firestore Security Specification

## 1. Data Invariants
1. **Strict Ownership Isolation**: Every document in `/users/{userId}`, `/user_settings/{userId}`, `/scans/{scanId}`, and `/chat_sessions/{sessionId}` belongs exclusively to one verified Firebase Auth user (`request.auth.uid`), with `request.auth.token.email_verified == true`.
2. **Master Gate Relational Sync**: Subcollections `/scans/{scanId}/indicators/{indicatorId}`, `/scans/{scanId}/recommendations/{recommendationId}`, and `/chat_sessions/{sessionId}/messages/{messageId}` are strictly gated by `get()` / `getAfter()` on their parent document confirming `parent.data.userId == request.auth.uid`.
3. **Immutable Audit & Ownership Fields**: `userId`, `uid`, `scanId`, `sessionId`, and `createdAt` cannot be modified after creation.
4. **Terminal State Locking**: Once a scan record transitions to `status: 'archived'`, client updates are blocked.
5. **Temporal Integrity & Anti-Poisoning**: All `createdAt` and `updatedAt` timestamps must match `request.time`. All document IDs must match `^[a-zA-Z0-9_\-]+$` (max 128 chars), and every string/number field enforces explicit bounds.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return `PERMISSION_DENIED`)
1. **Unauthenticated Scan Read**: `get /scans/scan_001` with `auth == null`.
2. **Unverified Email Write**: `create /scans/scan_001` with `auth.token.email_verified == false`.
3. **Cross-User Scan Spoof**: User B (`uid: user_b`) attempts `create /scans/scan_002` with `userId: "user_a"`.
4. **Cross-User List Scraping**: User B attempts `list /scans` without filtering `where('userId', '==', 'user_b')` or targeting User A's documents.
5. **User Profile PII Read Leak**: User B attempts `get /users/user_a`.
6. **User Enumeration Attempt**: Authenticated user attempts `list /users`.
7. **Shadow Field Injection**: User A attempts `create /scans/scan_003` containing extra undeclared field `isVerifiedSafe: true`.
8. **Orphaned Subcollection Write**: User A attempts `create /scans/nonexistent_scan/indicators/ind_1` where parent scan does not exist or belongs to User B.
9. **Path ID Poisoning**: User A attempts `create /scans/invalid$id..slash` with characters outside `^[a-zA-Z0-9_\-]+$`.
10. **Client Timestamp Tampering**: User A attempts `create /scans/scan_004` with backdated `createdAt` not equal to `request.time`.
11. **Terminal Archived Mutation**: User A attempts `update /scans/archived_scan` to change `riskScore` or reactivate `status: 'active'`.
12. **Out-of-Bounds Payload Exhaustion**: User A attempts `create /scans/scan_005` with `riskScore: 999` or a 10KB `inputPreview` (>500 chars).
