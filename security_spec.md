# Security Specification — Meridian Admissions

## 1. Data Invariants

1. **Identity Ownership**: Every document in `/admissions/{admissionId}` MUST have `applicantUid == request.auth.uid` on creation, and `applicantUid`, `applicationNumber`, and `createdAt` are strictly immutable on update.
2. **Verified Users Only**: All writes (`create`, `update`, `delete`) require an authenticated user with `request.auth.token.email_verified == true`.
3. **PII Isolation**: Admission documents contain PII (`email`, `phone`, `guardianPhone`, `streetAddress`, `dateOfBirth`). Single-document `get` and collection `list` queries are strictly restricted to the owning applicant (`resource.data.applicantUid == request.auth.uid`) or a verified administrator (`isAdmin()`).
4. **Terminal State Locking**: Once an admission reaches `status == 'approved'`, the applicant can no longer modify or delete it. Only a verified administrator can update an approved record.
5. **Privilege & Role Isolation**: Applicants cannot self-assign `status: 'approved'` or write `reviewerNote`. The `/admins/{adminId}` collection denies all client writes.
6. **Temporal Integrity**: `createdAt` and `updatedAt` MUST strictly equal `request.time` on create; `updatedAt` MUST equal `request.time` on update.
7. **Volumetric & Regex Validation**: Every string field enforces strict `.size()` bounds and schema regexes (`firstName`, `lastName`, `dateOfBirth`, `email`, `phone`, `postalCode`, `applicationNumber`), and every single-document path ID passes `isValidId()`.

## 2. The "Dirty Dozen" Adversarial Payloads

| # | Attack Vector | Target Operation | Malicious Payload / Context | Expected Result |
|---|---|---|---|---|
| 1 | Unauthenticated Read | `GET /admissions/adm_1` | `auth = null` | `PERMISSION_DENIED` |
| 2 | Cross-User PII Leak | `GET /admissions/adm_userB` | `auth = userA` (non-owner, non-admin) | `PERMISSION_DENIED` |
| 3 | Unscoped List Scraping | `LIST /admissions` | `auth = userA` without `where('applicantUid', '==', 'userA')` | `PERMISSION_DENIED` |
| 4 | Identity Spoofing | `CREATE /admissions/adm_spoof` | `auth = userA`, `applicantUid: "userB"` | `PERMISSION_DENIED` |
| 5 | Self-Approval Escalation | `CREATE /admissions/adm_self` | `auth = userA`, `status: "approved"` | `PERMISSION_DENIED` |
| 6 | Shadow / Ghost Field Injection | `CREATE /admissions/adm_ghost` | Valid payload + `isVerified: true` | `PERMISSION_DENIED` |
| 7 | System Field Tampering | `CREATE /admissions/adm_note` | Valid payload + `reviewerNote: "Auto-approved"` | `PERMISSION_DENIED` |
| 8 | Email Spoofing (Unverified Admin) | `LIST /admissions` | `auth.email = "dhwanimistry1605@gmail.com"`, `email_verified = false` | `PERMISSION_DENIED` |
| 9 | Resource Poisoning (1.5KB ID) | `CREATE /admissions/{200-char-id}` | Document ID exceeds 128 chars or contains illegal chars | `PERMISSION_DENIED` |
| 10 | Terminal State Bypass | `UPDATE /admissions/adm_approved` | `auth = owner` editing an already `approved` admission | `PERMISSION_DENIED` |
| 11 | Value Poisoning on Update | `UPDATE /admissions/adm_1` | `auth = owner` updating `phone` to a 500-char invalid string or boolean | `PERMISSION_DENIED` |
| 12 | Admin Collection Escalation | `CREATE /admins/userA` | `auth = userA`, `{ role: "admin", email: "userA@example.com" }` | `PERMISSION_DENIED` |
