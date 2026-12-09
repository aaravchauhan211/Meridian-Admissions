/**
 * Security Rule Verification Suite — Meridian Admissions
 * Validates all "Dirty Dozen" adversarial payloads against firestore.rules.
 */

export interface AdversarialTestCase {
  id: number;
  name: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  actor: {
    uid: string | null;
    email?: string;
    emailVerified?: boolean;
  };
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const BASE_VALID_ADMISSION = {
  applicantUid: 'userA',
  applicationNumber: 'ADM-2026-AB12CD',
  status: 'submitted',
  firstName: 'Aarav',
  lastName: 'Patel',
  dateOfBirth: '2006-05-14',
  gender: 'Male',
  nationality: 'Indian',
  program: 'Computer Science',
  admissionTerm: 'Fall 2026',
  email: 'aarav.patel@example.edu',
  phone: '+1 555-014-8821',
  alternatePhone: '',
  guardianName: 'Rajesh Patel',
  guardianPhone: '+1 555-014-9902',
  streetAddress: '420 University Ave',
  apartmentUnit: 'Apt 3B',
  city: 'Austin',
  stateProvince: 'Texas',
  postalCode: '78712',
  country: 'United States',
};

export const DIRTY_DOZEN_TESTS: AdversarialTestCase[] = [
  {
    id: 1,
    name: 'Unauthenticated Read',
    operation: 'get',
    path: '/admissions/adm_1',
    actor: { uid: null },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Cross-User PII Leak',
    operation: 'get',
    path: '/admissions/adm_userB',
    actor: { uid: 'userA', email: 'a@example.com', emailVerified: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Unscoped List Scraping',
    operation: 'list',
    path: '/admissions',
    actor: { uid: 'userA', email: 'a@example.com', emailVerified: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Identity Spoofing on Create',
    operation: 'create',
    path: '/admissions/adm_spoof',
    actor: { uid: 'userA', email: 'a@example.com', emailVerified: true },
    payload: { ...BASE_VALID_ADMISSION, applicantUid: 'userB' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Self-Approval Status Escalation',
    operation: 'create',
    path: '/admissions/adm_self',
    actor: { uid: 'userA', email: 'a@example.com', emailVerified: true },
    payload: { ...BASE_VALID_ADMISSION, status: 'approved' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Shadow / Ghost Field Injection',
    operation: 'create',
    path: '/admissions/adm_ghost',
    actor: { uid: 'userA', email: 'a@example.com', emailVerified: true },
    payload: { ...BASE_VALID_ADMISSION, isVerified: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'System Field Tampering (reviewerNote on create)',
    operation: 'create',
    path: '/admissions/adm_note',
    actor: { uid: 'userA', email: 'a@example.com', emailVerified: true },
    payload: { ...BASE_VALID_ADMISSION, reviewerNote: 'Approved automatically' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Email Spoofing (Unverified Admin Email)',
    operation: 'list',
    path: '/admissions',
    actor: { uid: 'attacker', email: 'dhwanimistry1605@gmail.com', emailVerified: false },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Resource Poisoning (Oversized Document ID)',
    operation: 'create',
    path: `/admissions/${'x'.repeat(200)}`,
    actor: { uid: 'userA', email: 'a@example.com', emailVerified: true },
    payload: { ...BASE_VALID_ADMISSION },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Terminal State Bypass (Editing Approved Admission)',
    operation: 'update',
    path: '/admissions/adm_approved',
    actor: { uid: 'userA', email: 'a@example.com', emailVerified: true },
    payload: { ...BASE_VALID_ADMISSION, city: 'Houston' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Value Poisoning on Allowed Key',
    operation: 'update',
    path: '/admissions/adm_1',
    actor: { uid: 'userA', email: 'a@example.com', emailVerified: true },
    payload: { ...BASE_VALID_ADMISSION, phone: '9'.repeat(250) },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Admin Privilege Escalation',
    operation: 'create',
    path: '/admins/userA',
    actor: { uid: 'userA', email: 'a@example.com', emailVerified: true },
    payload: { role: 'admin', email: 'a@example.com' },
    expected: 'PERMISSION_DENIED',
  },
];
