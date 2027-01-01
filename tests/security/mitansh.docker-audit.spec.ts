
import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { sanitizeCsvCell } from '../../apps/api/src/routes/professor.js';
import { openDatabase } from '../../apps/api/src/db/index.js';
import { createEvidenceStorageService } from '../../apps/api/src/services/storage.js';
import { createAuditChainService } from '../../apps/api/src/services/auditChain.js';

describe('Security: Mitansh — CSV & Audit Chain (#14, #17)', () => {
  // #14 — CSV Formula Injection
  it('#14 CSV formula injection: prefixes dangerous cells', () => {
    const dangerousValues = [
      "=cmd|' /C calc'!A0",
      '+SUM(1,2)',
      '-1+2',
      '@SUM(1,2)',
      '\t=1+1',
      '\r=1+1',
    ];

    for (const value of dangerousValues) {
      const sanitized = sanitizeCsvCell(value);

      // RFC 4180 may wrap the cell in double quotes.
      const csvContent = sanitized.startsWith('"')
        ? sanitized.slice(1)
        : sanitized;

      expect(csvContent.startsWith("'")).toBe(true);
    }

    expect(sanitizeCsvCell('Normal Student')).toBe('Normal Student');
    expect(sanitizeCsvCell('Student, Name')).toBe('"Student, Name"');
  });

  // #17 — AES-256-GCM Encryption & Audit Chain Tamper Detection
  it('#17 AES-256-GCM encryption and audit-chain tamper detection', async () => {
    const tempDir = await fs.mkdtemp(
      path.join(os.tmpdir(), 'mitansh-audit-test-'),
    );

    const fakeNow = Date.now();
    const dbPath = path.join(tempDir, 'test.sqlite');
    const evidenceDir = path.join(tempDir, 'evidence');

    const { db, sqlite } = openDatabase(dbPath);

    try {

      // Create minimum parent records required by foreign keys.
sqlite.exec(`
  INSERT INTO users (
    id, role, enrollment_no, name, email, password_hash,
    dob_source, is_adult_verified, created_at
  ) VALUES
  ('prof-01', 'PROFESSOR', 'PROF-17', 'Test Professor',
   'prof17@test.local', 'test-hash', 'UNVERIFIED', 1, ${fakeNow}),
  ('stu-01', 'STUDENT', 'STU-17', 'Test Student',
   'stu17@test.local', 'test-hash', 'UNVERIFIED', 1, ${fakeNow});

  INSERT INTO sessions (
    id, user_id, token_hash, ip_prefix,
    user_agent_hash, created_at, expires_at
  ) VALUES (
    'sess-mitansh-17', 'stu-01', 'token-mitansh-17',
    '127.0.0', 'ua-test', ${fakeNow}, ${fakeNow + 3600000}
  );

  INSERT INTO courses (id, code, title, professor_id)
  VALUES ('course-17', 'CS317', 'Security Testing', 'prof-01');

  INSERT INTO exams (
    id, course_id, title, status, starts_at,
    ends_at, duration_min, policy_json, created_at
  ) VALUES (
    'exam-17', 'course-17', 'Security Test',
    'ACTIVE', ${fakeNow}, ${fakeNow + 3600000},
    60, '{}', ${fakeNow}
  );

  INSERT INTO attempts (
    id, exam_id, student_id, status, active_session_id,
    question_order_seed, consent_accepted_at,
    consent_version, consent_ip_hash, started_at, ends_at
  ) VALUES (
    'att-mitansh-17', 'exam-17', 'stu-01', 'IN_PROGRESS',
    'sess-mitansh-17', 'seed-mitansh', ${fakeNow},
    'v1', 'ip-test', ${fakeNow}, ${fakeNow + 3600000}
  );
`);

      // Create valid WebP test data.
      const webpBuffer = Buffer.alloc(16);
      webpBuffer.write('RIFF', 0);
      webpBuffer.writeUInt32LE(8, 4);
      webpBuffer.write('WEBP', 8);

      const storage = createEvidenceStorageService({
        db,
        sqlite,
        evidenceDir,
        encKeyV1Hex: crypto.randomBytes(32).toString('hex'),
        nowFn: () => fakeNow,
      });

      // Save encrypted evidence.
      const saved = await storage.saveEncryptedEvidence({
        attemptId: 'att-mitansh-17',
        kind: 'EVENT',
        priorityRank: 1,
        reason: 'Security test',
        webpBuffer,
        capturedAt: fakeNow,
      });

      // Confirm ciphertext is stored instead of plaintext WebP.
      const asset = sqlite.prepare(
        'SELECT storage_key FROM evidence_assets WHERE id = ?',
      ).get(saved.assetId) as { storage_key: string };

      const encryptedFile = await fs.readFile(
        path.join(evidenceDir, `${asset.storage_key}.enc`),
      );

      expect(encryptedFile.subarray(0, 4).toString()).not.toBe('RIFF');
      expect(encryptedFile.subarray(8, 12).toString()).not.toBe('WEBP');

      // Confirm successful decryption and checksum verification.
      const decrypted = await storage.readDecryptedEvidence(saved.assetId);

      expect(decrypted.webpBuffer.equals(webpBuffer)).toBe(true);

      const checksum = await storage.verifyEvidenceChecksum(saved.assetId);
      expect(checksum.ok).toBe(true);

      // Append and verify a real audit entry.
      const audit = createAuditChainService(sqlite, () => fakeNow);

      audit.appendAuditActionSync({
        attemptId: 'att-mitansh-17',
        actorId: 'prof-01',
        actionType: 'SECURITY_TEST',
        note: 'Original audit entry',
      });

      expect(audit.verifyAuditChain('att-mitansh-17').valid).toBe(true);

      // Tamper with the audit record.
      sqlite.prepare(`
        UPDATE audit_actions
        SET note = ?
        WHERE attempt_id = ?
      `).run('TAMPERED AUDIT ENTRY', 'att-mitansh-17');

      expect(audit.verifyAuditChain('att-mitansh-17').valid).toBe(false);
    } finally {
      sqlite.close();
      await fs.rm(tempDir, { recursive: true, force: true });
    }
  });
});
