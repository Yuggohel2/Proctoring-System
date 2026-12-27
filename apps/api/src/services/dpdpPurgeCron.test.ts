import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { eq } from 'drizzle-orm';
import { afterEach, describe, expect, it } from 'vitest';
import { SCORING_CONFIG_V1 } from '@proctor/shared';
import { openDatabase } from '../db/index.js';
import { attempts, auditActions, courses, exams, sessions, users } from '../db/schema.js';
import { createDpdpPurgeCron } from './dpdpPurgeCron.js';
import { createEvidenceStorageService } from './storage.js';

const VALID_WEBP = Buffer.from(
  'UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=',
  'base64',
);
const TEST_KEY_HEX = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true }).catch(() => {});
  }
});

describe('createDpdpPurgeCron', () => {
  it('purges >24h FINALIZED embeddings and >30d non-held assets while preserving legalHold and audit_actions', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'proctor-dpdp-cron-'));
    tempDirs.push(tmpDir);

    const { db, sqlite } = openDatabase(':memory:');
    try {
      const now = 1_750_000_000_000;
      const oldCapture = now - SCORING_CONFIG_V1.evidenceRetentionMs - 5_000;
      const oldFinalize = now - SCORING_CONFIG_V1.embeddingRetentionMs - 5_000;

      db.insert(users)
        .values([
          {
            id: 'prof-1',
            role: 'PROFESSOR',
            enrollmentNo: 'P1',
            name: 'Prof',
            email: 'p@test.edu',
            passwordHash: 'h',
            dobSource: 'ERP_VERIFIED',
            isAdultVerified: true,
            createdAt: oldCapture,
          },
          {
            id: 'stu-1',
            role: 'STUDENT',
            enrollmentNo: 'S1',
            name: 'Stu 1',
            email: 's1@test.edu',
            passwordHash: 'h',
            dobSource: 'ERP_VERIFIED',
            isAdultVerified: true,
            createdAt: oldCapture,
          },
          {
            id: 'stu-2',
            role: 'STUDENT',
            enrollmentNo: 'S2',
            name: 'Stu 2',
            email: 's2@test.edu',
            passwordHash: 'h',
            dobSource: 'ERP_VERIFIED',
            isAdultVerified: true,
            createdAt: oldCapture,
          },
        ])
        .run();

      db.insert(sessions)
        .values([
          {
            id: 'sess-1',
            userId: 'stu-1',
            tokenHash: 't1',
            ipPrefix: '127.0.0',
            userAgentHash: 'ua',
            createdAt: oldCapture,
            expiresAt: now + 3600_000,
          },
          {
            id: 'sess-2',
            userId: 'stu-2',
            tokenHash: 't2',
            ipPrefix: '127.0.0',
            userAgentHash: 'ua',
            createdAt: oldCapture,
            expiresAt: now + 3600_000,
          },
        ])
        .run();

      db.insert(courses)
        .values({ id: 'c1', code: 'CS1', title: 'CS', professorId: 'prof-1' })
        .run();
      db.insert(exams)
        .values({
          id: 'e1',
          courseId: 'c1',
          title: 'Final',
          status: 'CLOSED',
          startsAt: oldCapture,
          endsAt: oldFinalize,
          durationMin: 60,
          createdAt: oldCapture,
        })
        .run();

      db.insert(attempts)
        .values([
          {
            id: 'att-normal',
            examId: 'e1',
            studentId: 'stu-1',
            status: 'FINALIZED',
            activeSessionId: 'sess-1',
            questionOrderSeed: 'seed1',
            consentAcceptedAt: oldCapture,
            consentVersion: 'v1',
            consentIpHash: 'ip1',
            submittedAt: oldFinalize,
            enrollmentEmbeddingJson: JSON.stringify(Array(128).fill(0.2)),
            legalHold: false,
          },
          {
            id: 'att-held',
            examId: 'e1',
            studentId: 'stu-2',
            status: 'FINALIZED',
            activeSessionId: 'sess-2',
            questionOrderSeed: 'seed2',
            consentAcceptedAt: oldCapture,
            consentVersion: 'v1',
            consentIpHash: 'ip2',
            submittedAt: oldFinalize,
            enrollmentEmbeddingJson: JSON.stringify(Array(128).fill(0.3)),
            legalHold: true,
          },
        ])
        .run();

      db.insert(auditActions)
        .values([
          {
            id: 'aud-1',
            attemptId: 'att-normal',
            actorId: 'prof-1',
            actionType: 'ATTEMPT_FINALIZED',
            note: 'finalized',
            prevHash: 'genesis',
            entryHash: 'hash1',
            createdAt: oldFinalize,
          },
          {
            id: 'aud-2',
            attemptId: 'att-held',
            actorId: 'prof-1',
            actionType: 'ATTEMPT_FINALIZED',
            note: 'finalized',
            prevHash: 'genesis',
            entryHash: 'hash2',
            createdAt: oldFinalize,
          },
        ])
        .run();

      const storage = createEvidenceStorageService({
        db,
        sqlite,
        evidenceDir: tmpDir,
        encKeyV1Hex: TEST_KEY_HEX,
        nowFn: () => oldCapture,
      });

      const normalAsset = await storage.saveEncryptedEvidence({
        attemptId: 'att-normal',
        kind: 'EVENT',
        priorityRank: 2,
        reason: 'multi_face',
        webpBuffer: VALID_WEBP,
        capturedAt: oldCapture,
      });
      const heldAsset = await storage.saveEncryptedEvidence({
        attemptId: 'att-held',
        kind: 'EVENT',
        priorityRank: 2,
        reason: 'multi_face',
        webpBuffer: VALID_WEBP,
        capturedAt: oldCapture,
      });

      const cron = createDpdpPurgeCron({ evidenceStorage: storage, intervalMs: 60_000 });
      cron.start();
      expect(cron.isStarted()).toBe(true);

      const summary = await cron.runOnce(now);
      cron.stop();
      expect(cron.isStarted()).toBe(false);

      expect(summary).toEqual({
        purgedAssets: 1,
        purgedEmbeddings: 2,
        executedAt: now,
      });

      // Normal expired asset is purged; legalHold asset remains readable
      await expect(storage.readDecryptedEvidence(normalAsset.assetId)).rejects.toThrow(/purged/);
      const heldRead = await storage.readDecryptedEvidence(heldAsset.assetId);
      expect(heldRead.webpBuffer.equals(VALID_WEBP)).toBe(true);

      // Both enrollment embeddings are NULL; audit_actions are strictly preserved
      const normalRow = db.select().from(attempts).where(eq(attempts.id, 'att-normal')).get()!;
      const heldRow = db.select().from(attempts).where(eq(attempts.id, 'att-held')).get()!;
      expect(normalRow.enrollmentEmbeddingJson).toBeNull();
      expect(heldRow.enrollmentEmbeddingJson).toBeNull();
      expect(db.select().from(auditActions).all()).toHaveLength(2);
    } finally {
      sqlite.close();
    }
  });

  it('releases inFlight guard and forwards error when injected nowFn throws', async () => {
    let shouldThrow = true;
    const errors: unknown[] = [];
    const { db, sqlite } = openDatabase(':memory:');
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'proctor-dpdp-err-'));
    tempDirs.push(tmpDir);
    try {
      const storage = createEvidenceStorageService({
        db,
        sqlite,
        evidenceDir: tmpDir,
        encKeyV1Hex: TEST_KEY_HEX,
      });
      const cron = createDpdpPurgeCron({
        evidenceStorage: storage,
        nowFn: () => {
          if (shouldThrow) throw new Error('clock_fault');
          return 1_750_000_000_000;
        },
        onError: (err) => errors.push(err),
      });

      await expect(cron.runOnce()).rejects.toThrow('clock_fault');
      expect(errors).toHaveLength(1);

      // Subsequent run must recover (inFlight was released in finally)
      shouldThrow = false;
      const summary = await cron.runOnce();
      expect(summary).toEqual({
        purgedAssets: 0,
        purgedEmbeddings: 0,
        executedAt: 1_750_000_000_000,
      });
    } finally {
      sqlite.close();
    }
  });
});
