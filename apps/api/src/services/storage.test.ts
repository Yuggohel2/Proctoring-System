import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { eq } from 'drizzle-orm';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SCORING_CONFIG_V1 } from '@proctor/shared';
import { openDatabase } from '../db/index.js';
import { attempts, courses, exams, sessions, users, evidenceAssets } from '../db/schema.js';
import { createEvidenceStorageService } from './storage.js';

// Minimal valid 44-byte WebP image (RIFF....WEBP)
const VALID_WEBP = Buffer.from(
  'UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=',
  'base64',
);
const TEST_KEY_HEX = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';

const tempDirs: string[] = [];

async function setupStorageHarness(options?: { nowFn?: () => number }) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'proctor-storage-test-'));
  tempDirs.push(tmpDir);
  const { db, sqlite } = openDatabase(':memory:');

  const now = options?.nowFn ? options.nowFn() : Date.now();
  db.insert(users)
    .values([
      {
        id: 'prof-1',
        role: 'PROFESSOR',
        enrollmentNo: 'PROF001',
        name: 'Prof Test',
        email: 'prof@test.edu',
        passwordHash: 'hash',
        dobSource: 'ERP_VERIFIED',
        isAdultVerified: true,
        createdAt: now,
      },
      {
        id: 'stu-1',
        role: 'STUDENT',
        enrollmentNo: 'STU001',
        name: 'Student Test',
        email: 'stu@test.edu',
        passwordHash: 'hash',
        dobSource: 'ERP_VERIFIED',
        isAdultVerified: true,
        createdAt: now,
      },
    ])
    .run();

  db.insert(sessions)
    .values({
      id: 'sess-1',
      userId: 'stu-1',
      tokenHash: 'tok-hash-1',
      ipPrefix: '127.0.0',
      userAgentHash: 'ua-1',
      createdAt: now,
      expiresAt: now + 3600_000,
    })
    .run();

  db.insert(courses)
    .values({ id: 'course-1', code: 'CS101', title: 'Intro CS', professorId: 'prof-1' })
    .run();

  db.insert(exams)
    .values({
      id: 'exam-1',
      courseId: 'course-1',
      title: 'Midterm',
      status: 'ACTIVE',
      startsAt: now - 1000,
      endsAt: now + 3600_000,
      durationMin: 60,
      createdAt: now,
    })
    .run();

  db.insert(attempts)
    .values({
      id: 'att-1',
      examId: 'exam-1',
      studentId: 'stu-1',
      status: 'IN_PROGRESS',
      activeSessionId: 'sess-1',
      questionOrderSeed: 'seed-1',
      consentAcceptedAt: now,
      consentVersion: 'v1',
      consentIpHash: 'ip-1',
      startedAt: now,
      endsAt: now + 3600_000,
      enrollmentEmbeddingJson: JSON.stringify(Array(128).fill(0.1)),
    })
    .run();

  const storage = createEvidenceStorageService({
    db,
    sqlite,
    evidenceDir: tmpDir,
    encKeyV1Hex: TEST_KEY_HEX,
    nowFn: options?.nowFn,
  });

  return { db, sqlite, storage, tmpDir, now };
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});

describe('createEvidenceStorageService (AES-256-GCM + priority cap + DPDP purge)', () => {
  it('encrypts WebP on disk (no plaintext RIFF....WEBP header) and decrypts with verified SHA-256', async () => {
    const { db, sqlite, storage, tmpDir, now } = await setupStorageHarness();
    try {
      const saved = await storage.saveEncryptedEvidence({
        attemptId: 'att-1',
        kind: 'ENROLLMENT',
        priorityRank: 1,
        reason: 'enrollment_anchor',
        webpBuffer: VALID_WEBP,
        capturedAt: now,
      });

      const row = db.select().from(evidenceAssets).where(eq(evidenceAssets.id, saved.assetId)).get()!;
      const rawOnDisk = await fs.readFile(path.join(tmpDir, `${row.storageKey}.enc`));
      expect(rawOnDisk.subarray(0, 4).toString('ascii')).not.toBe('RIFF');
      expect(rawOnDisk.includes(Buffer.from('WEBP'))).toBe(false);

      const decrypted = await storage.readDecryptedEvidence(saved.assetId);
      expect(decrypted.webpBuffer.equals(VALID_WEBP)).toBe(true);
      expect(decrypted.sha256).toBe(saved.sha256);
      expect(decrypted.attemptId).toBe('att-1');

      const verify = await storage.verifyEvidenceChecksum(saved.assetId);
      expect(verify.ok).toBe(true);
      expect(verify.actualSha256).toBe(saved.sha256);
    } finally {
      sqlite.close();
    }
  });

  it('rejects oversized (> 51_200 bytes) and non-WebP uploads', async () => {
    const { sqlite, storage, now } = await setupStorageHarness();
    try {
      const oversized = Buffer.concat([VALID_WEBP, Buffer.alloc(52_000, 1)]);
      await expect(
        storage.saveEncryptedEvidence({
          attemptId: 'att-1',
          kind: 'EVENT',
          priorityRank: 1,
          reason: 'test',
          webpBuffer: oversized,
          capturedAt: now,
        }),
      ).rejects.toThrow(/Invalid evidence WebP size/);

      await expect(
        storage.saveEncryptedEvidence({
          attemptId: 'att-1',
          kind: 'EVENT',
          priorityRank: 1,
          reason: 'test',
          webpBuffer: Buffer.from('<script>alert(1)</script>'),
          capturedAt: now,
        }),
      ).rejects.toThrow(/RIFF\.\.\.\.WEBP/);
    } finally {
      sqlite.close();
    }
  });

  it('enforces 8 EVENT snapshot cap with P1 > P6 priority eviction', async () => {
    const { db, sqlite, storage, now } = await setupStorageHarness();
    try {
      // Fill 8 EVENT slots with P5 events
      for (let i = 0; i < 8; i++) {
        await storage.saveEncryptedEvidence({
          attemptId: 'att-1',
          kind: 'EVENT',
          priorityRank: 5,
          reason: `head_away_${i}`,
          webpBuffer: VALID_WEBP,
          capturedAt: now + i * 1000,
        });
      }

      // Incoming P6 (lower priority than all 8 P5s) is rejected
      await expect(
        storage.saveEncryptedEvidence({
          attemptId: 'att-1',
          kind: 'EVENT',
          priorityRank: 6,
          reason: 'network_drop',
          webpBuffer: VALID_WEBP,
          capturedAt: now + 9000,
        }),
      ).rejects.toThrow(/EVENT_SNAPSHOT_CAP_REACHED/);

      // Incoming P1 (higher priority) evicts oldest P5 and succeeds
      const p1 = await storage.saveEncryptedEvidence({
        attemptId: 'att-1',
        kind: 'EVENT',
        priorityRank: 1,
        reason: 'identity_mismatch',
        webpBuffer: VALID_WEBP,
        capturedAt: now + 10_000,
      });

      const remaining = db
        .select()
        .from(evidenceAssets)
        .where(eq(evidenceAssets.attemptId, 'att-1'))
        .all();
      expect(remaining).toHaveLength(8);
      expect(remaining.some((r) => r.id === p1.assetId)).toBe(true);
      expect(remaining.some((r) => r.reason === 'head_away_0')).toBe(false);
    } finally {
      sqlite.close();
    }
  });

  it('preserves legalHold=true evidence during 8-EVENT cap eviction instead of deleting held snapshots', async () => {
    const { db, sqlite, storage, now } = await setupStorageHarness();
    try {
      for (let i = 0; i < 8; i++) {
        await storage.saveEncryptedEvidence({
          attemptId: 'att-1',
          kind: 'EVENT',
          priorityRank: 5,
          reason: `head_away_${i}`,
          webpBuffer: VALID_WEBP,
          capturedAt: now + i * 1000,
        });
      }

      db.update(attempts).set({ legalHold: true }).where(eq(attempts.id, 'att-1')).run();

      await expect(
        storage.saveEncryptedEvidence({
          attemptId: 'att-1',
          kind: 'EVENT',
          priorityRank: 1,
          reason: 'identity_mismatch',
          webpBuffer: VALID_WEBP,
          capturedAt: now + 9000,
        }),
      ).rejects.toThrow(/LEGAL_HOLD_ACTIVE/);

      const remaining = db
        .select()
        .from(evidenceAssets)
        .where(eq(evidenceAssets.attemptId, 'att-1'))
        .all();
      expect(remaining).toHaveLength(8);
      expect(remaining.some((r) => r.reason === 'head_away_0')).toBe(true);
    } finally {
      sqlite.close();
    }
  });

  it('computes expiresAt from authoritative server storage time (not capturedAt) and reconciles orphan .enc files', async () => {
    const baseTime = 1_750_000_000_000;
    let clock = baseTime;
    const { db, sqlite, storage, tmpDir } = await setupStorageHarness({ nowFn: () => clock });
    try {
      // Delayed upload: captured 1 hour ago, stored at baseTime
      const saved = await storage.saveEncryptedEvidence({
        attemptId: 'att-1',
        kind: 'EVENT',
        priorityRank: 2,
        reason: 'multi_face',
        webpBuffer: VALID_WEBP,
        capturedAt: baseTime - 3_600_000,
      });

      const row = db.select().from(evidenceAssets).where(eq(evidenceAssets.id, saved.assetId)).get()!;
      expect(row.capturedAt).toBe(baseTime - 3_600_000);
      expect(row.expiresAt).toBe(baseTime + SCORING_CONFIG_V1.evidenceRetentionMs);

      // Plant an unreferenced orphaned .enc file on disk -> purge must reconcile and remove it
      const orphanKey = crypto.randomUUID();
      const orphanPath = path.join(tmpDir, `${orphanKey}.enc`);
      await fs.writeFile(orphanPath, Buffer.from('orphan-ciphertext'));

      await storage.purgeExpiredEvidence(baseTime + 1_000);
      await expect(fs.access(orphanPath)).rejects.toThrow();

      // Saved asset is still alive (not yet 30d after baseTime)
      const stillAlive = await storage.readDecryptedEvidence(saved.assetId);
      expect(stillAlive.webpBuffer.equals(VALID_WEBP)).toBe(true);
    } finally {
      sqlite.close();
    }
  });

  it('purges >24h FINALIZED embeddings and >30d non-held assets while preserving legalHold=true', async () => {
    const now = 1_750_000_000_000;
    const oldStoreTime = now - SCORING_CONFIG_V1.evidenceRetentionMs - 10_000;
    const { db, sqlite, storage } = await setupStorageHarness({ nowFn: () => oldStoreTime });
    try {
      const saved = await storage.saveEncryptedEvidence({
        attemptId: 'att-1',
        kind: 'EVENT',
        priorityRank: 2,
        reason: 'multi_face',
        webpBuffer: VALID_WEBP,
        capturedAt: oldStoreTime,
      });

      // Mark attempt FINALIZED > 24h ago AND legalHold = true
      db.update(attempts)
        .set({
          status: 'FINALIZED',
          submittedAt: now - SCORING_CONFIG_V1.embeddingRetentionMs - 5_000,
          legalHold: true,
        })
        .where(eq(attempts.id, 'att-1'))
        .run();

      const firstPurge = await storage.purgeExpiredEvidence(now);
      expect(firstPurge.purgedEmbeddings).toBe(1);
      expect(firstPurge.purgedAssets).toBe(0); // Protected by legalHold!

      // Confirm asset is still readable while on legalHold
      const decrypted = await storage.readDecryptedEvidence(saved.assetId);
      expect(decrypted.webpBuffer.equals(VALID_WEBP)).toBe(true);

      // Release legalHold -> next purge removes the expired asset
      db.update(attempts).set({ legalHold: false }).where(eq(attempts.id, 'att-1')).run();
      const secondPurge = await storage.purgeExpiredEvidence(now);
      expect(secondPurge.purgedAssets).toBe(1);
      expect(secondPurge.purgedEmbeddings).toBe(0);

      await expect(storage.readDecryptedEvidence(saved.assetId)).rejects.toThrow(/purged/);
    } finally {
      sqlite.close();
    }
  });

  it('detects ciphertext tampering on disk via verifyEvidenceChecksum', async () => {
    const { db, sqlite, storage, tmpDir, now } = await setupStorageHarness();
    try {
      const saved = await storage.saveEncryptedEvidence({
        attemptId: 'att-1',
        kind: 'SPOT_CHECK',
        priorityRank: 1,
        reason: 'spot_check',
        webpBuffer: VALID_WEBP,
        capturedAt: now,
      });

      const row = db.select().from(evidenceAssets).where(eq(evidenceAssets.id, saved.assetId)).get()!;
      const filePath = path.join(tmpDir, `${row.storageKey}.enc`);
      const buf = await fs.readFile(filePath);
      buf[0] = buf[0]! ^ 0xff; // Flip 1 byte
      await fs.writeFile(filePath, buf);

      const verify = await storage.verifyEvidenceChecksum(saved.assetId);
      expect(verify.ok).toBe(false);
    } finally {
      sqlite.close();
    }
  });

  it('does not delete a racing .enc file whose SQLite row commits during orphan cleanup', async () => {
    const { db, sqlite, storage, tmpDir, now } = await setupStorageHarness();
    try {
      const orphanKey = '00000000-0000-4000-8000-000000000001';
      const raceKey = 'ffffffff-ffff-4fff-bfff-ffffffffffff';
      const raceAssetId = crypto.randomUUID();
      const orphanPath = path.join(tmpDir, `${orphanKey}.enc`);
      const racePath = path.join(tmpDir, `${raceKey}.enc`);

      await fs.writeFile(orphanPath, Buffer.from('stale-orphan-bytes'));

      // Encrypt VALID_WEBP using the exact same AES-256-GCM AAD format, but hold off
      // inserting the SQLite row until orphan cleanup is already mid-loop unlinking orphanKey.
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(TEST_KEY_HEX, 'hex'), iv);
      cipher.setAAD(Buffer.from(`att-1:${raceAssetId}:v1`, 'utf8'));
      const ciphertext = Buffer.concat([cipher.update(VALID_WEBP), cipher.final()]);
      const authTagHex = cipher.getAuthTag().toString('hex');
      const sha256 = crypto.createHash('sha256').update(VALID_WEBP).digest('hex');
      await fs.writeFile(racePath, ciphertext);

      const realUnlink = fs.unlink.bind(fs);
      let raceRowInserted = false;
      const readdirSpy = vi
        .spyOn(fs, 'readdir')
        .mockResolvedValueOnce([`${orphanKey}.enc`, `${raceKey}.enc`] as unknown as Awaited<
          ReturnType<typeof fs.readdir>
        >);
      const unlinkSpy = vi.spyOn(fs, 'unlink').mockImplementation(async (targetPath) => {
        const res = await realUnlink(targetPath);
        if (!raceRowInserted && String(targetPath) === orphanPath) {
          raceRowInserted = true;
          db.insert(evidenceAssets)
            .values({
              id: raceAssetId,
              attemptId: 'att-1',
              eventId: null,
              kind: 'SPOT_CHECK',
              priorityRank: 1,
              reason: 'concurrent_commit_race',
              storageKey: raceKey,
              keyVersion: 'v1',
              ivHex: iv.toString('hex'),
              authTagHex,
              sha256,
              sizeBytes: VALID_WEBP.byteLength,
              capturedAt: now,
              expiresAt: now + SCORING_CONFIG_V1.evidenceRetentionMs,
              purgedAt: null,
            })
            .run();
        }
        return res;
      });

      try {
        await storage.purgeExpiredEvidence(now + 1_000);
      } finally {
        readdirSpy.mockRestore();
        unlinkSpy.mockRestore();
      }

      // Stale orphan was removed, while concurrently-committed raceKey survived intact
      await expect(fs.access(orphanPath)).rejects.toThrow();
      expect(raceRowInserted).toBe(true);
      const decrypted = await storage.readDecryptedEvidence(raceAssetId);
      expect(decrypted.webpBuffer.equals(VALID_WEBP)).toBe(true);
    } finally {
      sqlite.close();
    }
  });
});
