import crypto from 'node:crypto';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { and, asc, desc, eq, isNotNull, isNull, lte } from 'drizzle-orm';
import { SCORING_CONFIG_V1 } from '@proctor/shared';
import type { EvidenceStorageService } from '../contracts/mlAndTriage.js';
import type { AppDatabase, SqliteConnection } from '../db/index.js';
import { attempts, auditActions, evidenceAssets } from '../db/schema.js';
import { hasWebpMagicBytes } from './serverFaceVerifier.js';

export interface EvidenceStorageOptions {
  db: AppDatabase;
  sqlite: SqliteConnection;
  evidenceDir: string;
  encKeyV1Hex: string;
}

const KEY_VERSION_V1 = 'v1';
const GCM_IV_BYTES = 12;
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function parseKeyHex(hex: string): Buffer {
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error('EVIDENCE_ENC_KEY_V1 must be 64 hex characters (32 bytes)');
  }
  return Buffer.from(hex, 'hex');
}

function buildAad(attemptId: string, assetId: string, keyVersion: string): Buffer {
  return Buffer.from(`${attemptId}:${assetId}:${keyVersion}`, 'utf8');
}

function resolveSafeStoragePath(evidenceDir: string, storageKey: string): string {
  if (!UUID_REGEX.test(storageKey)) {
    throw new Error(`Invalid storageKey format: ${storageKey}`);
  }
  const baseDir = path.resolve(evidenceDir);
  const fullPath = path.resolve(baseDir, `${storageKey}.enc`);
  if (!fullPath.startsWith(baseDir + path.sep)) {
    throw new Error('Storage path traversal blocked');
  }
  return fullPath;
}

async function unlinkIfExists(filePath: string): Promise<void> {
  try {
    await fsPromises.unlink(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw err;
    }
  }
}

/**
 * AES-256-GCM encrypted WebP evidence store implementing frozen Seam 2 (`EvidenceStorageService`).
 * - Enforces <= 51_200 bytes and RIFF....WEBP magic bytes.
 * - Binds ciphertext to (attemptId, assetId, keyVersion) via GCM AAD.
 * - Stores ciphertext under UUID filenames outside webroot.
 * - Enforces max 8 EVENT snapshots per attempt via priority eviction (P1 highest .. P6 lowest).
 * - Purges >24h FINALIZED embeddings and >30d non-held assets while preserving legalHold=true
 *   and never deleting audit_actions.
 */
export function createEvidenceStorageService(
  options: EvidenceStorageOptions,
): EvidenceStorageService {
  const { db, sqlite, evidenceDir } = options;
  const keyV1 = parseKeyHex(options.encKeyV1Hex);
  fs.mkdirSync(evidenceDir, { recursive: true });

  return {
    async saveEncryptedEvidence(params) {
      const { attemptId, eventId = null, kind, priorityRank, reason, webpBuffer, capturedAt } =
        params;

      if (webpBuffer.byteLength === 0 || webpBuffer.byteLength > SCORING_CONFIG_V1.maxWebpBytes) {
        throw new Error(
          `Invalid evidence WebP size: ${webpBuffer.byteLength} bytes (must be 1..${SCORING_CONFIG_V1.maxWebpBytes})`,
        );
      }
      if (!hasWebpMagicBytes(webpBuffer)) {
        throw new Error('Invalid evidence image: expected RIFF....WEBP magic bytes');
      }
      if (!Number.isInteger(priorityRank) || priorityRank < 1 || priorityRank > 6) {
        throw new Error(`Invalid priorityRank: ${priorityRank} (must be integer 1..6)`);
      }

      const assetId = crypto.randomUUID();
      const storageKey = crypto.randomUUID();
      const sha256 = crypto.createHash('sha256').update(webpBuffer).digest('hex');
      const iv = crypto.randomBytes(GCM_IV_BYTES);

      const cipher = crypto.createCipheriv('aes-256-gcm', keyV1, iv);
      cipher.setAAD(buildAad(attemptId, assetId, KEY_VERSION_V1));
      const ciphertext = Buffer.concat([cipher.update(webpBuffer), cipher.final()]);
      const authTag = cipher.getAuthTag();

      const filePath = resolveSafeStoragePath(evidenceDir, storageKey);
      const expiresAt = capturedAt + SCORING_CONFIG_V1.evidenceRetentionMs;

      await fsPromises.mkdir(evidenceDir, { recursive: true });
      await fsPromises.writeFile(filePath, ciphertext, { mode: 0o600 });

      const filesToUnlink: string[] = [];

      const commitTx = sqlite.transaction(() => {
        if (kind === 'EVENT') {
          const existingEvents = db
            .select({
              id: evidenceAssets.id,
              priorityRank: evidenceAssets.priorityRank,
              storageKey: evidenceAssets.storageKey,
              capturedAt: evidenceAssets.capturedAt,
            })
            .from(evidenceAssets)
            .where(
              and(
                eq(evidenceAssets.attemptId, attemptId),
                eq(evidenceAssets.kind, 'EVENT'),
                isNull(evidenceAssets.purgedAt),
              ),
            )
            // Lowest priority first (highest rank number), then oldest capturedAt
            .orderBy(desc(evidenceAssets.priorityRank), asc(evidenceAssets.capturedAt))
            .all();

          if (existingEvents.length >= SCORING_CONFIG_V1.maxEventSnapshotsPerAttempt) {
            const victim = existingEvents[0]!;
            if (priorityRank > victim.priorityRank) {
              throw new Error(
                `EVENT_SNAPSHOT_CAP_REACHED: incoming priority P${priorityRank} lower than lowest stored P${victim.priorityRank}`,
              );
            }
            db.delete(evidenceAssets).where(eq(evidenceAssets.id, victim.id)).run();
            filesToUnlink.push(resolveSafeStoragePath(evidenceDir, victim.storageKey));
          }
        }

        db.insert(evidenceAssets)
          .values({
            id: assetId,
            attemptId,
            eventId,
            kind,
            priorityRank,
            reason,
            storageKey,
            keyVersion: KEY_VERSION_V1,
            ivHex: iv.toString('hex'),
            authTagHex: authTag.toString('hex'),
            sha256,
            sizeBytes: webpBuffer.byteLength,
            capturedAt,
            expiresAt,
            purgedAt: null,
          })
          .run();
      });

      try {
        commitTx.immediate();
      } catch (err) {
        await unlinkIfExists(filePath).catch(() => {});
        throw err;
      }

      for (const victimPath of filesToUnlink) {
        await unlinkIfExists(victimPath).catch(() => {});
      }

      return { assetId, sha256, sizeBytes: webpBuffer.byteLength };
    },

    async readDecryptedEvidence(assetId) {
      const row = db
        .select()
        .from(evidenceAssets)
        .where(eq(evidenceAssets.id, assetId))
        .get();

      if (!row) {
        throw new Error(`Evidence asset not found: ${assetId}`);
      }
      if (row.purgedAt !== null) {
        throw new Error(`Evidence asset has been purged: ${assetId}`);
      }
      if (row.keyVersion !== KEY_VERSION_V1) {
        throw new Error(`Unsupported evidence keyVersion: ${row.keyVersion}`);
      }

      const filePath = resolveSafeStoragePath(evidenceDir, row.storageKey);
      const ciphertext = await fsPromises.readFile(filePath);

      const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        keyV1,
        Buffer.from(row.ivHex, 'hex'),
      );
      decipher.setAAD(buildAad(row.attemptId, row.id, row.keyVersion));
      decipher.setAuthTag(Buffer.from(row.authTagHex, 'hex'));
      const webpBuffer = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

      const actualSha256 = crypto.createHash('sha256').update(webpBuffer).digest('hex');
      if (actualSha256 !== row.sha256) {
        throw new Error(`Evidence checksum mismatch for asset ${assetId}`);
      }

      return {
        webpBuffer,
        sha256: actualSha256,
        attemptId: row.attemptId,
      };
    },

    async verifyEvidenceChecksum(assetId) {
      const row = db
        .select()
        .from(evidenceAssets)
        .where(eq(evidenceAssets.id, assetId))
        .get();

      if (!row) {
        return { ok: false, expectedSha256: '', actualSha256: null };
      }
      if (row.purgedAt !== null) {
        return { ok: true, expectedSha256: row.sha256, actualSha256: null };
      }

      try {
        const filePath = resolveSafeStoragePath(evidenceDir, row.storageKey);
        const ciphertext = await fsPromises.readFile(filePath);
        const decipher = crypto.createDecipheriv(
          'aes-256-gcm',
          keyV1,
          Buffer.from(row.ivHex, 'hex'),
        );
        decipher.setAAD(buildAad(row.attemptId, row.id, row.keyVersion));
        decipher.setAuthTag(Buffer.from(row.authTagHex, 'hex'));
        const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        const actualSha256 = crypto.createHash('sha256').update(plain).digest('hex');
        return {
          ok: actualSha256 === row.sha256,
          expectedSha256: row.sha256,
          actualSha256,
        };
      } catch {
        return { ok: false, expectedSha256: row.sha256, actualSha256: null };
      }
    },

    async purgeExpiredEvidence(nowMs) {
      // 1) Purge enrollmentEmbeddingJson for FINALIZED attempts > 24h after finalization.
      // Prefer authoritative ATTEMPT_FINALIZED audit timestamp when present; fallback to submittedAt/endsAt.
      const embeddingCutoff = nowMs - SCORING_CONFIG_V1.embeddingRetentionMs;
      const finalizedWithEmbeddings = db
        .select({
          id: attempts.id,
          submittedAt: attempts.submittedAt,
          endsAt: attempts.endsAt,
          consentAcceptedAt: attempts.consentAcceptedAt,
        })
        .from(attempts)
        .where(and(eq(attempts.status, 'FINALIZED'), isNotNull(attempts.enrollmentEmbeddingJson)))
        .all();

      let purgedEmbeddings = 0;
      const purgeEmbTx = sqlite.transaction(() => {
        for (const row of finalizedWithEmbeddings) {
          const finalizeAudit = db
            .select({ createdAt: auditActions.createdAt })
            .from(auditActions)
            .where(
              and(
                eq(auditActions.attemptId, row.id),
                eq(auditActions.actionType, 'ATTEMPT_FINALIZED'),
              ),
            )
            .orderBy(desc(auditActions.createdAt))
            .limit(1)
            .get();

          const finalizedAt =
            finalizeAudit?.createdAt ?? row.submittedAt ?? row.endsAt ?? row.consentAcceptedAt;

          if (finalizedAt <= embeddingCutoff) {
            const res = sqlite
              .prepare(
                `UPDATE attempts SET enrollment_embedding_json = NULL WHERE id = ? AND enrollment_embedding_json IS NOT NULL`,
              )
              .run(row.id);
            purgedEmbeddings += res.changes;
          }
        }
      });
      purgeEmbTx.immediate();

      // 2) Purge expired evidence_assets (>30d) ONLY when attempt.legalHold === false
      const expiredRows = db
        .select({
          id: evidenceAssets.id,
          storageKey: evidenceAssets.storageKey,
          legalHold: attempts.legalHold,
        })
        .from(evidenceAssets)
        .innerJoin(attempts, eq(evidenceAssets.attemptId, attempts.id))
        .where(and(isNull(evidenceAssets.purgedAt), lte(evidenceAssets.expiresAt, nowMs)))
        .all();

      let purgedAssets = 0;
      for (const row of expiredRows) {
        if (row.legalHold) {
          continue; // Protected by DPDP appeal / legal hold
        }
        const filePath = resolveSafeStoragePath(evidenceDir, row.storageKey);
        await unlinkIfExists(filePath);
        db.update(evidenceAssets)
          .set({ purgedAt: nowMs })
          .where(eq(evidenceAssets.id, row.id))
          .run();
        purgedAssets++;
      }

      return { purgedAssets, purgedEmbeddings };
    },
  };
}
