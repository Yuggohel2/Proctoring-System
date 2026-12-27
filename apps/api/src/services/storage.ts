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
  /** Authoritative server clock for computing expiresAt = now + 30d. Defaults to Date.now. */
  nowFn?: () => number;
  /** Optional error observer for isolated per-file purge failures. */
  onPurgeError?: (assetId: string, err: unknown) => void;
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
 * - Computes expiresAt strictly from authoritative server storage time (now + 30d).
 * - Protects legalHold=true attempts during BOTH 8-EVENT cap eviction AND hourly TTL purge.
 * - Reconciles unreferenced/orphaned .enc files on disk during purge so failed unlinks or
 *   partial writes never escape 30-day retention.
 */
export function createEvidenceStorageService(
  options: EvidenceStorageOptions,
): EvidenceStorageService {
  const { db, sqlite, evidenceDir, nowFn = () => Date.now(), onPurgeError } = options;
  const keyV1 = parseKeyHex(options.encKeyV1Hex);
  fs.mkdirSync(evidenceDir, { recursive: true });

  // Tracks storageKeys currently mid-write so concurrent purge reconciliation never touches them
  const activeWriteKeys = new Set<string>();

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
      // Authoritative server storage time + 30d retention (capturedAt preserved strictly as metadata)
      const expiresAt = nowFn() + SCORING_CONFIG_V1.evidenceRetentionMs;

      const filesToUnlink: string[] = [];
      activeWriteKeys.add(storageKey);

      try {
        await fsPromises.mkdir(evidenceDir, { recursive: true });
        await fsPromises.writeFile(filePath, ciphertext, { mode: 0o600 });

        const commitTx = sqlite.transaction(() => {
          if (kind === 'EVENT') {
            const attemptRow = db
              .select({ legalHold: attempts.legalHold })
              .from(attempts)
              .where(eq(attempts.id, attemptId))
              .get();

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
              .orderBy(desc(evidenceAssets.priorityRank), asc(evidenceAssets.capturedAt))
              .all();

            if (existingEvents.length >= SCORING_CONFIG_V1.maxEventSnapshotsPerAttempt) {
              // Preserve held evidence: NEVER evict or delete snapshots for legalHold attempts
              if (attemptRow?.legalHold) {
                throw new Error(
                  'LEGAL_HOLD_ACTIVE: cannot evict existing EVENT evidence while attempt is on legal hold',
                );
              }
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

        commitTx.immediate();
      } catch (err) {
        // Cleans up partial file on writeFile failure AND full file on DB transaction failure
        await unlinkIfExists(filePath).catch(() => {});
        throw err;
      } finally {
        activeWriteKeys.delete(storageKey);
      }

      // Attempt immediate unlink of evicted victim; any transient failure is automatically
      // retried by orphan reconciliation in purgeExpiredEvidence().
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

      // 2) Purge expired evidence_assets (>30d) with per-row atomic legal_hold verification
      //    and per-file error isolation so one failing file never stalls unrelated attempts.
      const expiredCandidates = db
        .select({
          id: evidenceAssets.id,
          storageKey: evidenceAssets.storageKey,
        })
        .from(evidenceAssets)
        .where(and(isNull(evidenceAssets.purgedAt), lte(evidenceAssets.expiresAt, nowMs)))
        .all();

      let purgedAssets = 0;
      const claimForPurgeStmt = sqlite.prepare(
        `UPDATE evidence_assets
         SET purged_at = ?
         WHERE id = ?
           AND purged_at IS NULL
           AND EXISTS (
             SELECT 1 FROM attempts
             WHERE attempts.id = evidence_assets.attempt_id
               AND attempts.legal_hold = 0
           )`,
      );
      const revertPurgeClaimStmt = sqlite.prepare(
        `UPDATE evidence_assets SET purged_at = NULL WHERE id = ? AND purged_at = ?`,
      );

      for (const row of expiredCandidates) {
        // Atomically verify legal_hold = 0 and claim the row BEFORE unlinking its file
        let claimed = false;
        sqlite
          .transaction(() => {
            const res = claimForPurgeStmt.run(nowMs, row.id);
            claimed = res.changes === 1;
          })
          .immediate();

        if (!claimed) {
          continue; // Protected by legalHold or already claimed
        }

        const filePath = resolveSafeStoragePath(evidenceDir, row.storageKey);
        try {
          await unlinkIfExists(filePath);
          purgedAssets++;
        } catch (err) {
          // Revert claim so future purge runs retry this file, without blocking other rows
          sqlite
            .transaction(() => {
              revertPurgeClaimStmt.run(row.id, nowMs);
            })
            .immediate();
          onPurgeError?.(row.id, err);
        }
      }

      // 3) Reconcile orphaned .enc files on disk (from crashed writes or transient failed evictions)
      //    excluding any active in-flight writes and any storageKey referenced by an unpurged row.
      try {
        const entries = await fsPromises.readdir(evidenceDir);
        const liveKeys = new Set(
          db
            .select({ storageKey: evidenceAssets.storageKey })
            .from(evidenceAssets)
            .where(isNull(evidenceAssets.purgedAt))
            .all()
            .map((r) => r.storageKey),
        );

        const isLiveKeyStmt = sqlite.prepare(
          `SELECT 1 FROM evidence_assets WHERE storage_key = ? AND purged_at IS NULL LIMIT 1`,
        );

        for (const entry of entries) {
          if (!entry.endsWith('.enc')) continue;
          const key = entry.slice(0, -4);
          if (!UUID_REGEX.test(key)) continue;
          if (liveKeys.has(key) || activeWriteKeys.has(key)) continue;

          // Synchronous re-check right before unlinking prevents TOCTOU deletion if a save
          // committed its SQLite row while awaiting an earlier unlink in this loop.
          if (activeWriteKeys.has(key) || isLiveKeyStmt.get(key) !== undefined) {
            continue;
          }

          const orphanPath = resolveSafeStoragePath(evidenceDir, key);
          try {
            await unlinkIfExists(orphanPath);
          } catch (err) {
            onPurgeError?.(`orphan:${key}`, err);
          }
        }
      } catch (err) {
        onPurgeError?.('orphan_reconcile', err);
      }

      return { purgedAssets, purgedEmbeddings };
    },
  };
}
