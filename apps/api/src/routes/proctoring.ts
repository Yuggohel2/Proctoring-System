import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { and, eq } from 'drizzle-orm';
import type { FastifyPluginAsync, preHandlerHookHandler } from 'fastify';
import {
  AccommodationFlagsSchema,
  ERROR_CODES,
  EnrollRequestSchema,
  EvidenceUploadRequestSchema,
  HeartbeatRequestSchema,
  SCORING_CONFIG_V1,
  SpotCheckRequestSchema,
} from '@proctor/shared';
import type {
  EvidenceStorageService,
  HeartbeatNonceStore,
  ServerFaceVerifier,
} from '../contracts/mlAndTriage.js';
import type { AppDatabase, SqliteConnection } from '../db/index.js';
import { attempts, exams, spotChecks, users, violationEvents } from '../db/schema.js';
import type { AppEnv } from '../env.js';
import { rateLimitKeyBySessionOrIp } from '../plugins/security.js';
import { hasWebpMagicBytes } from '../services/serverFaceVerifier.js';
import {
  CohortCorrelationRing,
  SpotCheckScheduler,
} from '../services/spotCheckScheduler.js';

export interface ProctoringRoutesOptions {
  db?: AppDatabase;
  sqlite?: SqliteConnection;
  env?: AppEnv;
  faceVerifier?: ServerFaceVerifier;
  evidenceStorage?: EvidenceStorageService;
  nonceStore?: HeartbeatNonceStore;
  spotCheckScheduler?: SpotCheckScheduler;
  cohortRing?: CohortCorrelationRing;
  /** Shared per-attempt last accepted heartbeat seq map (shared with GET /sync in server.ts). */
  heartbeatSeqStore?: Map<string, number>;
  /** Optional auth + ownership + SEB preHandlers injected by Yug's server.ts in M1. */
  studentAttemptPreHandlers?: preHandlerHookHandler[];
  enrollPreHandlers?: preHandlerHookHandler[];
  /** Injectable clock for deterministic testing. */
  nowFn?: () => number;
}

const PATH_TRAVERSAL_PATTERN = /(?:^|[\\/])\.\.(?:[\\/]|$)|[\\/]/;

/** Only environmental/network SOFT events may ever be dampened by the cohort correlation ring. */
const CORRELATION_DAMPENABLE_EVENTS = new Set([
  'network_drop',
  'audio_visual_speech',
  'head_away',
  'face_missing',
]);

/** Server-authoritative event types that a client heartbeat is NEVER allowed to forge. */
const SERVER_ONLY_EVENT_TYPES = new Set([
  'erp_enrollment_mismatch',
  'erp_low_confidence_match',
  'server_spot_check_fail',
  'concurrent_session_detected',
  'liveness_luminance_low_delta',
]);

/** Client event types that MUST always be stored as HARD regardless of client-claimed severity. */
const MANDATORY_HARD_CLIENT_EVENTS = new Set([
  'identity_mismatch',
  'static_or_looped_video',
  'multi_face',
  'camera_device_switched',
  'automation_driver_detected',
  'dom_tamper_watermark_removed',
  'blur_then_external_paste',
]);

/** Client events that are strictly SOFT (never INFO and never solo HARD/RED per Section 6.2). */
const ALWAYS_SOFT_CLIENT_EVENTS = new Set([
  'head_away',
  'audio_visual_speech',
  'network_drop',
  'multi_monitor_detected',
  'virtual_camera_suspected',
]);

/** Scored non-HARD client events that must never be downgraded to INFO by a tampered browser. */
const NON_INFO_CLIENT_EVENTS = new Set([
  'external_code_paste',
  'tab_blur',
  'face_missing',
  'head_away',
  'audio_visual_speech',
  'network_drop',
  'multi_monitor_detected',
  'virtual_camera_suspected',
]);

function hasPathTraversal(value: string): boolean {
  return PATH_TRAVERSAL_PATTERN.test(value) || value.includes('\0');
}

function isClientImageDecodeError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  // Never mask missing server-side ERP photo files (ENOENT) as a client 400 image error
  if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
    return false;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return /input buffer|corrupt|invalid.*(?:image|webp)|vips|webp|unsupported image|premature|RIFF\.\.\.\.WEBP|image size|pixel limit/i.test(
    msg,
  );
}

function decodeAndValidateWebp(
  base64: string,
): { ok: true; buffer: Buffer } | { ok: false; message: string } {
  const cleaned = base64.replace(/^data:image\/webp;base64,/, '').trim();
  if (!/^[A-Za-z0-9+/]+=*$/.test(cleaned)) {
    return { ok: false, message: 'Malformed base64 WebP string' };
  }
  const buffer = Buffer.from(cleaned, 'base64');
  if (buffer.byteLength === 0 || buffer.byteLength > SCORING_CONFIG_V1.maxWebpBytes) {
    return {
      ok: false,
      message: `Decoded WebP must be 1..${SCORING_CONFIG_V1.maxWebpBytes} bytes (got ${buffer.byteLength})`,
    };
  }
  if (!hasWebpMagicBytes(buffer)) {
    return { ok: false, message: 'Uploaded image failed RIFF....WEBP magic byte check' };
  }
  return { ok: true, buffer };
}

function getNextServerEventSeq(db: AppDatabase, attemptId: string): number {
  // Server-generated events use negative sequence numbers (-1, -2, ...) so they never
  // collide with monotonically increasing positive client event sequences (1, 2, ...).
  const minRow = db
    .select({ seq: violationEvents.seq })
    .from(violationEvents)
    .where(eq(violationEvents.attemptId, attemptId))
    .orderBy(violationEvents.seq)
    .limit(1)
    .get();
  if (!minRow || minRow.seq >= 0) return -1;
  return minRow.seq - 1;
}

function insertServerViolationInsideTx(
  db: AppDatabase,
  params: {
    attemptId: string;
    eventType: string;
    severity: 'HARD' | 'SOFT' | 'INFO';
    nowMs: number;
    rawMetrics?: Record<string, unknown>;
  },
): string {
  const id = crypto.randomUUID();
  const seq = getNextServerEventSeq(db, params.attemptId);
  db.insert(violationEvents)
    .values({
      id,
      attemptId: params.attemptId,
      seq,
      source: 'SERVER',
      eventType: params.eventType,
      severity: params.severity,
      clientStartTs: params.nowMs,
      clientEndTs: params.nowMs,
      serverReceivedAt: params.nowMs,
      durationMs: 0,
      peakConfidence: 1,
      rawMetricsJson: JSON.stringify(params.rawMetrics ?? {}),
      isCorrelatedArtifact: false,
    })
    .run();
  return id;
}

function insertServerViolationAtomic(
  db: AppDatabase,
  sqlite: SqliteConnection,
  params: {
    attemptId: string;
    eventType: string;
    severity: 'HARD' | 'SOFT' | 'INFO';
    nowMs: number;
    rawMetrics?: Record<string, unknown>;
  },
): string {
  let id = '';
  sqlite
    .transaction(() => {
      id = insertServerViolationInsideTx(db, params);
    })
    .immediate();
  return id;
}

function parseAccommodationsSafe(rawJson: string | null | undefined) {
  if (!rawJson) return AccommodationFlagsSchema.parse({});
  try {
    const parsed = AccommodationFlagsSchema.safeParse(JSON.parse(rawJson));
    return parsed.success ? parsed.data : AccommodationFlagsSchema.parse({});
  } catch {
    return AccommodationFlagsSchema.parse({});
  }
}

async function cleanupOrphanedEvidenceAsset(
  sqlite: SqliteConnection,
  evidenceDir: string,
  assetId: string,
): Promise<void> {
  const row = sqlite
    .prepare(`SELECT storage_key AS storageKey FROM evidence_assets WHERE id = ?`)
    .get(assetId) as { storageKey?: string } | undefined;
  sqlite.prepare(`DELETE FROM evidence_assets WHERE id = ?`).run(assetId);
  if (row?.storageKey && /^[0-9a-f-]{36}$/i.test(row.storageKey)) {
    const baseDir = path.resolve(evidenceDir);
    const fullPath = path.resolve(baseDir, `${row.storageKey}.enc`);
    if (fullPath.startsWith(baseDir + path.sep)) {
      await fsPromises.unlink(fullPath).catch(() => {});
    }
  }
}

/**
 * Owned by Nisharg — M1/M2:
 *   POST /api/attempts/:id/enroll
 *   POST /api/attempts/:id/heartbeat
 *   POST /api/attempts/:id/spot-check
 *   PUT  /api/attempts/:id/evidence
 */
export const proctoringRoutes: FastifyPluginAsync<ProctoringRoutesOptions> = async (app, opts) => {
  // Fallback to 501 shell when registered without M1 dependencies (preserves M0 smoke tests)
  if (
    !opts.db ||
    !opts.sqlite ||
    !opts.env ||
    !opts.faceVerifier ||
    !opts.evidenceStorage ||
    !opts.nonceStore
  ) {
    const notImpl = async (
      _req: unknown,
      reply: { code: (n: number) => { send: (b: unknown) => unknown } },
    ) => reply.code(501).send({ error: ERROR_CODES.NOT_IMPLEMENTED, owner: 'Nisharg' });

    app.post('/api/attempts/:id/enroll', notImpl);
    app.post('/api/attempts/:id/heartbeat', notImpl);
    app.post('/api/attempts/:id/spot-check', notImpl);
    app.put('/api/attempts/:id/evidence', notImpl);
    return;
  }

  // Fail-closed authorization gate (CWE-862): when real service dependencies are supplied,
  // registration MUST provide non-empty auth + ownership preHandler hooks.
  if (
    !opts.studentAttemptPreHandlers ||
    opts.studentAttemptPreHandlers.length === 0 ||
    !opts.enrollPreHandlers ||
    opts.enrollPreHandlers.length === 0
  ) {
    throw new Error(
      'proctoringRoutes requires non-empty studentAttemptPreHandlers and enrollPreHandlers when real dependencies are supplied',
    );
  }

  const db = opts.db;
  const sqlite = opts.sqlite;
  const env = opts.env;
  const faceVerifier = opts.faceVerifier;
  const evidenceStorage = opts.evidenceStorage;
  const nonceStore = opts.nonceStore;
  const spotCheckScheduler = opts.spotCheckScheduler ?? new SpotCheckScheduler({ db });
  const cohortRing = opts.cohortRing ?? new CohortCorrelationRing();
  const nowFn = opts.nowFn ?? (() => Date.now());
  const basePreHandlers = opts.studentAttemptPreHandlers;
  const enrollPreHandlers = opts.enrollPreHandlers;

  const enrollRetries = new Map<string, number>();
  // Shared with GET /sync via opts.heartbeatSeqStore so F5 reloads resume at exact lastAcceptedSeq
  const lastHeartbeatSeq = opts.heartbeatSeqStore ?? new Map<string, number>();

  function getLastAcceptedHeartbeatSeq(attemptId: string): number {
    return lastHeartbeatSeq.get(attemptId) ?? 0;
  }

  // 1) POST /api/attempts/:id/enroll
  app.post<{ Params: { id: string } }>(
    '/api/attempts/:id/enroll',
    {
      preHandler: enrollPreHandlers,
      config: { rateLimit: { max: 10, timeWindow: '1 minute', keyGenerator: rateLimitKeyBySessionOrIp } },
    },
    async (req, reply) => {
      const parsed = EnrollRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          details: parsed.error.flatten(),
        });
      }

      if (hasPathTraversal(parsed.data.enrolledDeviceId)) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          message: 'Invalid enrolledDeviceId',
        });
      }

      const decoded = decodeAndValidateWebp(parsed.data.frameWebpBase64);
      if (!decoded.ok) {
        return reply.code(400).send({ error: ERROR_CODES.INVALID_IMAGE, message: decoded.message });
      }

      const attemptId = req.params.id;
      const attempt = db.select().from(attempts).where(eq(attempts.id, attemptId)).get();
      if (!attempt) {
        return reply.code(404).send({ error: ERROR_CODES.NOT_FOUND, message: 'Attempt not found' });
      }
      if (attempt.status !== 'CONSENTED') {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: `Attempt must be CONSENTED to enroll (current: ${attempt.status})`,
        });
      }

      const exam = db.select().from(exams).where(eq(exams.id, attempt.examId)).get();
      const student = db.select().from(users).where(eq(users.id, attempt.studentId)).get();
      if (!exam || !student) {
        return reply
          .code(404)
          .send({ error: ERROR_CODES.NOT_FOUND, message: 'Exam or student not found' });
      }
      if (!student.erpPhotoPath) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          message: 'Student has no ERP reference photo configured',
        });
      }

      const now = nowFn();
      if (exam.status !== 'ACTIVE' || now < exam.startsAt || now >= exam.endsAt) {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Exam is not currently open',
        });
      }

      let verifyRes: Awaited<ReturnType<ServerFaceVerifier['verifyEnrollment']>>;
      try {
        verifyRes = await faceVerifier.verifyEnrollment({
          enrollmentWebp: decoded.buffer,
          erpPhotoPath: student.erpPhotoPath,
        });
      } catch (err) {
        if (isClientImageDecodeError(err)) {
          return reply.code(400).send({
            error: ERROR_CODES.INVALID_IMAGE,
            message: err instanceof Error ? err.message : 'Corrupt or unreadable WebP image',
          });
        }
        throw err;
      }

      if (verifyRes.band === 'INVALID_FACE_COUNT' || !verifyRes.enrollmentEmbedding) {
        return reply.code(400).send({
          error: ERROR_CODES.INVALID_IMAGE,
          message: `Expected exactly 1 face during enrollment (detected ${verifyRes.serverFaceCount})`,
          serverFaceCount: verifyRes.serverFaceCount,
        });
      }

      // 3-band ERP policy: allow up to 2 retries on MISMATCH_HARD before proceeding with HARD flag
      if (verifyRes.band === 'MISMATCH_HARD') {
        const usedRetries = enrollRetries.get(attemptId) ?? 0;
        if (usedRetries < SCORING_CONFIG_V1.erpEnrollmentMaxRetries) {
          enrollRetries.set(attemptId, usedRetries + 1);
          return reply.code(200).send({
            attemptId,
            status: 'CONSENTED',
            erpBand: 'MISMATCH_HARD',
            retryRemaining: SCORING_CONFIG_V1.erpEnrollmentMaxRetries - (usedRetries + 1),
          });
        }
      }

      const savedAsset = await evidenceStorage.saveEncryptedEvidence({
        attemptId,
        kind: 'ENROLLMENT',
        priorityRank: 1,
        reason: 'enrollment_anchor',
        webpBuffer: decoded.buffer,
        capturedAt: now,
      });

      const startedAt = now;
      const endsAt = Math.min(exam.endsAt, now + exam.durationMin * 60_000);
      const beaconToken = crypto
        .createHmac('sha256', env.BEACON_HMAC_SECRET)
        .update(`${attemptId}:${attempt.activeSessionId}`)
        .digest('hex');
      const beaconSecretHash = crypto.createHash('sha256').update(beaconToken).digest('hex');

      // Atomic CAS transition: CONSENTED -> IN_PROGRESS (guards against parallel double-enroll)
      let transitioned = false;
      const commitEnroll = sqlite.transaction(() => {
        const cas = sqlite
          .prepare(
            `UPDATE attempts
             SET status = 'IN_PROGRESS',
                 started_at = ?,
                 ends_at = ?,
                 enrollment_photo_asset_id = ?,
                 enrollment_embedding_json = ?,
                 erp_match_cosine = ?,
                 server_mean_luma = ?,
                 enrolled_device_id = ?,
                 baseline_metrics_json = ?,
                 beacon_secret_hash = ?
             WHERE id = ? AND status = 'CONSENTED'`,
          )
          .run(
            startedAt,
            endsAt,
            savedAsset.assetId,
            JSON.stringify(verifyRes.enrollmentEmbedding),
            verifyRes.erpMatchCosine,
            verifyRes.serverMeanLuma,
            parsed.data.enrolledDeviceId,
            JSON.stringify(parsed.data.baselineMetrics),
            beaconSecretHash,
            attemptId,
          );

        if (cas.changes !== 1) {
          return;
        }
        transitioned = true;

        if (verifyRes.band === 'LOW_CONFIDENCE_AMBER') {
          insertServerViolationInsideTx(db, {
            attemptId,
            eventType: 'erp_low_confidence_match',
            severity: 'SOFT',
            nowMs: now,
            rawMetrics: {
              erpMatchCosine: verifyRes.erpMatchCosine,
              serverMeanLuma: verifyRes.serverMeanLuma,
            },
          });
        } else if (verifyRes.band === 'MISMATCH_HARD') {
          insertServerViolationInsideTx(db, {
            attemptId,
            eventType: 'erp_enrollment_mismatch',
            severity: 'HARD',
            nowMs: now,
            rawMetrics: {
              erpMatchCosine: verifyRes.erpMatchCosine,
              serverMeanLuma: verifyRes.serverMeanLuma,
            },
          });
        }
      });
      commitEnroll.immediate();

      if (!transitioned) {
        // Remove orphaned evidence_assets row and .enc blob from the losing concurrent enroll
        await cleanupOrphanedEvidenceAsset(sqlite, env.EVIDENCE_DIR, savedAsset.assetId);
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Attempt was already enrolled concurrently',
        });
      }

      const challengeNonce = nonceStore.issueNonce(attemptId);
      lastHeartbeatSeq.set(attemptId, 0);
      enrollRetries.delete(attemptId);
      spotCheckScheduler.initScheduleForAttempt(attemptId, startedAt, endsAt);

      return reply.code(200).send({
        attemptId,
        status: 'IN_PROGRESS',
        erpBand: verifyRes.band,
        endsAt,
        beaconToken,
        challengeNonce,
        lastAcceptedSeq: 0,
        enrollmentEmbedding: verifyRes.enrollmentEmbedding,
        accommodationFlags: parseAccommodationsSafe(attempt.accommodationJson),
      });
    },
  );

  // 2) POST /api/attempts/:id/heartbeat (synchronous SQLite WAL tx — zero 60s RAM buffer)
  app.post<{ Params: { id: string } }>(
    '/api/attempts/:id/heartbeat',
    {
      preHandler: basePreHandlers,
      bodyLimit: SCORING_CONFIG_V1.maxHeartbeatPayloadBytes,
      config: { rateLimit: { max: 20, timeWindow: '1 minute', keyGenerator: rateLimitKeyBySessionOrIp } },
    },
    async (req, reply) => {
      const parsed = HeartbeatRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          details: parsed.error.flatten(),
        });
      }

      const attemptId = req.params.id;
      const attempt = db.select().from(attempts).where(eq(attempts.id, attemptId)).get();
      if (!attempt) {
        return reply.code(404).send({ error: ERROR_CODES.NOT_FOUND, message: 'Attempt not found' });
      }
      if (attempt.status !== 'IN_PROGRESS') {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: `Heartbeat rejected for status ${attempt.status}`,
        });
      }

      const now = nowFn();
      const { seq, challengeNonce, events } = parsed.data;

      // 1) Validate monotonic heartbeat seq (with 1-packet Wi-Fi loss retry for seq === prevSeq + prevNonce)
      const prevSeq = getLastAcceptedHeartbeatSeq(attemptId);
      if (seq < prevSeq) {
        insertServerViolationAtomic(db, sqlite, {
          attemptId,
          eventType: 'worker_or_camera_tamper',
          severity: 'HARD',
          nowMs: now,
          rawMetrics: { reason: 'heartbeat_seq_replay', seq, prevSeq },
        });
        return reply.code(409).send({
          error: ERROR_CODES.CONFLICT,
          message: `Non-monotonic heartbeat seq ${seq} (last accepted ${prevSeq})`,
        });
      }

      // If seq === prevSeq and client already holds currentNonce, they definitely received the
      // prior response so reusing prevSeq is a replay (not a lost-packet retry with prevNonce).
      const currentNonce = nonceStore.getCurrentNonce(attemptId);
      if (prevSeq > 0 && seq === prevSeq && currentNonce !== null && challengeNonce === currentNonce) {
        insertServerViolationAtomic(db, sqlite, {
          attemptId,
          eventType: 'worker_or_camera_tamper',
          severity: 'HARD',
          nowMs: now,
          rawMetrics: { reason: 'heartbeat_seq_replay', seq, prevSeq },
        });
        return reply.code(409).send({
          error: ERROR_CODES.CONFLICT,
          message: `Duplicate heartbeat seq ${seq} with current nonce`,
        });
      }

      // 2) Validate rolling 2-nonce challenge (allows 1-packet-loss fallback when seq === prevSeq with prevNonce)
      const nonceResult = nonceStore.validateAndRotateNonce(attemptId, challengeNonce);
      if (!nonceResult.valid || !nonceResult.nextNonce) {
        insertServerViolationAtomic(db, sqlite, {
          attemptId,
          eventType: 'worker_or_camera_tamper',
          severity: 'HARD',
          nowMs: now,
          rawMetrics: { reason: 'invalid_nonce_replay', seq },
        });
        return reply.code(403).send({
          error: ERROR_CODES.INVALID_NONCE,
          message: 'Heartbeat challenge nonce invalid or expired',
        });
      }

      // 3) Record heartbeat liveness in 10s cohort correlation ring
      cohortRing.recordHeartbeat(attempt.examId, attemptId, now);

      const minTs = attempt.startedAt ?? attempt.consentAcceptedAt;
      const maxTs = now + 5_000;

      // 4) Single synchronous SQLite WAL transaction (zero 60s RAM write-behind buffer)
      let issuedSpotCheck: ReturnType<SpotCheckScheduler['maybeIssueSpotCheck']>;
      const commitHeartbeat = sqlite.transaction(() => {
        const existingRows = db
          .select({
            id: violationEvents.id,
            seq: violationEvents.seq,
            eventType: violationEvents.eventType,
          })
          .from(violationEvents)
          .where(eq(violationEvents.attemptId, attemptId))
          .all();

        const existingSeqs = new Set(existingRows.map((r) => r.seq));
        const existingCount = existingRows.length;
        let cumulativeFaceMissingCount = existingRows.filter(
          (r) => r.eventType === 'face_missing',
        ).length;

        const remainingQuota = Math.max(0, SCORING_CONFIG_V1.maxEventsPerAttempt - existingCount);
        let insertedInBatch = 0;

        for (const ev of events) {
          if (insertedInBatch >= remainingQuota) break;
          if (SERVER_ONLY_EVENT_TYPES.has(ev.eventType)) continue;
          // Skip already-committed or duplicate ev.seq BEFORE counting face_missing / recording cohort
          if (existingSeqs.has(ev.seq)) continue;
          existingSeqs.add(ev.seq);

          const clampedStart = Math.max(minTs, Math.min(maxTs, ev.clientStartTs));
          const clampedEnd = Math.max(clampedStart, Math.min(maxTs, ev.clientEndTs));
          // Strict duration clamp: cannot exceed clamped [start, end] span (prevents duration spoofing)
          const clampedDuration = Math.max(0, Math.min(ev.durationMs, clampedEnd - clampedStart));

          // Determine authoritative severity BEFORE correlation check (prevents client SOFT/INFO
          // downgrade from dampening HARD-eligible face_missing or bypassing external_code_paste)
          let authoritativeSeverity: 'HARD' | 'SOFT' | 'INFO' = ev.severity;
          if (MANDATORY_HARD_CLIENT_EVENTS.has(ev.eventType)) {
            authoritativeSeverity = 'HARD';
          } else if (ALWAYS_SOFT_CLIENT_EVENTS.has(ev.eventType)) {
            authoritativeSeverity = 'SOFT';
          } else if (ev.eventType === 'face_missing') {
            cumulativeFaceMissingCount++;
            if (
              clampedDuration >= SCORING_CONFIG_V1.faceMissingHardMs ||
              cumulativeFaceMissingCount >= SCORING_CONFIG_V1.faceMissingHardCount
            ) {
              authoritativeSeverity = 'HARD';
            } else {
              authoritativeSeverity = 'SOFT';
            }
          } else if (ev.eventType === 'fullscreen_exit') {
            if (
              ev.severity === 'INFO' &&
              clampedDuration < SCORING_CONFIG_V1.accidentalEscReenterMs
            ) {
              authoritativeSeverity = 'INFO';
            } else {
              authoritativeSeverity = ev.severity === 'HARD' ? 'HARD' : 'SOFT';
            }
          } else if (NON_INFO_CLIENT_EVENTS.has(ev.eventType) && ev.severity === 'INFO') {
            authoritativeSeverity = 'SOFT';
          }

          // Only non-HARD dampenable environmental/network events enter or match the cohort ring
          let isCorrelated = false;
          if (
            authoritativeSeverity !== 'HARD' &&
            CORRELATION_DAMPENABLE_EVENTS.has(ev.eventType)
          ) {
            cohortRing.recordEvent(attempt.examId, attemptId, ev.eventType, now);
            isCorrelated = cohortRing.isCorrelatedArtifact(attempt.examId, ev.eventType, now);
          }

          db.insert(violationEvents)
            .values({
              id: crypto.randomUUID(),
              attemptId,
              seq: ev.seq,
              source: 'CLIENT',
              eventType: ev.eventType,
              severity: authoritativeSeverity,
              clientStartTs: clampedStart,
              clientEndTs: clampedEnd,
              serverReceivedAt: now,
              durationMs: clampedDuration,
              peakConfidence: ev.peakConfidence,
              rawMetricsJson: JSON.stringify(ev.rawMetrics ?? {}),
              isCorrelatedArtifact: isCorrelated,
            })
            .onConflictDoNothing()
            .run();
          insertedInBatch++;
        }

        const missedIds = spotCheckScheduler.expireOverdueSpotChecks(attemptId, now);
        for (const missedId of missedIds) {
          insertServerViolationInsideTx(db, {
            attemptId,
            eventType: 'server_spot_check_fail',
            severity: 'HARD',
            nowMs: now,
            rawMetrics: { reason: 'spot_check_missed', spotCheckId: missedId },
          });
        }

        if (attempt.startedAt !== null && attempt.endsAt !== null) {
          issuedSpotCheck = spotCheckScheduler.maybeIssueSpotCheck({
            attemptId,
            startedAt: attempt.startedAt,
            endsAt: attempt.endsAt,
            serverMeanLuma: attempt.serverMeanLuma,
            nowMs: now,
          });
        }
      });
      commitHeartbeat.immediate();

      lastHeartbeatSeq.set(attemptId, seq);

      return reply.code(200).send({
        nextChallengeNonce: nonceResult.nextNonce,
        serverTime: now,
        ...(issuedSpotCheck ? { spotCheck: issuedSpotCheck } : {}),
      });
    },
  );

  // 3) POST /api/attempts/:id/spot-check
  app.post<{ Params: { id: string } }>(
    '/api/attempts/:id/spot-check',
    {
      preHandler: basePreHandlers,
      config: { rateLimit: { max: 10, timeWindow: '1 minute', keyGenerator: rateLimitKeyBySessionOrIp } },
    },
    async (req, reply) => {
      const parsed = SpotCheckRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          details: parsed.error.flatten(),
        });
      }

      const primaryDecoded = decodeAndValidateWebp(parsed.data.primaryWebpBase64);
      if (!primaryDecoded.ok) {
        return reply
          .code(400)
          .send({ error: ERROR_CODES.INVALID_IMAGE, message: primaryDecoded.message });
      }

      let tintBuffer: Buffer | undefined;
      if (parsed.data.tintWebpBase64 !== undefined) {
        const tintDecoded = decodeAndValidateWebp(parsed.data.tintWebpBase64);
        if (!tintDecoded.ok) {
          return reply
            .code(400)
            .send({ error: ERROR_CODES.INVALID_IMAGE, message: tintDecoded.message });
        }
        tintBuffer = tintDecoded.buffer;
      }

      const attemptId = req.params.id;
      const attempt = db.select().from(attempts).where(eq(attempts.id, attemptId)).get();
      if (!attempt || attempt.status !== 'IN_PROGRESS') {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Attempt is not IN_PROGRESS',
        });
      }

      const pendingCheck = db
        .select()
        .from(spotChecks)
        .where(
          and(
            eq(spotChecks.attemptId, attemptId),
            eq(spotChecks.nonce, parsed.data.nonce),
            eq(spotChecks.status, 'PENDING'),
          ),
        )
        .get();

      if (!pendingCheck) {
        return reply.code(404).send({
          error: ERROR_CODES.NOT_FOUND,
          message: 'Pending spot-check nonce not found',
        });
      }

      const now = nowFn();
      const student = db.select().from(users).where(eq(users.id, attempt.studentId)).get();
      if (!student?.erpPhotoPath || !attempt.enrollmentEmbeddingJson) {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Attempt missing enrollment embedding or ERP photo',
        });
      }

      // Atomically claim the on-time PENDING spot-check BEFORE awaiting async ONNX verification
      // so a concurrent heartbeat cannot mark an on-time submission as MISSED mid-inference.
      const claimSpotCheckTx = sqlite.transaction((): 'CLAIMED' | 'EXPIRED' | 'CONFLICT' => {
        if (now > pendingCheck.deadlineAt) {
          const missCas = sqlite
            .prepare(
              `UPDATE spot_checks
               SET status = 'MISSED', responded_at = ?
               WHERE id = ? AND status = 'PENDING' AND responded_at IS NULL`,
            )
            .run(now, pendingCheck.id);
          if (missCas.changes === 1) {
            insertServerViolationInsideTx(db, {
              attemptId,
              eventType: 'server_spot_check_fail',
              severity: 'HARD',
              nowMs: now,
              rawMetrics: {
                reason: 'spot_check_deadline_exceeded',
                spotCheckId: pendingCheck.id,
              },
            });
          }
          return 'EXPIRED';
        }

        const claimCas = sqlite
          .prepare(
            `UPDATE spot_checks
             SET responded_at = ?
             WHERE id = ? AND status = 'PENDING' AND responded_at IS NULL AND deadline_at >= ?`,
          )
          .run(now, pendingCheck.id, now);
        return claimCas.changes === 1 ? 'CLAIMED' : 'CONFLICT';
      });
      const claimOutcome = claimSpotCheckTx.immediate();

      if (claimOutcome === 'EXPIRED') {
        return reply.code(409).send({
          error: ERROR_CODES.CONFLICT,
          message: 'Spot-check deadline exceeded',
        });
      }
      if (claimOutcome !== 'CLAIMED') {
        return reply.code(409).send({
          error: ERROR_CODES.CONFLICT,
          message: 'Spot-check is already being processed or settled',
        });
      }

      const enrollmentEmbedding = JSON.parse(attempt.enrollmentEmbeddingJson) as number[];
      let verifyRes: Awaited<ReturnType<ServerFaceVerifier['verifySpotCheck']>>;
      let savedAsset: Awaited<ReturnType<EvidenceStorageService['saveEncryptedEvidence']>>;
      try {
        verifyRes = await faceVerifier.verifySpotCheck({
          primaryWebp: primaryDecoded.buffer,
          tintWebp: tintBuffer,
          enrollmentEmbedding,
          erpPhotoPath: student.erpPhotoPath,
          livenessType: pendingCheck.livenessType,
        });

        savedAsset = await evidenceStorage.saveEncryptedEvidence({
          attemptId,
          kind: 'SPOT_CHECK',
          priorityRank: 1,
          reason: `spot_check_${pendingCheck.livenessType.toLowerCase()}`,
          webpBuffer: primaryDecoded.buffer,
          capturedAt: now,
        });
      } catch (err) {
        // Release claim on unexpected verification/storage failure so the row never stays stuck
        sqlite
          .transaction(() => {
            sqlite
              .prepare(
                `UPDATE spot_checks SET responded_at = NULL WHERE id = ? AND status = 'PENDING' AND responded_at = ?`,
              )
              .run(pendingCheck.id, now);
          })
          .immediate();
        if (isClientImageDecodeError(err)) {
          return reply.code(400).send({
            error: ERROR_CODES.INVALID_IMAGE,
            message: err instanceof Error ? err.message : 'Corrupt or unreadable WebP image',
          });
        }
        throw err;
      }

      let updated = false;
      sqlite
        .transaction(() => {
          const cas = sqlite
            .prepare(
              `UPDATE spot_checks
               SET server_face_count = ?,
                   server_cosine_enroll = ?,
                   server_cosine_erp = ?,
                   liveness_delta_face = ?,
                   liveness_delta_bg = ?,
                   status = ?,
                   asset_id = ?
               WHERE id = ? AND status = 'PENDING' AND responded_at = ?`,
            )
            .run(
              verifyRes.serverFaceCount,
              verifyRes.serverCosineEnroll,
              verifyRes.serverCosineErp,
              verifyRes.livenessDeltaFace,
              verifyRes.livenessDeltaBg,
              verifyRes.status,
              savedAsset.assetId,
              pendingCheck.id,
              now,
            );

          if (cas.changes !== 1) {
            return;
          }
          updated = true;

          if (verifyRes.status === 'FAIL') {
            insertServerViolationInsideTx(db, {
              attemptId,
              eventType: 'server_spot_check_fail',
              severity: 'HARD',
              nowMs: now,
              rawMetrics: {
                spotCheckId: pendingCheck.id,
                serverFaceCount: verifyRes.serverFaceCount,
                serverCosineEnroll: verifyRes.serverCosineEnroll,
                reasons: verifyRes.reasons,
              },
            });
          }

          // Solo luminance low delta returns status='PASS' with reason 'liveness_luminance_low_delta'
          // -> log SOFT P5 event so triageEvaluator routes solo -> AMBER and corroborated -> RED.
          if (verifyRes.reasons.includes('liveness_luminance_low_delta')) {
            insertServerViolationInsideTx(db, {
              attemptId,
              eventType: 'liveness_luminance_low_delta',
              severity: 'SOFT',
              nowMs: now,
              rawMetrics: {
                spotCheckId: pendingCheck.id,
                livenessDeltaFace: verifyRes.livenessDeltaFace,
                livenessDeltaBg: verifyRes.livenessDeltaBg,
              },
            });
          }
        })
        .immediate();

      if (!updated) {
        await cleanupOrphanedEvidenceAsset(sqlite, env.EVIDENCE_DIR, savedAsset.assetId);
        return reply.code(409).send({
          error: ERROR_CODES.CONFLICT,
          message: 'Spot-check was already processed concurrently',
        });
      }

      return reply.code(200).send({
        spotCheckId: pendingCheck.id,
        status: verifyRes.status,
        reasons: verifyRes.reasons,
      });
    },
  );

  // 4) PUT /api/attempts/:id/evidence (JSON base64 WebP only)
  app.put<{ Params: { id: string } }>(
    '/api/attempts/:id/evidence',
    {
      preHandler: basePreHandlers,
      config: { rateLimit: { max: 20, timeWindow: '1 minute', keyGenerator: rateLimitKeyBySessionOrIp } },
    },
    async (req, reply) => {
      const parsed = EvidenceUploadRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          details: parsed.error.flatten(),
        });
      }

      if (
        hasPathTraversal(parsed.data.reason) ||
        (parsed.data.eventId !== undefined && hasPathTraversal(parsed.data.eventId))
      ) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          message: 'Path traversal characters are forbidden in reason/eventId',
        });
      }

      const decoded = decodeAndValidateWebp(parsed.data.frameWebpBase64);
      if (!decoded.ok) {
        return reply.code(400).send({ error: ERROR_CODES.INVALID_IMAGE, message: decoded.message });
      }

      const attemptId = req.params.id;
      const attempt = db.select().from(attempts).where(eq(attempts.id, attemptId)).get();
      if (!attempt || attempt.status !== 'IN_PROGRESS') {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Attempt is not IN_PROGRESS',
        });
      }

      // Verify optional eventId belongs to this attempt so FK violations return 400, not 500
      if (parsed.data.eventId !== undefined) {
        const evRow = db
          .select({ id: violationEvents.id })
          .from(violationEvents)
          .where(
            and(
              eq(violationEvents.id, parsed.data.eventId),
              eq(violationEvents.attemptId, attemptId),
            ),
          )
          .get();
        if (!evRow) {
          return reply.code(400).send({
            error: ERROR_CODES.VALIDATION_ERROR,
            message: 'Referenced eventId does not exist for this attempt',
          });
        }
      }

      const now = nowFn();
      const minCaptureTs = attempt.startedAt ?? attempt.consentAcceptedAt;
      // Clamp client capturedAt to [startedAt, now + 5_000] so an attacker cannot backdate
      // capturedAt to 1970 and trigger premature DPDP 30-day evidence expiration!
      const safeCapturedAt = Math.max(minCaptureTs, Math.min(now + 5_000, parsed.data.capturedAt));

      try {
        const saved = await evidenceStorage.saveEncryptedEvidence({
          attemptId,
          eventId: parsed.data.eventId ?? null,
          kind: 'EVENT',
          priorityRank: parsed.data.priorityRank,
          reason: parsed.data.reason,
          webpBuffer: decoded.buffer,
          capturedAt: safeCapturedAt,
        });

        return reply.code(200).send(saved);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Failed to store evidence';
        if (msg.includes('EVENT_SNAPSHOT_CAP_REACHED') || msg.includes('LEGAL_HOLD_ACTIVE')) {
          return reply.code(409).send({ error: ERROR_CODES.CONFLICT, message: msg });
        }
        return reply.code(400).send({ error: ERROR_CODES.INVALID_IMAGE, message: msg });
      }
    },
  );
};
