import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import Fastify from 'fastify';
import { eq } from 'drizzle-orm';
import { afterEach, describe, expect, it } from 'vitest';
import { openDatabase } from '../db/index.js';
import { attempts, courses, exams, sessions, users, violationEvents } from '../db/schema.js';
import { loadEnv } from '../env.js';
import { OnnxServerFaceVerifier } from '../services/serverFaceVerifier.js';
import {
  CohortCorrelationRing,
  SpotCheckScheduler,
  createHeartbeatNonceStore,
} from '../services/spotCheckScheduler.js';
import { createEvidenceStorageService } from '../services/storage.js';
import { createTriageEvaluator } from '../services/triageEvaluator.js';
import { proctoringRoutes } from './proctoring.js';

const ROOT_DIR = path.resolve(process.cwd());
const FIXTURES_DIR = path.join(ROOT_DIR, 'data/fixtures');
const MODELS_DIR = path.join(ROOT_DIR, 'apps/api/models');

const hasRealMlFixtures =
  fs.existsSync(path.join(MODELS_DIR, 'face_detection_yunet_2023mar.onnx')) &&
  fs.existsSync(path.join(MODELS_DIR, 'face_recognition_sface_2021dec_int8.onnx')) &&
  fs.existsSync(path.join(FIXTURES_DIR, 'personA_1.webp')) &&
  fs.existsSync(path.join(FIXTURES_DIR, 'personA_2.webp')) &&
  fs.existsSync(path.join(FIXTURES_DIR, 'personB_1.webp'));

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fsPromises.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});

describe.skipIf(!hasRealMlFixtures)(
  'proctoringRoutes (end-to-end with real SQLite + real ONNX + real AES-256-GCM)',
  () => {
    it('runs full flow: /enroll -> /heartbeat (clock clamp + nonce replay) -> /evidence -> /spot-check -> triage', async () => {
      const tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'proctor-routes-test-'));
      tempDirs.push(tmpDir);

      const env = loadEnv({
        NODE_ENV: 'test',
        SQLITE_DB_PATH: ':memory:',
        EVIDENCE_DIR: tmpDir,
      });
      const { db, sqlite } = openDatabase(':memory:');
      let fakeNow = 1_700_000_000_000;

      db.insert(users)
        .values([
          {
            id: 'prof-1',
            role: 'PROFESSOR',
            enrollmentNo: 'P1',
            name: 'Prof',
            email: 'prof@test.edu',
            passwordHash: 'h',
            dobSource: 'ERP_VERIFIED',
            isAdultVerified: true,
            createdAt: fakeNow,
          },
          {
            id: 'stu-1',
            role: 'STUDENT',
            enrollmentNo: 'S1',
            name: 'Student A',
            email: 'stu@test.edu',
            passwordHash: 'h',
            dobSource: 'ERP_VERIFIED',
            isAdultVerified: true,
            erpPhotoPath: path.join(FIXTURES_DIR, 'personA_2.webp'),
            createdAt: fakeNow,
          },
        ])
        .run();

      db.insert(sessions)
        .values({
          id: 'sess-1',
          userId: 'stu-1',
          tokenHash: 'tok-1',
          ipPrefix: '127.0.0',
          userAgentHash: 'ua',
          createdAt: fakeNow,
          expiresAt: fakeNow + 3600_000,
        })
        .run();

      db.insert(courses)
        .values({ id: 'c1', code: 'CS101', title: 'CS', professorId: 'prof-1' })
        .run();

      db.insert(exams)
        .values({
          id: 'exam-1',
          courseId: 'c1',
          title: 'Midterm',
          status: 'ACTIVE',
          startsAt: fakeNow - 60_000,
          endsAt: fakeNow + 3600_000,
          durationMin: 60,
          createdAt: fakeNow,
        })
        .run();

      db.insert(attempts)
        .values({
          id: 'att-1',
          examId: 'exam-1',
          studentId: 'stu-1',
          status: 'CONSENTED',
          activeSessionId: 'sess-1',
          questionOrderSeed: 'seed-1',
          consentAcceptedAt: fakeNow,
          consentVersion: 'v1',
          consentIpHash: 'ip',
        })
        .run();

      const faceVerifier = new OnnxServerFaceVerifier();
      const evidenceStorage = createEvidenceStorageService({
        db,
        sqlite,
        evidenceDir: tmpDir,
        encKeyV1Hex: env.EVIDENCE_ENC_KEY_V1,
      });
      const nonceStore = createHeartbeatNonceStore();
      const spotCheckScheduler = new SpotCheckScheduler({ db, randomFn: () => 0.1 });
      const cohortRing = new CohortCorrelationRing();
      const evaluateAttempt = createTriageEvaluator({ db });

      const app = Fastify({ logger: false, bodyLimit: 256 * 1024 });
      const testAuthPreHandler = async () => {};
      await app.register(proctoringRoutes, {
        db,
        sqlite,
        env,
        faceVerifier,
        evidenceStorage,
        nonceStore,
        spotCheckScheduler,
        cohortRing,
        studentAttemptPreHandlers: [testAuthPreHandler],
        enrollPreHandlers: [testAuthPreHandler],
        nowFn: () => fakeNow,
      });

      try {
        const a1Webp = await fsPromises.readFile(path.join(FIXTURES_DIR, 'personA_1.webp'));
        const a2Webp = await fsPromises.readFile(path.join(FIXTURES_DIR, 'personA_2.webp'));

        // 1) Enroll with real face matching ERP photo
        const enrollRes = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-1/enroll',
          payload: {
            frameWebpBase64: a1Webp.toString('base64'),
            baselineMetrics: { baseYaw: 0, basePitch: 0, noiseFloorDb: -50 },
            enrolledDeviceId: 'cam-1',
          },
        });
        expect(enrollRes.statusCode).toBe(200);
        const enrollBody = enrollRes.json();
        expect(enrollBody.status).toBe('IN_PROGRESS');
        expect(enrollBody.erpBand).toBe('VERIFIED');
        expect(enrollBody.challengeNonce).toBeTruthy();
        expect(enrollBody.enrollmentEmbedding).toHaveLength(128);

        // 2) Heartbeat with backdated clientStartTs -> clamped to startedAt
        fakeNow += 10_000;
        const hb1 = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-1/heartbeat',
          payload: {
            seq: 1,
            challengeNonce: enrollBody.challengeNonce,
            events: [
              {
                seq: 1,
                eventType: 'head_away',
                severity: 'SOFT',
                clientStartTs: fakeNow - 999_999, // spoofed backdated timestamp!
                clientEndTs: fakeNow + 999_999, // spoofed future timestamp!
                durationMs: 4500,
                peakConfidence: 0.9,
                rawMetrics: {},
              },
            ],
          },
        });
        expect(hb1.statusCode).toBe(200);
        const hb1Body = hb1.json();
        expect(hb1Body.nextChallengeNonce).toBeTruthy();

        const storedEv = db
          .select()
          .from(violationEvents)
          .where(eq(violationEvents.attemptId, 'att-1'))
          .get()!;
        expect(storedEv.clientStartTs).toBeGreaterThanOrEqual(1_700_000_000_000);
        expect(storedEv.clientEndTs).toBeLessThanOrEqual(fakeNow + 5_000);

        // 3) Upload encrypted evidence frame via PUT /evidence
        const evRes = await app.inject({
          method: 'PUT',
          url: '/api/attempts/att-1/evidence',
          payload: {
            reason: 'head_away',
            priorityRank: 5,
            frameWebpBase64: a2Webp.toString('base64'),
            capturedAt: fakeNow,
          },
        });
        expect(evRes.statusCode).toBe(200);
        const evBody = evRes.json();
        const decrypted = await evidenceStorage.readDecryptedEvidence(evBody.assetId);
        expect(decrypted.webpBuffer.equals(a2Webp)).toBe(true);

        // 4) Advance time past first scheduled spot-check -> heartbeat issues SCREEN_LUMINANCE (serverMeanLuma ~77 < 140)
        fakeNow += 1_500_000;
        const hb2 = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-1/heartbeat',
          payload: {
            seq: 2,
            challengeNonce: hb1Body.nextChallengeNonce,
            events: [],
          },
        });
        expect(hb2.statusCode).toBe(200);
        const hb2Body = hb2.json();
        expect(hb2Body.spotCheck).toBeDefined();
        expect(hb2Body.spotCheck.livenessType).toBe('SCREEN_LUMINANCE');

        // 5) Submit spot-check with identical frame (static photo spoof) -> logs SOFT liveness_luminance_low_delta -> AMBER
        fakeNow += 1_000;
        const scRes = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-1/spot-check',
          payload: {
            nonce: hb2Body.spotCheck.nonce,
            primaryWebpBase64: a2Webp.toString('base64'),
            tintWebpBase64: a2Webp.toString('base64'),
          },
        });
        expect(scRes.statusCode).toBe(200);
        expect(scRes.json().reasons).toContain('liveness_luminance_low_delta');

        // Triage should now be AMBER (solo liveness_luminance_low_delta + 1 head_away)
        expect(evaluateAttempt('att-1').triageBucket).toBe('AMBER');

        // 6) Replaying old seq=1 must fail with 409 and log HARD worker_or_camera_tamper -> RED
        const replayRes = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-1/heartbeat',
          payload: {
            seq: 1,
            challengeNonce: hb2Body.nextChallengeNonce,
            events: [],
          },
        });
        expect(replayRes.statusCode).toBe(409);
        expect(evaluateAttempt('att-1').triageBucket).toBe('RED');
      } finally {
        await app.close();
        sqlite.close();
      }
    });

    it('fails closed at registration if real dependencies are passed without auth/ownership preHandlers', async () => {
      const tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'proctor-failclosed-'));
      tempDirs.push(tmpDir);
      const env = loadEnv({ NODE_ENV: 'test', SQLITE_DB_PATH: ':memory:', EVIDENCE_DIR: tmpDir });
      const { db, sqlite } = openDatabase(':memory:');
      const app = Fastify({ logger: false });
      try {
        await expect(
          app.register(proctoringRoutes, {
            db,
            sqlite,
            env,
            faceVerifier: new OnnxServerFaceVerifier(),
            evidenceStorage: createEvidenceStorageService({
              db,
              sqlite,
              evidenceDir: tmpDir,
              encKeyV1Hex: env.EVIDENCE_ENC_KEY_V1,
            }),
            nonceStore: createHeartbeatNonceStore(),
          }),
        ).rejects.toThrow(/requires non-empty studentAttemptPreHandlers and enrollPreHandlers/);
      } finally {
        await app.close();
        sqlite.close();
      }
    });

    it('shares heartbeatSeqStore across routes, recovers seq from SQLite on restart, deduplicates ev.seq before face_missing counting, and supports 1-packet Wi-Fi loss retry', async () => {
      const tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'proctor-yug-fixes-'));
      tempDirs.push(tmpDir);

      const env = loadEnv({
        NODE_ENV: 'test',
        SQLITE_DB_PATH: ':memory:',
        EVIDENCE_DIR: tmpDir,
      });
      const { db, sqlite } = openDatabase(':memory:');
      let fakeNow = 1_710_000_000_000;

      db.insert(users)
        .values([
          {
            id: 'prof-r',
            role: 'PROFESSOR',
            enrollmentNo: 'PR1',
            name: 'Prof',
            email: 'pr@test.edu',
            passwordHash: 'h',
            dobSource: 'ERP_VERIFIED',
            isAdultVerified: true,
            createdAt: fakeNow,
          },
          {
            id: 'stu-r',
            role: 'STUDENT',
            enrollmentNo: 'SR1',
            name: 'Student R',
            email: 'sr@test.edu',
            passwordHash: 'h',
            dobSource: 'ERP_VERIFIED',
            isAdultVerified: true,
            erpPhotoPath: path.join(FIXTURES_DIR, 'personA_2.webp'),
            createdAt: fakeNow,
          },
        ])
        .run();

      db.insert(sessions)
        .values({
          id: 'sess-r',
          userId: 'stu-r',
          tokenHash: 'tok-r',
          ipPrefix: '127.0.0',
          userAgentHash: 'ua',
          createdAt: fakeNow,
          expiresAt: fakeNow + 3_600_000,
        })
        .run();

      db.insert(courses)
        .values({ id: 'cr1', code: 'CS102', title: 'CS2', professorId: 'prof-r' })
        .run();

      db.insert(exams)
        .values({
          id: 'exam-r',
          courseId: 'cr1',
          title: 'Final',
          status: 'ACTIVE',
          startsAt: fakeNow - 60_000,
          endsAt: fakeNow + 3_600_000,
          durationMin: 60,
          createdAt: fakeNow,
        })
        .run();

      db.insert(attempts)
        .values({
          id: 'att-r',
          examId: 'exam-r',
          studentId: 'stu-r',
          status: 'CONSENTED',
          activeSessionId: 'sess-r',
          questionOrderSeed: 'seed-r',
          consentAcceptedAt: fakeNow,
          consentVersion: 'v1',
          consentIpHash: 'ip',
        })
        .run();

      const faceVerifier = new OnnxServerFaceVerifier();
      const evidenceStorage = createEvidenceStorageService({
        db,
        sqlite,
        evidenceDir: tmpDir,
        encKeyV1Hex: env.EVIDENCE_ENC_KEY_V1,
      });
      const nonceStore = createHeartbeatNonceStore();
      const spotCheckScheduler = new SpotCheckScheduler({ db, randomFn: () => 0.1 });
      const cohortRing = new CohortCorrelationRing();
      const heartbeatSeqStore = new Map<string, number>();
      const evaluateAttempt = createTriageEvaluator({ db });

      const app = Fastify({ logger: false, bodyLimit: 256 * 1024 });
      const guard = async () => {};
      await app.register(proctoringRoutes, {
        db,
        sqlite,
        env,
        faceVerifier,
        evidenceStorage,
        nonceStore,
        spotCheckScheduler,
        cohortRing,
        heartbeatSeqStore,
        studentAttemptPreHandlers: [guard],
        enrollPreHandlers: [guard],
        nowFn: () => fakeNow,
      });

      try {
        const a1Webp = await fsPromises.readFile(path.join(FIXTURES_DIR, 'personA_1.webp'));

        // Corrupt fake-header WebP on /enroll -> clean 400 INVALID_IMAGE (not 500)
        const corruptWebp = Buffer.from('RIFF\x00\x00\x00\x00WEBPcorrupt', 'binary');
        const badEnroll = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-r/enroll',
          payload: {
            frameWebpBase64: corruptWebp.toString('base64'),
            baselineMetrics: { baseYaw: 0, basePitch: 0, noiseFloorDb: -50 },
            enrolledDeviceId: 'cam-r',
          },
        });
        expect(badEnroll.statusCode).toBe(400);
        expect(badEnroll.json().error).toBe('INVALID_IMAGE');

        // Real enrollment succeeds and initializes shared heartbeatSeqStore to 0
        const enrollRes = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-r/enroll',
          payload: {
            frameWebpBase64: a1Webp.toString('base64'),
            baselineMetrics: { baseYaw: 0, basePitch: 0, noiseFloorDb: -50 },
            enrolledDeviceId: 'cam-r',
          },
        });
        expect(enrollRes.statusCode).toBe(200);
        const n1 = enrollRes.json().challengeNonce as string;
        expect(heartbeatSeqStore.get('att-r')).toBe(0);

        // Advance time so hb1 issues a PENDING spot-check AND sends a 9s face_missing event (seq=1)
        // plus an in-batch duplicate of seq=1 (must NOT inflate face_missing count)
        fakeNow += 1_500_000;
        const fmEvent = {
          seq: 1,
          eventType: 'face_missing',
          severity: 'SOFT' as const,
          clientStartTs: fakeNow - 9_000,
          clientEndTs: fakeNow,
          durationMs: 9_000,
          peakConfidence: 0.9,
          rawMetrics: {},
        };
        const hb1 = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-r/heartbeat',
          payload: {
            seq: 1,
            challengeNonce: n1,
            events: [fmEvent, fmEvent, fmEvent],
          },
        });
        expect(hb1.statusCode).toBe(200);
        const hb1Body = hb1.json();
        expect(heartbeatSeqStore.get('att-r')).toBe(1);
        expect(hb1Body.spotCheck).toBeDefined();

        // Simulate 1-packet Wi-Fi response loss: client retries exact (seq=1, prevNonce=n1, events=[fmEvent])
        fakeNow += 2_000;
        const hb1Retry = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-r/heartbeat',
          payload: {
            seq: 1,
            challengeNonce: n1,
            events: [fmEvent],
          },
        });
        expect(hb1Retry.statusCode).toBe(200);
        const hb1RetryBody = hb1Retry.json();
        const n3 = hb1RetryBody.nextChallengeNonce as string;
        expect(n3).toBeTruthy();
        expect(n3).not.toBe(hb1Body.nextChallengeNonce);
        // Pending spot-check is cleanly re-sent with remaining deadline (not reset)
        expect(hb1RetryBody.spotCheck.nonce).toBe(hb1Body.spotCheck.nonce);
        expect(hb1RetryBody.spotCheck.deadlineMs).toBeLessThan(hb1Body.spotCheck.deadlineMs);

        // Duplicate ev.seq was skipped before counting: still only 1 SOFT face_missing, NOT promoted to HARD/RED
        const storedFm = db
          .select()
          .from(violationEvents)
          .where(eq(violationEvents.attemptId, 'att-r'))
          .all();
        expect(storedFm).toHaveLength(1);
        expect(storedFm[0]!.severity).toBe('SOFT');
        expect(evaluateAttempt('att-r').triageBucket).toBe('GREEN');

        // Corrupt fake-header WebP on /spot-check -> clean 400 INVALID_IMAGE AND claim released so retry works
        const badSc = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-r/spot-check',
          payload: {
            nonce: hb1Body.spotCheck.nonce,
            primaryWebpBase64: corruptWebp.toString('base64'),
            tintWebpBase64: a1Webp.toString('base64'),
          },
        });
        expect(badSc.statusCode).toBe(400);
        expect(badSc.json().error).toBe('INVALID_IMAGE');

        // Verify the PENDING row's responded_at claim was released back to NULL
        const pendingRow = sqlite
          .prepare('SELECT status, responded_at AS respondedAt FROM spot_checks WHERE nonce = ?')
          .get(hb1Body.spotCheck.nonce) as { status: string; respondedAt: number | null };
        expect(pendingRow.status).toBe('PENDING');
        expect(pendingRow.respondedAt).toBeNull();

        // Heartbeat seq vs event ev.seq independence + ALWAYS_SOFT_CLIENT_EVENTS enforcement:
        // Run BEFORE tamper replay tests so evaluateAttempt('att-r') cleanly proves AMBER (not RED).
        // Send heartbeat seq=2 carrying 3 client events (ev.seq=2,3,4) including spoofed HARD severity
        // on context-only events (network_drop, multi_monitor_detected).
        const hb2 = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-r/heartbeat',
          payload: {
            seq: 2,
            challengeNonce: n3,
            events: [
              {
                seq: 2,
                eventType: 'head_away',
                severity: 'SOFT',
                clientStartTs: fakeNow - 5_000,
                clientEndTs: fakeNow,
                durationMs: 5_000,
                peakConfidence: 0.85,
                rawMetrics: {},
              },
              {
                seq: 3,
                eventType: 'network_drop',
                severity: 'HARD',
                clientStartTs: fakeNow - 1_000,
                clientEndTs: fakeNow,
                durationMs: 1_000,
                peakConfidence: 1,
                rawMetrics: {},
              },
              {
                seq: 4,
                eventType: 'multi_monitor_detected',
                severity: 'HARD',
                clientStartTs: fakeNow - 1_000,
                clientEndTs: fakeNow,
                durationMs: 1_000,
                peakConfidence: 1,
                rawMetrics: {},
              },
            ],
          },
        });
        expect(hb2.statusCode).toBe(200);
        const n4 = hb2.json().nextChallengeNonce as string;
        expect(heartbeatSeqStore.get('att-r')).toBe(2);

        // Context-only events spoofed as HARD must be normalized to SOFT and never trigger RED
        const storedAfterHb2 = db
          .select()
          .from(violationEvents)
          .where(eq(violationEvents.attemptId, 'att-r'))
          .all();
        const ndRow = storedAfterHb2.find((r) => r.eventType === 'network_drop');
        const mmRow = storedAfterHb2.find((r) => r.eventType === 'multi_monitor_detected');
        expect(ndRow?.severity).toBe('SOFT');
        expect(mmRow?.severity).toBe('SOFT');
        expect(evaluateAttempt('att-r').triageBucket).toBe('AMBER');

        // Second replay of already-used prevNonce n1 must fail with 403 INVALID_NONCE
        const secondReplay = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-r/heartbeat',
          payload: { seq: 1, challengeNonce: n1, events: [] },
        });
        expect(secondReplay.statusCode).toBe(403);

        // Duplicate seq=2 with currentNonce n4 must fail with 409 CONFLICT (client already got response)
        const dupWithCurrent = await app.inject({
          method: 'POST',
          url: '/api/attempts/att-r/heartbeat',
          payload: { seq: 2, challengeNonce: n4, events: [] },
        });
        expect(dupWithCurrent.statusCode).toBe(409);

        // Restart recovery test: even though MAX(violation_events.seq) is 4 (> heartbeat seq 2),
        // a fresh plugin with empty heartbeatSeqStore MUST NOT falsely reject heartbeat seq=3 as 409.
        const appRestarted = Fastify({ logger: false, bodyLimit: 256 * 1024 });
        const freshSeqStore = new Map<string, number>();
        await appRestarted.register(proctoringRoutes, {
          db,
          sqlite,
          env,
          faceVerifier,
          evidenceStorage,
          nonceStore,
          spotCheckScheduler,
          cohortRing,
          heartbeatSeqStore: freshSeqStore,
          studentAttemptPreHandlers: [guard],
          enrollPreHandlers: [guard],
          nowFn: () => fakeNow,
        });
        try {
          const hbAfterRestart = await appRestarted.inject({
            method: 'POST',
            url: '/api/attempts/att-r/heartbeat',
            payload: { seq: 3, challengeNonce: n4, events: [] },
          });
          expect(hbAfterRestart.statusCode).toBe(200);
          expect(freshSeqStore.get('att-r')).toBe(3);

          // No false worker_or_camera_tamper event should be logged for valid seq=3
          const tampers = db
            .select()
            .from(violationEvents)
            .where(eq(violationEvents.attemptId, 'att-r'))
            .all()
            .filter((r) => r.eventType === 'worker_or_camera_tamper');
          const falseReplay = tampers.find((r) => r.rawMetricsJson.includes('"seq":3'));
          expect(falseReplay).toBeUndefined();
        } finally {
          await appRestarted.close();
        }
      } finally {
        await app.close();
        sqlite.close();
      }
    });
  },
);
