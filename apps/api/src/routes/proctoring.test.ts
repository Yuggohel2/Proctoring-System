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
  },
);
