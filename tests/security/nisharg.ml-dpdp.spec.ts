import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import type FastifyFactory from 'fastify';
import type SharpType from 'sharp';
import { afterEach, describe, expect, it } from 'vitest';
import { EnrollRequestSchema, SCORING_CONFIG_V1 } from '../../packages/shared/src/index.js';
import { openDatabase } from '../../apps/api/src/db/index.js';
import {
  attempts,
  auditActions,
  courses,
  exams,
  sessions,
  users,
} from '../../apps/api/src/db/schema.js';
import { loadEnv } from '../../apps/api/src/env.js';
import { proctoringRoutes } from '../../apps/api/src/routes/proctoring.js';
import { createDpdpPurgeCron } from '../../apps/api/src/services/dpdpPurgeCron.js';
import { OnnxServerFaceVerifier } from '../../apps/api/src/services/serverFaceVerifier.js';
import {
  CohortCorrelationRing,
  SpotCheckScheduler,
  createHeartbeatNonceStore,
} from '../../apps/api/src/services/spotCheckScheduler.js';
import { createEvidenceStorageService } from '../../apps/api/src/services/storage.js';
import { createTriageEvaluator } from '../../apps/api/src/services/triageEvaluator.js';

/**
 * Owned by Nisharg — Security Tests #6, #7, #8, #9, #12, #18.
 * NEVER mock better-sqlite3, onnxruntime-node, child_process, or docker here.
 */

const apiRequire = createRequire(new URL('../../apps/api/package.json', import.meta.url));
const Fastify = apiRequire('fastify') as typeof FastifyFactory;
const sharp = apiRequire('sharp') as typeof SharpType;

const ROOT_DIR = path.resolve(process.cwd());
const MODELS_DIR = path.join(ROOT_DIR, 'apps/api/models');
const FIXTURES_DIR = path.join(ROOT_DIR, 'data/fixtures');

// Minimal valid 44-byte WebP image (RIFF....WEBP)
const MINIMAL_VALID_WEBP = Buffer.from(
  'UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=',
  'base64',
);

const hasRealMlModelsAndPortraits =
  fs.existsSync(path.join(MODELS_DIR, 'face_detection_yunet_2023mar.onnx')) &&
  fs.existsSync(path.join(MODELS_DIR, 'face_recognition_sface_2021dec_int8.onnx')) &&
  fs.existsSync(path.join(FIXTURES_DIR, 'personA_1.webp')) &&
  fs.existsSync(path.join(FIXTURES_DIR, 'personA_2.webp')) &&
  fs.existsSync(path.join(FIXTURES_DIR, 'personB_1.webp'));

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fsPromises.rm(tempDirs.pop()!, { recursive: true, force: true }).catch(() => {});
  }
});

async function createRealTestStack(options?: {
  attemptStatus?: 'CONSENTED' | 'IN_PROGRESS';
  erpPhotoPath?: string | null;
  serverMeanLuma?: number | null;
}) {
  const tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'proctor-sec-nisharg-'));
  tempDirs.push(tmpDir);

  const env = loadEnv({
    NODE_ENV: 'test',
    SQLITE_DB_PATH: ':memory:',
    EVIDENCE_DIR: tmpDir,
  });
  const { db, sqlite } = openDatabase(':memory:');
  let fakeNow = 1_750_000_000_000;

  db.insert(users)
    .values([
      {
        id: 'prof-sec',
        role: 'PROFESSOR',
        enrollmentNo: 'PROFSEC1',
        name: 'Prof Security',
        email: 'prof.sec@test.edu',
        passwordHash: 'argon2id-hash',
        dobSource: 'ERP_VERIFIED',
        isAdultVerified: true,
        createdAt: fakeNow,
      },
      {
        id: 'stu-sec',
        role: 'STUDENT',
        enrollmentNo: 'STUSEC1',
        name: 'Student Security',
        email: 'stu.sec@test.edu',
        passwordHash: 'argon2id-hash',
        dobSource: 'ERP_VERIFIED',
        isAdultVerified: true,
        erpPhotoPath: options?.erpPhotoPath ?? null,
        createdAt: fakeNow,
      },
    ])
    .run();

  db.insert(sessions)
    .values({
      id: 'sess-sec',
      userId: 'stu-sec',
      tokenHash: 'tok-sec-hash',
      ipPrefix: '127.0.0',
      userAgentHash: 'ua-sec',
      createdAt: fakeNow,
      expiresAt: fakeNow + 3_600_000,
    })
    .run();

  db.insert(courses)
    .values({ id: 'course-sec', code: 'SEC101', title: 'Security', professorId: 'prof-sec' })
    .run();

  db.insert(exams)
    .values({
      id: 'exam-sec',
      courseId: 'course-sec',
      title: 'Security Midterm',
      status: 'ACTIVE',
      startsAt: fakeNow - 60_000,
      endsAt: fakeNow + 3_600_000,
      durationMin: 60,
      createdAt: fakeNow,
    })
    .run();

  const status = options?.attemptStatus ?? 'IN_PROGRESS';
  db.insert(attempts)
    .values({
      id: 'att-sec',
      examId: 'exam-sec',
      studentId: 'stu-sec',
      status,
      activeSessionId: 'sess-sec',
      questionOrderSeed: 'seed-sec',
      consentAcceptedAt: fakeNow,
      consentVersion: 'v1',
      consentIpHash: 'ip-sec',
      startedAt: status === 'IN_PROGRESS' ? fakeNow : null,
      endsAt: status === 'IN_PROGRESS' ? fakeNow + 3_600_000 : null,
      serverMeanLuma: options?.serverMeanLuma ?? null,
    })
    .run();

  const faceVerifier = new OnnxServerFaceVerifier();
  const evidenceStorage = createEvidenceStorageService({
    db,
    sqlite,
    evidenceDir: tmpDir,
    encKeyV1Hex: env.EVIDENCE_ENC_KEY_V1,
    nowFn: () => fakeNow,
  });
  const nonceStore = createHeartbeatNonceStore();
  const spotCheckScheduler = new SpotCheckScheduler({ db, randomFn: () => 0.1 });
  const cohortRing = new CohortCorrelationRing();
  const evaluateAttempt = createTriageEvaluator({ db });

  const app = Fastify({ logger: false, bodyLimit: 256 * 1024 });
  const testOwnershipGuard = async () => {};
  await app.register(proctoringRoutes, {
    db,
    sqlite,
    env,
    faceVerifier,
    evidenceStorage,
    nonceStore,
    spotCheckScheduler,
    cohortRing,
    studentAttemptPreHandlers: [testOwnershipGuard],
    enrollPreHandlers: [testOwnershipGuard],
    nowFn: () => fakeNow,
  });

  return {
    app,
    db,
    sqlite,
    env,
    tmpDir,
    faceVerifier,
    evidenceStorage,
    nonceStore,
    spotCheckScheduler,
    evaluateAttempt,
    getNow: () => fakeNow,
    setNow: (ms: number) => {
      fakeNow = ms;
    },
  };
}

describe('Security: Nisharg — ML, Telemetry, Evidence & DPDP (#6, #7, #8, #9, #12, #18)', () => {
  it('#6a Zero permanent biometric embedding columns exist in real SQLite users table', async () => {
    const stack = await createRealTestStack({ attemptStatus: 'CONSENTED' });
    try {
      const cols = stack.sqlite.prepare(`PRAGMA table_info(users)`).all() as Array<{ name: string }>;
      const colNames = cols.map((c) => c.name.toLowerCase());
      expect(colNames.some((n) => n.includes('embedding') || n.includes('biometric'))).toBe(false);
    } finally {
      await stack.app.close();
      stack.sqlite.close();
    }
  });

  it.skipIf(!hasRealMlModelsAndPortraits)(
    '#6b ERP proxy bypass via real YuNet+SFace triggers erp_enrollment_mismatch (RED)',
    async () => {
      const stack = await createRealTestStack({
        attemptStatus: 'CONSENTED',
        erpPhotoPath: path.join(FIXTURES_DIR, 'personA_2.webp'),
      });

      try {
        const proxyWebp = await fsPromises.readFile(path.join(FIXTURES_DIR, 'personB_1.webp'));
        const payload = {
          frameWebpBase64: proxyWebp.toString('base64'),
          baselineMetrics: { baseYaw: 0, basePitch: 0, noiseFloorDb: -48 },
          enrolledDeviceId: 'cam-proxy',
        };

        // First 2 mismatch retries keep status CONSENTED with retryRemaining 1 -> 0
        const r1 = await stack.app.inject({
          method: 'POST',
          url: '/api/attempts/att-sec/enroll',
          payload,
        });
        expect(r1.statusCode).toBe(200);
        expect(r1.json().status).toBe('CONSENTED');
        expect(r1.json().erpBand).toBe('MISMATCH_HARD');
        expect(r1.json().retryRemaining).toBe(1);

        const r2 = await stack.app.inject({
          method: 'POST',
          url: '/api/attempts/att-sec/enroll',
          payload,
        });
        expect(r2.statusCode).toBe(200);
        expect(r2.json().status).toBe('CONSENTED');
        expect(r2.json().retryRemaining).toBe(0);

        // 3rd attempt proceeds with mandatory HARD erp_enrollment_mismatch -> forced RED
        const r3 = await stack.app.inject({
          method: 'POST',
          url: '/api/attempts/att-sec/enroll',
          payload,
        });
        expect(r3.statusCode).toBe(200);
        expect(r3.json().status).toBe('IN_PROGRESS');
        expect(r3.json().erpBand).toBe('MISMATCH_HARD');

        const triage = stack.evaluateAttempt('att-sec');
        expect(triage.triageBucket).toBe('RED');
        expect(triage.riskSummary.redReasons).toContain('hard:erp_enrollment_mismatch');
      } finally {
        await stack.app.close();
        stack.sqlite.close();
      }
    },
  );

  it('#7a EnrollRequestSchema strictly strips spoofed client meanLuma and faceCount', () => {
    const stripped = EnrollRequestSchema.parse({
      frameWebpBase64: MINIMAL_VALID_WEBP.toString('base64'),
      baselineMetrics: { baseYaw: 0, basePitch: 0, noiseFloorDb: -50 },
      enrolledDeviceId: 'cam-1',
      meanLuma: 200,
      faceCount: 1,
    });
    expect('meanLuma' in stripped).toBe(false);
    expect('faceCount' in stripped).toBe(false);
  });

  it.skipIf(!hasRealMlModelsAndPortraits)(
    '#7b Server YuNet+SFace spot-check & serverMeanLuma defense against client meanLuma/faceCount spoofing',
    async () => {
      const stack = await createRealTestStack({
        attemptStatus: 'CONSENTED',
        erpPhotoPath: path.join(FIXTURES_DIR, 'personA_2.webp'),
      });

      try {
        // personA_1.webp has real serverMeanLuma ~77 (< 140) even if attacker sends meanLuma: 200
        const a1Webp = await fsPromises.readFile(path.join(FIXTURES_DIR, 'personA_1.webp'));
        const enrollRes = await stack.app.inject({
          method: 'POST',
          url: '/api/attempts/att-sec/enroll',
          payload: {
            frameWebpBase64: a1Webp.toString('base64'),
            baselineMetrics: { baseYaw: 0, basePitch: 0, noiseFloorDb: -50 },
            enrolledDeviceId: 'cam-1',
            meanLuma: 200, // Spoof attempt — must be ignored
            faceCount: 1,
          },
        });
        expect(enrollRes.statusCode).toBe(200);
        const enrollBody = enrollRes.json();

        const attRow = stack.sqlite
          .prepare('SELECT server_mean_luma AS serverMeanLuma FROM attempts WHERE id = ?')
          .get('att-sec') as { serverMeanLuma: number | null };
        expect(attRow.serverMeanLuma!).toBeLessThan(140);

        // Advance time so heartbeat triggers SCREEN_LUMINANCE (because real serverMeanLuma < 140)
        stack.setNow(stack.getNow() + 1_500_000);
        const hb = await stack.app.inject({
          method: 'POST',
          url: '/api/attempts/att-sec/heartbeat',
          payload: { seq: 1, challengeNonce: enrollBody.challengeNonce, events: [] },
        });
        expect(hb.statusCode).toBe(200);
        const sc = hb.json().spotCheck;
        expect(sc).toBeDefined();
        expect(sc.livenessType).toBe('SCREEN_LUMINANCE');

        // Compose a 2-face composite WebP in memory (no dependency on pre-built multi_face.webp)
        const aBuf = await sharp(path.join(FIXTURES_DIR, 'personA_1.webp'))
          .resize(320, 320, { fit: 'cover' })
          .toBuffer();
        const bBuf = await sharp(path.join(FIXTURES_DIR, 'personB_1.webp'))
          .resize(320, 320, { fit: 'cover' })
          .toBuffer();
        const multiWebp = await sharp({
          create: {
            width: 640,
            height: 320,
            channels: 3,
            background: { r: 240, g: 240, b: 240 },
          },
        })
          .composite([
            { input: aBuf, left: 0, top: 0 },
            { input: bBuf, left: 320, top: 0 },
          ])
          .webp({ quality: 75 })
          .toBuffer();

        const scRes = await stack.app.inject({
          method: 'POST',
          url: '/api/attempts/att-sec/spot-check',
          payload: {
            nonce: sc.nonce,
            primaryWebpBase64: multiWebp.toString('base64'),
            tintWebpBase64: multiWebp.toString('base64'),
          },
        });
        expect(scRes.statusCode).toBe(200);
        expect(scRes.json().status).toBe('FAIL');
        expect(scRes.json().reasons).toContain('invalid_face_count:2');

        expect(stack.evaluateAttempt('att-sec').triageBucket).toBe('RED');
      } finally {
        await stack.app.close();
        stack.sqlite.close();
      }
    },
  );

  it('#8 Heartbeat replay & 2-nonce tamper rejected and flagged as HARD tamper', async () => {
    const stack = await createRealTestStack({ attemptStatus: 'IN_PROGRESS' });
    try {
      const n1 = stack.nonceStore.issueNonce('att-sec');

      // Heartbeat 1 succeeds -> rotates to [n2, n1]
      const hb1 = await stack.app.inject({
        method: 'POST',
        url: '/api/attempts/att-sec/heartbeat',
        payload: { seq: 1, challengeNonce: n1, events: [] },
      });
      expect(hb1.statusCode).toBe(200);
      const n2 = hb1.json().nextChallengeNonce;

      // Heartbeat 2 succeeds -> rotates to [n3, n2], expiring n1
      const hb2 = await stack.app.inject({
        method: 'POST',
        url: '/api/attempts/att-sec/heartbeat',
        payload: { seq: 2, challengeNonce: n2, events: [] },
      });
      expect(hb2.statusCode).toBe(200);
      const n3 = hb2.json().nextChallengeNonce;

      // Replaying expired nonce n1 with fresh seq=3 -> 403 INVALID_NONCE + HARD tamper logged
      const expiredNonceRes = await stack.app.inject({
        method: 'POST',
        url: '/api/attempts/att-sec/heartbeat',
        payload: { seq: 3, challengeNonce: n1, events: [] },
      });
      expect(expiredNonceRes.statusCode).toBe(403);
      expect(expiredNonceRes.json().error).toBe('INVALID_NONCE');

      const nonceTamperRows = stack.sqlite
        .prepare(
          `SELECT event_type AS eventType, severity, raw_metrics_json AS rawMetricsJson
           FROM violation_events
           WHERE attempt_id = 'att-sec' AND event_type = 'worker_or_camera_tamper'`,
        )
        .all() as Array<{ eventType: string; severity: string; rawMetricsJson: string }>;
      expect(nonceTamperRows).toHaveLength(1);
      expect(nonceTamperRows[0]!.severity).toBe('HARD');
      expect(JSON.parse(nonceTamperRows[0]!.rawMetricsJson).reason).toBe('invalid_nonce_replay');

      // Replaying old seq=1 with current nonce n3 -> 409 CONFLICT + HARD tamper logged
      const oldSeqRes = await stack.app.inject({
        method: 'POST',
        url: '/api/attempts/att-sec/heartbeat',
        payload: { seq: 1, challengeNonce: n3, events: [] },
      });
      expect(oldSeqRes.statusCode).toBe(409);

      const allTamperRows = stack.sqlite
        .prepare(
          `SELECT event_type AS eventType, severity, raw_metrics_json AS rawMetricsJson
           FROM violation_events
           WHERE attempt_id = 'att-sec' AND event_type = 'worker_or_camera_tamper'`,
        )
        .all() as Array<{ eventType: string; severity: string; rawMetricsJson: string }>;
      expect(allTamperRows).toHaveLength(2);
      const reasons = allTamperRows.map(
        (r) => (JSON.parse(r.rawMetricsJson) as { reason?: string }).reason,
      );
      expect(reasons).toContain('invalid_nonce_replay');
      expect(reasons).toContain('heartbeat_seq_replay');
      expect(allTamperRows.every((r) => r.severity === 'HARD')).toBe(true);

      const triage = stack.evaluateAttempt('att-sec');
      expect(triage.triageBucket).toBe('RED');
      expect(triage.riskSummary.redReasons).toContain('hard:worker_or_camera_tamper');
    } finally {
      await stack.app.close();
      stack.sqlite.close();
    }
  });

  it('#9 Clock-skew / duration spoofing clamped to [startedAt, now + 5_000]', async () => {
    const stack = await createRealTestStack({ attemptStatus: 'IN_PROGRESS' });
    try {
      const startedAt = stack.getNow();
      const n1 = stack.nonceStore.issueNonce('att-sec');

      stack.setNow(startedAt + 10_000);
      const now = stack.getNow();

      const res = await stack.app.inject({
        method: 'POST',
        url: '/api/attempts/att-sec/heartbeat',
        payload: {
          seq: 1,
          challengeNonce: n1,
          events: [
            {
              seq: 1,
              eventType: 'head_away',
              severity: 'SOFT',
              clientStartTs: startedAt - 86_400_000, // 24h backdated spoof
              clientEndTs: startedAt - 86_000_000,
              durationMs: 400_000,
              peakConfidence: 0.9,
              rawMetrics: {},
            },
            {
              seq: 2,
              eventType: 'network_drop',
              severity: 'SOFT',
              clientStartTs: startedAt + 2_000,
              clientEndTs: now + 999_999, // future spoof
              durationMs: 999_999,
              peakConfidence: 0.8,
              rawMetrics: {},
            },
          ],
        },
      });
      expect(res.statusCode).toBe(200);

      const rows = stack.sqlite
        .prepare(
          `SELECT seq, client_start_ts AS clientStartTs, client_end_ts AS clientEndTs, duration_ms AS durationMs
           FROM violation_events WHERE attempt_id = ? ORDER BY seq ASC`,
        )
        .all('att-sec') as Array<{
        seq: number;
        clientStartTs: number;
        clientEndTs: number;
        durationMs: number;
      }>;

      expect(rows).toHaveLength(2);
      // Event 1: completely backdated -> clamped to [startedAt, startedAt], duration clamped to 0
      expect(rows[0]!.clientStartTs).toBe(startedAt);
      expect(rows[0]!.clientEndTs).toBe(startedAt);
      expect(rows[0]!.durationMs).toBe(0);

      // Event 2: future end timestamp clamped to now + 5_000, duration clamped to clampedEnd - clampedStart
      expect(rows[1]!.clientStartTs).toBe(startedAt + 2_000);
      expect(rows[1]!.clientEndTs).toBe(now + 5_000);
      expect(rows[1]!.durationMs).toBe(now + 5_000 - (startedAt + 2_000));
    } finally {
      await stack.app.close();
      stack.sqlite.close();
    }
  });

  it('#12 File upload hardening: oversized (>51_200 bytes), PNG/HTML polyglot, and ../ rejected (400)', async () => {
    const stack = await createRealTestStack({ attemptStatus: 'IN_PROGRESS' });
    try {
      const now = stack.getNow();

      // 1) Oversized (> 51_200 raw bytes) WebP -> 400
      const oversized = Buffer.concat([MINIMAL_VALID_WEBP, Buffer.alloc(52_000, 0xab)]);
      const rOversized = await stack.app.inject({
        method: 'PUT',
        url: '/api/attempts/att-sec/evidence',
        payload: {
          reason: 'multi_face',
          priorityRank: 2,
          frameWebpBase64: oversized.toString('base64'),
          capturedAt: now,
        },
      });
      expect(rOversized.statusCode).toBe(400);

      // 2) PNG header polyglot -> 400
      const pngFake = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0, 1, 2, 3, 4]);
      const rPng = await stack.app.inject({
        method: 'PUT',
        url: '/api/attempts/att-sec/evidence',
        payload: {
          reason: 'multi_face',
          priorityRank: 2,
          frameWebpBase64: pngFake.toString('base64'),
          capturedAt: now,
        },
      });
      expect(rPng.statusCode).toBe(400);

      // 3) HTML/script polyglot -> 400
      const htmlFake = Buffer.from('<html><script>alert(1)</script></html>');
      const rHtml = await stack.app.inject({
        method: 'PUT',
        url: '/api/attempts/att-sec/evidence',
        payload: {
          reason: 'multi_face',
          priorityRank: 2,
          frameWebpBase64: htmlFake.toString('base64'),
          capturedAt: now,
        },
      });
      expect(rHtml.statusCode).toBe(400);

      // 4) Path traversal ../ in reason or eventId -> 400
      const rTraversal = await stack.app.inject({
        method: 'PUT',
        url: '/api/attempts/att-sec/evidence',
        payload: {
          reason: '../../etc/passwd',
          priorityRank: 2,
          frameWebpBase64: MINIMAL_VALID_WEBP.toString('base64'),
          capturedAt: now,
        },
      });
      expect(rTraversal.statusCode).toBe(400);

      // 5) Valid WebP with spoofed 1970 capturedAt is clamped to server bounds (immune to premature DPDP expiry)
      const rValid = await stack.app.inject({
        method: 'PUT',
        url: '/api/attempts/att-sec/evidence',
        payload: {
          reason: 'multi_face',
          priorityRank: 2,
          frameWebpBase64: MINIMAL_VALID_WEBP.toString('base64'),
          capturedAt: 1, // Attempted backdate to year 1970 to trigger immediate DPDP purge
        },
      });
      expect(rValid.statusCode).toBe(200);
      const savedAssetId = rValid.json().assetId as string;
      const filesOnDisk = await fsPromises.readdir(stack.tmpDir);
      expect(filesOnDisk).toHaveLength(1);
      const rawBytes = await fsPromises.readFile(path.join(stack.tmpDir, filesOnDisk[0]!));
      expect(rawBytes.subarray(0, 4).toString('ascii')).not.toBe('RIFF');

      // Running DPDP purge immediately must NOT delete the backdated-capturedAt evidence
      const cron = createDpdpPurgeCron({ evidenceStorage: stack.evidenceStorage });
      const purgeRes = await cron.runOnce(now + 60_000);
      expect(purgeRes!.purgedAssets).toBe(0);
      const stillReadable = await stack.evidenceStorage.readDecryptedEvidence(savedAssetId);
      expect(stillReadable.webpBuffer.equals(MINIMAL_VALID_WEBP)).toBe(true);

      // 6) Corrupt fake-header RIFF....WEBP buffer on /enroll returns 400 INVALID_IMAGE (never 500)
      const erpStubPath = path.join(stack.tmpDir, 'erp-stub.webp');
      await fsPromises.writeFile(erpStubPath, MINIMAL_VALID_WEBP);
      const enrollStack = await createRealTestStack({
        attemptStatus: 'CONSENTED',
        erpPhotoPath: erpStubPath,
      });
      try {
        const corruptWebp = Buffer.from('RIFF\x00\x00\x00\x00WEBPcorrupt', 'binary');
        const rCorrupt = await enrollStack.app.inject({
          method: 'POST',
          url: '/api/attempts/att-sec/enroll',
          payload: {
            frameWebpBase64: corruptWebp.toString('base64'),
            baselineMetrics: { baseYaw: 0, basePitch: 0, noiseFloorDb: -50 },
            enrolledDeviceId: 'cam-corrupt',
          },
        });
        expect(rCorrupt.statusCode).toBe(400);
        expect(rCorrupt.json().error).toBe('INVALID_IMAGE');
      } finally {
        await enrollStack.app.close();
        enrollStack.sqlite.close();
      }
    } finally {
      await stack.app.close();
      stack.sqlite.close();
    }
  });

  it('#18 DPDP retention & legalHold TTL purge cron deletes >24h embeddings & >30d non-held snapshots while preserving legalHold and audit_actions', async () => {
    const stack = await createRealTestStack({ attemptStatus: 'IN_PROGRESS' });
    try {
      const now = stack.getNow();
      const oldCapture = now - SCORING_CONFIG_V1.evidenceRetentionMs - 10_000;
      const oldFinalize = now - SCORING_CONFIG_V1.embeddingRetentionMs - 10_000;

      // Add a second student + attempt under legalHold=true
      stack.db
        .insert(users)
        .values({
          id: 'stu-held',
          role: 'STUDENT',
          enrollmentNo: 'STUHELD1',
          name: 'Student Appeal Hold',
          email: 'held@test.edu',
          passwordHash: 'h',
          dobSource: 'ERP_VERIFIED',
          isAdultVerified: true,
          createdAt: oldCapture,
        })
        .run();
      stack.db
        .insert(sessions)
        .values({
          id: 'sess-held',
          userId: 'stu-held',
          tokenHash: 'tok-held',
          ipPrefix: '127.0.0',
          userAgentHash: 'ua',
          createdAt: oldCapture,
          expiresAt: now + 3_600_000,
        })
        .run();
      stack.db
        .insert(attempts)
        .values({
          id: 'att-held',
          examId: 'exam-sec',
          studentId: 'stu-held',
          status: 'FINALIZED',
          activeSessionId: 'sess-held',
          questionOrderSeed: 'seed-held',
          consentAcceptedAt: oldCapture,
          consentVersion: 'v1',
          consentIpHash: 'ip',
          submittedAt: oldFinalize,
          enrollmentEmbeddingJson: JSON.stringify(Array(128).fill(0.5)),
          legalHold: true,
        })
        .run();

      // Mark att-sec as FINALIZED > 24h ago with legalHold=false
      stack.sqlite
        .prepare(
          `UPDATE attempts
           SET status = 'FINALIZED', submitted_at = ?, enrollment_embedding_json = ?, legal_hold = 0
           WHERE id = ?`,
        )
        .run(oldFinalize, JSON.stringify(Array(128).fill(0.4)), 'att-sec');

      // Seed audit_actions (must NEVER be deleted by DPDP TTL cron per Rule 8 >= 1yr)
      stack.db
        .insert(auditActions)
        .values({
          id: 'audit-sec-1',
          attemptId: 'att-sec',
          actorId: 'prof-sec',
          actionType: 'ATTEMPT_FINALIZED',
          note: 'Bulk finalize',
          prevHash: 'genesis',
          entryHash: 'entry-1',
          createdAt: oldFinalize,
        })
        .run();

      // Save evidence while server clock is oldCapture so expiresAt = oldCapture + 30d (< now)
      stack.setNow(oldCapture);
      const normalAsset = await stack.evidenceStorage.saveEncryptedEvidence({
        attemptId: 'att-sec',
        kind: 'EVENT',
        priorityRank: 2,
        reason: 'multi_face',
        webpBuffer: MINIMAL_VALID_WEBP,
        capturedAt: oldCapture,
      });
      const heldAsset = await stack.evidenceStorage.saveEncryptedEvidence({
        attemptId: 'att-held',
        kind: 'EVENT',
        priorityRank: 2,
        reason: 'multi_face',
        webpBuffer: MINIMAL_VALID_WEBP,
        capturedAt: oldCapture,
      });
      stack.setNow(now);

      const cron = createDpdpPurgeCron({ evidenceStorage: stack.evidenceStorage });
      const summary = await cron.runOnce(now);

      expect(summary).toEqual({
        purgedAssets: 1,
        purgedEmbeddings: 2,
        executedAt: now,
      });

      // >24h embeddings wiped on both FINALIZED attempts
      const attSecAfter = stack.sqlite
        .prepare('SELECT enrollment_embedding_json AS emb FROM attempts WHERE id = ?')
        .get('att-sec') as { emb: string | null };
      const attHeldAfter = stack.sqlite
        .prepare('SELECT enrollment_embedding_json AS emb FROM attempts WHERE id = ?')
        .get('att-held') as { emb: string | null };
      expect(attSecAfter.emb).toBeNull();
      expect(attHeldAfter.emb).toBeNull();

      // >30d non-held snapshot purged, legalHold=true snapshot preserved
      await expect(
        stack.evidenceStorage.readDecryptedEvidence(normalAsset.assetId),
      ).rejects.toThrow(/purged/);
      const preserved = await stack.evidenceStorage.readDecryptedEvidence(heldAsset.assetId);
      expect(preserved.webpBuffer.equals(MINIMAL_VALID_WEBP)).toBe(true);

      // audit_actions preserved intact
      expect(stack.db.select().from(auditActions).all()).toHaveLength(1);
    } finally {
      await stack.app.close();
      stack.sqlite.close();
    }
  });

  it('Hardening: blocks client severity downgrade on HARD events, server-only event forgery, and HARD cohort dampener abuse', async () => {
    const stack = await createRealTestStack({ attemptStatus: 'IN_PROGRESS' });
    try {
      const now = stack.getNow();
      const n1 = stack.nonceStore.issueNonce('att-sec');

      // Tampered client attempts to:
      // 1) Downgrade multi_face from HARD -> INFO
      // 2) Forge a server-only event (erp_enrollment_mismatch)
      // 3) Send event seq=50 while heartbeat seq=1 (must NOT poison heartbeat seq=2)
      const hb1 = await stack.app.inject({
        method: 'POST',
        url: '/api/attempts/att-sec/heartbeat',
        payload: {
          seq: 1,
          challengeNonce: n1,
          events: [
            {
              seq: 50,
              eventType: 'multi_face',
              severity: 'INFO', // Tampered downgrade!
              clientStartTs: now,
              clientEndTs: now + 4500,
              durationMs: 4500,
              peakConfidence: 0.99,
              rawMetrics: {},
            },
            {
              seq: 51,
              eventType: 'erp_enrollment_mismatch', // Server-only forgery!
              severity: 'INFO',
              clientStartTs: now,
              clientEndTs: now,
              durationMs: 0,
              peakConfidence: 1,
              rawMetrics: {},
            },
          ],
        },
      });
      expect(hb1.statusCode).toBe(200);

      // Next heartbeat seq=2 MUST still succeed even though event.seq was 50/51
      const hb2 = await stack.app.inject({
        method: 'POST',
        url: '/api/attempts/att-sec/heartbeat',
        payload: {
          seq: 2,
          challengeNonce: hb1.json().nextChallengeNonce,
          events: [],
        },
      });
      expect(hb2.statusCode).toBe(200);

      const stored = stack.sqlite
        .prepare(
          `SELECT event_type AS eventType, severity, is_correlated_artifact AS isCorrelated
           FROM violation_events WHERE attempt_id = ?`,
        )
        .all('att-sec') as Array<{ eventType: string; severity: string; isCorrelated: number }>;

      // Server-only event forgery dropped; multi_face forced to HARD and never dampened
      expect(stored).toHaveLength(1);
      expect(stored[0]!.eventType).toBe('multi_face');
      expect(stored[0]!.severity).toBe('HARD');
      expect(stored[0]!.isCorrelated).toBe(0);
      expect(stack.evaluateAttempt('att-sec').triageBucket).toBe('RED');

      // Also test: 20s face_missing sent as SOFT inside a 10-student cohort MUST be promoted to HARD and NEVER dampened,
      // AND 2 external_code_paste events sent as INFO MUST NOT bypass RED triage!
      const stack2 = await createRealTestStack({ attemptStatus: 'IN_PROGRESS' });
      try {
        const tStart = stack2.getNow();
        // Move clock forward 25s so 20s face_missing fits cleanly inside [startedAt, now]
        stack2.setNow(tStart + 25_000);
        const tNow = stack2.getNow();
        const nonce2 = stack2.nonceStore.issueNonce('att-sec');

        // Seed 9 other active students + 3 face_missing events in cohortRing
        // (would trigger correlation dampening if severity were left as SOFT)
        const cohort = new CohortCorrelationRing();
        for (let i = 0; i < 9; i++) {
          cohort.recordHeartbeat('exam-sec', `peer-${i}`, tNow);
        }
        cohort.recordEvent('exam-sec', 'peer-0', 'face_missing', tNow);
        cohort.recordEvent('exam-sec', 'peer-1', 'face_missing', tNow);

        const app2 = Fastify({ logger: false, bodyLimit: 256 * 1024 });
        const guard2 = async () => {};
        await app2.register(proctoringRoutes, {
          db: stack2.db,
          sqlite: stack2.sqlite,
          env: stack2.env,
          faceVerifier: stack2.faceVerifier,
          evidenceStorage: stack2.evidenceStorage,
          nonceStore: stack2.nonceStore,
          spotCheckScheduler: stack2.spotCheckScheduler,
          cohortRing: cohort,
          studentAttemptPreHandlers: [guard2],
          enrollPreHandlers: [guard2],
          nowFn: () => stack2.getNow(),
        });

        try {
          const res2 = await app2.inject({
            method: 'POST',
            url: '/api/attempts/att-sec/heartbeat',
            payload: {
              seq: 1,
              challengeNonce: nonce2,
              events: [
                {
                  seq: 1,
                  eventType: 'face_missing',
                  severity: 'SOFT', // Attempted SOFT downgrade on 20s HARD-eligible face_missing
                  clientStartTs: tStart,
                  clientEndTs: tStart + 21_000,
                  durationMs: 21_000,
                  peakConfidence: 0.95,
                  rawMetrics: {},
                },
                {
                  seq: 2,
                  eventType: 'external_code_paste',
                  severity: 'INFO', // Attempted INFO bypass
                  clientStartTs: tStart + 1_000,
                  clientEndTs: tStart + 1_000,
                  durationMs: 0,
                  peakConfidence: 1,
                  rawMetrics: {},
                },
                {
                  seq: 3,
                  eventType: 'external_code_paste',
                  severity: 'INFO',
                  clientStartTs: tStart + 2_000,
                  clientEndTs: tStart + 2_000,
                  durationMs: 0,
                  peakConfidence: 1,
                  rawMetrics: {},
                },
              ],
            },
          });
          expect(res2.statusCode).toBe(200);

          const fmRow = stack2.sqlite
            .prepare(
              `SELECT severity, is_correlated_artifact AS isCorrelated
               FROM violation_events WHERE attempt_id = 'att-sec' AND event_type = 'face_missing'`,
            )
            .get() as { severity: string; isCorrelated: number };
          expect(fmRow.severity).toBe('HARD');
          expect(fmRow.isCorrelated).toBe(0);

          const triage2 = stack2.evaluateAttempt('att-sec');
          expect(triage2.triageBucket).toBe('RED');
          expect(triage2.riskSummary.externalPasteCount).toBe(2);
        } finally {
          await app2.close();
        }
      } finally {
        await stack2.app.close();
        stack2.sqlite.close();
      }
    } finally {
      await stack.app.close();
      stack.sqlite.close();
    }
  });
});
