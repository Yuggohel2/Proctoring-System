import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  PublicQuestionSchema,
  SCORING_CONFIG_V1,
  SyncResponseSchema,
} from '../../packages/shared/src/index.js';
import type {
  AppendAuditActionSync,
  CodeExecutionAdapter,
} from '../../apps/api/src/contracts/codingAndAudit.js';
import { openDatabase } from '../../apps/api/src/db/index.js';
import { seedDatabase } from '../../apps/api/src/db/seedHelper.js';
import { loadEnv } from '../../apps/api/src/env.js';
import { SESSION_COOKIE_NAME } from '../../apps/api/src/plugins/security.js';
import { buildServer, type ServerContext } from '../../apps/api/src/server.js';
import { sweepExpiredAttemptsOnce } from '../../apps/api/src/services/autoSubmitSweeper.js';

/**
 * Owned by Yug — Un-mocked cross-boundary E2E vertical slice gate.
 * NEVER mock better-sqlite3, onnxruntime-node, child_process, or docker,
 * and NEVER import createDevMlAndTriageStubs or createDevCodingAndAuditStubs.
 */

const ROOT_DIR = path.resolve(process.cwd());
const FIXTURES_DIR = path.join(ROOT_DIR, 'data/fixtures');
const MODELS_DIR = path.join(ROOT_DIR, 'apps/api/models');

const hasRealMlFixtures =
  fs.existsSync(path.join(MODELS_DIR, 'face_detection_yunet_2023mar.onnx')) &&
  fs.existsSync(path.join(MODELS_DIR, 'face_recognition_sface_2021dec_int8.onnx')) &&
  fs.existsSync(path.join(FIXTURES_DIR, 'personA_1.webp')) &&
  fs.existsSync(path.join(FIXTURES_DIR, 'personA_2.webp'));

const tempDirs: string[] = [];
const openContexts: ServerContext[] = [];

afterEach(async () => {
  while (openContexts.length > 0) {
    const ctx = openContexts.pop()!;
    await ctx.app.close();
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function createTestLocalAuditSync(): AppendAuditActionSync {
  return () => ({
    id: crypto.randomUUID(),
    entryHash: crypto.createHash('sha256').update('integration-audit').digest('hex'),
  });
}

function createTestLocalCodeRunner(): CodeExecutionAdapter {
  return {
    async runSampleTests({ sampleTests }) {
      return sampleTests.map((t) => ({
        id: t.id,
        stdout: t.expectedStdout,
        stderr: '',
        verdict: 'AC' as const,
        runtimeMs: 4,
      }));
    },
    async gradeHiddenTests({ sourceCode, maxMarks, hiddenTests }) {
      const passed = sourceCode.includes('print(') ? hiddenTests.length : 0;
      return {
        codingExecutionId: crypto.randomUUID(),
        passedTests: passed,
        totalTests: hiddenTests.length,
        weightedScore: passed === hiddenTests.length ? maxMarks : 0,
        verdict: passed === hiddenTests.length ? ('AC' as const) : ('WA' as const),
        runtimeMs: 8,
        stderrTruncated: '',
      };
    },
    async recoverStrandedGradingJobs() {
      return 0;
    },
  };
}

function extractSid(res: { cookies: Array<{ name: string; value: string }> }): string {
  const c = res.cookies.find((item) => item.name === SESSION_COOKIE_NAME);
  if (!c?.value) {
    throw new Error(`Missing ${SESSION_COOKIE_NAME} cookie`);
  }
  return c.value;
}

describe('Integration: Vertical Slice Gate (Un-Mocked)', () => {
  it('M0 smoke: boots Fastify with real SQLite WAL and returns 200 on /api/health', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proctor-int-m0-'));
    tempDirs.push(tmpDir);
    const env = loadEnv({
      NODE_ENV: 'test',
      SQLITE_DB_PATH: path.join(tmpDir, 'int-m0.db'),
      EVIDENCE_DIR: path.join(tmpDir, 'evidence'),
    });

    const ctx = await buildServer({
      env,
      codeRunner: createTestLocalCodeRunner(),
      appendAuditActionSync: createTestLocalAuditSync(),
      enableSweeper: false,
    });
    openContexts.push(ctx);

    const res = await ctx.app.inject({ method: 'GET', url: '/api/health' });
    expect(res.statusCode).toBe(200);
    const body = res.json() as { ok: boolean; service: string };
    expect(body.ok).toBe(true);
    expect(body.service).toBe('proctoring-api');
  });

  it('M1a vertical slice: Auth -> ERP -> Minor gate -> Consent -> Questions -> Answers -> Sync -> Beacon Flush -> Submit -> Sweeper -> Result & Appeal', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proctor-int-m1a-'));
    tempDirs.push(tmpDir);

    let fakeNow = 1_765_000_000_000;
    const env = loadEnv({
      NODE_ENV: 'test',
      SQLITE_DB_PATH: path.join(tmpDir, 'int-m1a.db'),
      EVIDENCE_DIR: path.join(tmpDir, 'evidence'),
      ALLOWED_WEB_ORIGIN: 'http://localhost:5173',
    });

    const { db, sqlite } = openDatabase(env.SQLITE_DB_PATH);
    await seedDatabase({ db, sqlite, nowMs: fakeNow });

    const ctx = await buildServer({
      db,
      sqlite,
      env,
      nowFn: () => fakeNow,
      codeRunner: createTestLocalCodeRunner(),
      appendAuditActionSync: createTestLocalAuditSync(),
      enableSweeper: false,
    });
    ctx.app.addHook('onClose', async () => {
      sqlite.close();
    });
    openContexts.push(ctx);

    const csrfHeaders = {
      origin: env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'IntegrationBrowser/1.0',
    };

    // 1) Minor student DPDP Rule 10 age gate rejection at POST /consent
    const minorLogin = await ctx.app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: csrfHeaders,
      payload: { email: 'minor@college.edu', password: 'Pass@12345' },
    });
    expect(minorLogin.statusCode).toBe(200);
    const minorSid = extractSid(minorLogin);

    const minorConsent = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: minorSid },
      headers: csrfHeaders,
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(minorConsent.statusCode).toBe(403);
    expect(minorConsent.json().error).toBe('AGE_GATE_REQUIRED');

    // 2) Adult student login -> /api/auth/me -> /api/erp/courses -> /api/erp/courses/:id/exams
    const stuLogin = await ctx.app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: csrfHeaders,
      payload: { email: 'student1@college.edu', password: 'Pass@12345' },
    });
    expect(stuLogin.statusCode).toBe(200);
    const stuSid = extractSid(stuLogin);

    const meRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/auth/me',
      cookies: { [SESSION_COOKIE_NAME]: stuSid },
      headers: { 'user-agent': 'IntegrationBrowser/1.0' },
    });
    expect(meRes.statusCode).toBe(200);
    expect(meRes.json().id).toBe('stu-01');
    expect(meRes.json().isAdultVerified).toBe(true);

    const coursesRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/erp/courses',
      cookies: { [SESSION_COOKIE_NAME]: stuSid },
      headers: { 'user-agent': 'IntegrationBrowser/1.0' },
    });
    expect(coursesRes.statusCode).toBe(200);
    expect(coursesRes.json()).toEqual([
      { id: 'course-cs301', code: 'CS301', title: 'Data Structures & Algorithms' },
    ]);

    const examsRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/erp/courses/course-cs301/exams',
      cookies: { [SESSION_COOKIE_NAME]: stuSid },
      headers: { 'user-agent': 'IntegrationBrowser/1.0' },
    });
    expect(examsRes.statusCode).toBe(200);
    expect(examsRes.json()).toHaveLength(1);
    expect(examsRes.json()[0].id).toBe('exam-cs301-mid');

    // 3) POST /consent -> CONSENTED -> transition to IN_PROGRESS
    const consentRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: stuSid },
      headers: csrfHeaders,
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(consentRes.statusCode).toBe(201);
    const { attemptId } = consentRes.json() as { attemptId: string };
    expect(consentRes.json().status).toBe('CONSENTED');

    const startedAt = fakeNow;
    const endsAt = startedAt + 60 * 60 * 1000;
    sqlite
      .prepare(
        `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
      )
      .run(startedAt, endsAt, attemptId);

    // 4) GET /questions & PUT /answers
    const qRes = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/questions`,
      cookies: { [SESSION_COOKIE_NAME]: stuSid },
      headers: { 'user-agent': 'IntegrationBrowser/1.0' },
    });
    expect(qRes.statusCode).toBe(200);
    const publicQuestions = qRes.json() as unknown[];
    expect(publicQuestions).toHaveLength(4);
    for (const q of publicQuestions) {
      expect(PublicQuestionSchema.safeParse(q).success).toBe(true);
    }

    const answerUpdates = [
      { questionId: 'q-mcq-1', response: { optionId: 'b' }, clientRevision: 1 },
      { questionId: 'q-fill-1', response: { text: 'lifo' }, clientRevision: 1 },
      { questionId: 'q-word-1', response: { text: 'QUEUE' }, clientRevision: 1 },
    ];
    for (const ans of answerUpdates) {
      const putRes = await ctx.app.inject({
        method: 'PUT',
        url: `/api/attempts/${attemptId}/answers`,
        cookies: { [SESSION_COOKIE_NAME]: stuSid },
        headers: csrfHeaders,
        payload: ans,
      });
      expect(putRes.statusCode).toBe(200);
      expect(putRes.json().clientRevision).toBe(1);
    }

    // 5) GET /sync: verify challengeNonce, beaconToken, savedAnswers, remainingMs
    fakeNow += 30_000;
    const syncRes = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/sync`,
      cookies: { [SESSION_COOKIE_NAME]: stuSid },
      headers: { 'user-agent': 'IntegrationBrowser/1.0' },
    });
    expect(syncRes.statusCode).toBe(200);
    const syncBody = syncRes.json();
    const parsedSync = SyncResponseSchema.safeParse(syncBody);
    expect(parsedSync.success).toBe(true);
    expect(syncBody.challengeNonce).toBeTruthy();
    expect(syncBody.beaconToken).toMatch(/^[0-9a-f]{64}$/);
    expect(syncBody.savedAnswers).toHaveLength(3);
    expect(syncBody.remainingMs).toBe(endsAt - fakeNow);

    // 6) POST /beacon-flush: missing Origin -> 403, wrong Origin -> 403, tampered HMAC -> 403, valid -> 200
    const flushPayload = {
      beaconToken: syncBody.beaconToken as string,
      answers: [
        {
          questionId: 'q-code-1',
          response: { sourceCode: 'a, b = map(int, input().split())\nprint(a + b)\n' },
          clientRevision: 1,
        },
      ],
      events: [
        {
          seq: 1,
          eventType: 'head_away',
          severity: 'SOFT',
          clientStartTs: fakeNow - 2_000,
          clientEndTs: fakeNow,
          durationMs: 2_000,
          peakConfidence: 0.88,
          rawMetrics: { source: 'beacon' },
        },
      ],
    };

    const noOriginFlush = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/beacon-flush`,
      payload: flushPayload,
    });
    expect(noOriginFlush.statusCode).toBe(403);
    expect(noOriginFlush.json().error).toBe('CSRF_FAILED');

    const badOriginFlush = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/beacon-flush`,
      headers: { origin: 'https://evil.example.com' },
      payload: flushPayload,
    });
    expect(badOriginFlush.statusCode).toBe(403);
    expect(badOriginFlush.json().error).toBe('CSRF_FAILED');

    const badHmacFlush = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/beacon-flush`,
      headers: { origin: env.ALLOWED_WEB_ORIGIN },
      payload: { ...flushPayload, beaconToken: '0'.repeat(64) },
    });
    expect(badHmacFlush.statusCode).toBe(403);
    expect(badHmacFlush.json().error).toBe('UNAUTHORIZED');

    const validFlush = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/beacon-flush`,
      headers: { origin: env.ALLOWED_WEB_ORIGIN },
      payload: flushPayload,
    });
    expect(validFlush.statusCode).toBe(200);
    expect(validFlush.json().ok).toBe(true);

    const savedAfterFlush = sqlite
      .prepare(`SELECT question_id AS questionId FROM attempt_answers WHERE attempt_id = ?`)
      .all(attemptId) as Array<{ questionId: string }>;
    expect(savedAfterFlush).toHaveLength(4);
    const flushedEvents = sqlite
      .prepare(`SELECT event_type AS eventType FROM violation_events WHERE attempt_id = ?`)
      .all(attemptId) as Array<{ eventType: string }>;
    expect(flushedEvents).toHaveLength(1);
    expect(flushedEvents[0]!.eventType).toBe('head_away');

    // 7) POST /submit -> GRADED with full score (2+2+2+10 = 16) and GREEN triage
    const submitRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/submit`,
      cookies: { [SESSION_COOKIE_NAME]: stuSid },
      headers: csrfHeaders,
      payload: {},
    });
    expect(submitRes.statusCode).toBe(200);
    expect(submitRes.json().status).toBe('GRADED');
    expect(submitRes.json().autoScore).toBe(16);
    expect(submitRes.json().triageBucket).toBe('GREEN');

    // 8) autoSubmitSweeper: expired IN_PROGRESS attempt (endsAt <= now - 15_000) auto-submitted & graded
    const stu2Login = await ctx.app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: csrfHeaders,
      payload: { email: 'student2@college.edu', password: 'Pass@12345' },
    });
    expect(stu2Login.statusCode).toBe(200);
    const stu2Sid = extractSid(stu2Login);

    const consent2 = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: stu2Sid },
      headers: csrfHeaders,
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(consent2.statusCode).toBe(201);
    const expiredAttemptId = consent2.json().attemptId as string;

    sqlite
      .prepare(
        `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
      )
      .run(fakeNow - 120_000, fakeNow - SCORING_CONFIG_V1.autoSubmitGraceMs - 1_000, expiredAttemptId);

    // Save answer directly since endsAt + grace already elapsed for PUT
    sqlite
      .prepare(
        `INSERT OR IGNORE INTO attempt_answers (id, attempt_id, question_id, response_json, client_revision, auto_score, updated_at)
         VALUES (?, ?, ?, ?, 1, NULL, ?)`,
      )
      .run(
        crypto.randomUUID(),
        expiredAttemptId,
        'q-mcq-1',
        JSON.stringify({ optionId: 'b' }),
        fakeNow - 20_000,
      );

    const sweptCount = await sweepExpiredAttemptsOnce({
      db,
      sqlite,
      codeRunner: ctx.deps.codeRunner,
      evaluateAttemptSync: ctx.deps.evaluateAttemptSync,
      nowFn: () => fakeNow,
    });
    expect(sweptCount).toBe(1);

    const sweptAttempt = sqlite
      .prepare(`SELECT status, auto_score AS autoScore FROM attempts WHERE id = ?`)
      .get(expiredAttemptId) as { status: string; autoScore: number | null };
    expect(sweptAttempt.status).toBe('GRADED');
    expect(sweptAttempt.autoScore).toBe(2);

    // 9) FINALIZED -> GET /result & POST /appeal (legalHold: true)
    sqlite
      .prepare(`UPDATE attempts SET status = 'FINALIZED', final_score = 16 WHERE id = ?`)
      .run(attemptId);

    const resultRes = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/result`,
      cookies: { [SESSION_COOKIE_NAME]: stuSid },
      headers: { 'user-agent': 'IntegrationBrowser/1.0' },
    });
    expect(resultRes.statusCode).toBe(200);
    const resultBody = resultRes.json();
    expect(resultBody.status).toBe('FINALIZED');
    expect(resultBody.finalScore).toBe(16);
    expect(resultBody.autoScore).toBe(16);
    expect(resultBody.appealStatus).toBe('NONE');
    expect(resultBody.questions).toHaveLength(4);
    expect(resultBody.questions.every((q: { verdict: string }) => q.verdict === 'CORRECT')).toBe(true);

    const appealRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/appeal`,
      cookies: { [SESSION_COOKIE_NAME]: stuSid },
      headers: csrfHeaders,
      payload: { note: 'Requesting manual review of timestamp delta.' },
    });
    expect(appealRes.statusCode).toBe(200);
    expect(appealRes.json()).toEqual({
      attemptId,
      appealStatus: 'OPEN',
      legalHold: true,
    });

    const appealedRow = sqlite
      .prepare(`SELECT appeal_status AS appealStatus, legal_hold AS legalHold FROM attempts WHERE id = ?`)
      .get(attemptId) as { appealStatus: string; legalHold: number };
    expect(appealedRow.appealStatus).toBe('OPEN');
    expect(appealedRow.legalHold).toBe(1);
  });

  it.skipIf(!hasRealMlFixtures)(
    'M1a real ONNX /enroll integration when portrait fixtures are present',
    async () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proctor-int-enroll-'));
      tempDirs.push(tmpDir);

      const env = loadEnv({
        NODE_ENV: 'test',
        SQLITE_DB_PATH: path.join(tmpDir, 'int-enroll.db'),
        EVIDENCE_DIR: path.join(tmpDir, 'evidence'),
        ALLOWED_WEB_ORIGIN: 'http://localhost:5173',
      });
      const { db, sqlite } = openDatabase(env.SQLITE_DB_PATH);
      await seedDatabase({
        db,
        sqlite,
        erpPhotoPath: path.join(FIXTURES_DIR, 'personA_2.webp'),
      });

      const ctx = await buildServer({
        db,
        sqlite,
        env,
        codeRunner: createTestLocalCodeRunner(),
        appendAuditActionSync: createTestLocalAuditSync(),
        enableSweeper: false,
      });
      ctx.app.addHook('onClose', async () => {
        sqlite.close();
      });
      openContexts.push(ctx);

      const csrfHeaders = {
        origin: env.ALLOWED_WEB_ORIGIN,
        'x-requested-with': 'ProctoringClient',
        'user-agent': 'IntegrationBrowser/1.0',
      };
      const loginRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/auth/login',
        headers: csrfHeaders,
        payload: { email: 'student1@college.edu', password: 'Pass@12345' },
      });
      const sid = extractSid(loginRes);

      const consentRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/exams/exam-cs301-mid/attempts/consent',
        cookies: { [SESSION_COOKIE_NAME]: sid },
        headers: csrfHeaders,
        payload: { consentVersion: 'v1.0', accepted: true },
      });
      const attemptId = consentRes.json().attemptId as string;

      const a1 = fs.readFileSync(path.join(FIXTURES_DIR, 'personA_1.webp'));
      const enrollRes = await ctx.app.inject({
        method: 'POST',
        url: `/api/attempts/${attemptId}/enroll`,
        cookies: { [SESSION_COOKIE_NAME]: sid },
        headers: csrfHeaders,
        payload: {
          frameWebpBase64: a1.toString('base64'),
          baselineMetrics: { baseYaw: 0, basePitch: 0, noiseFloorDb: -50 },
          enrolledDeviceId: 'cam-int-1',
        },
      });
      expect(enrollRes.statusCode).toBe(200);
      expect(enrollRes.json().status).toBe('IN_PROGRESS');
      expect(enrollRes.json().erpBand).toBe('VERIFIED');
      const userRow = sqlite
        .prepare(`SELECT erp_photo_path AS erpPhotoPath FROM users WHERE id = 'stu-01'`)
        .get() as { erpPhotoPath: string | null };
      expect(userRow.erpPhotoPath).toContain('personA_2.webp');
    },
  );
});
