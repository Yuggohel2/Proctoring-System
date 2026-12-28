import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import type * as Argon2Type from '@node-rs/argon2';
import { afterEach, describe, expect, it } from 'vitest';
import { PublicQuestionSchema, SCORING_CONFIG_V1 } from '../../packages/shared/src/index.js';
import type {
  AppendAuditActionSync,
  CodeExecutionAdapter,
} from '../../apps/api/src/contracts/codingAndAudit.js';
import { openDatabase } from '../../apps/api/src/db/index.js';
import { seedDatabase } from '../../apps/api/src/db/seedHelper.js';
import {
  DEV_BEACON_HMAC_SECRET,
  DEV_EVIDENCE_ENC_KEY_V1,
  DEV_SESSION_SECRET,
  loadEnv,
} from '../../apps/api/src/env.js';
import { SESSION_COOKIE_NAME } from '../../apps/api/src/plugins/security.js';
import { buildServer, type ServerContext } from '../../apps/api/src/server.js';
import { sweepExpiredAttemptsOnce } from '../../apps/api/src/services/autoSubmitSweeper.js';
import { createTriageEvaluator } from '../../apps/api/src/services/triageEvaluator.js';

const apiRequire = createRequire(new URL('../../apps/api/package.json', import.meta.url));
const { hash } = apiRequire('@node-rs/argon2') as typeof Argon2Type;

/**
 * Owned by Yug — Security Tests #1, #2, #3, #10, #11, #15, #16.
 * (#3 moved here from Mitansh so Mitansh stays 100% Docker-free on 4 GB RAM.)
 * NEVER mock better-sqlite3, onnxruntime-node, child_process, or docker here.
 */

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

function createNoopAuditSync(): AppendAuditActionSync {
  return () => ({
    id: crypto.randomUUID(),
    entryHash: crypto.createHash('sha256').update('test-audit').digest('hex'),
  });
}

function createCountingCodeRunner(options?: {
  delayMs?: number;
  onGrade?: (sourceCode: string) => void;
}): CodeExecutionAdapter {
  return {
    async runSampleTests({ sampleTests }) {
      return sampleTests.map((t) => ({
        id: t.id,
        stdout: t.expectedStdout,
        stderr: '',
        verdict: 'AC' as const,
        runtimeMs: 5,
      }));
    },
    async gradeHiddenTests({ sourceCode, maxMarks, hiddenTests }) {
      options?.onGrade?.(sourceCode);
      if (options?.delayMs) {
        await new Promise((resolve) => setTimeout(resolve, options.delayMs));
      }
      return {
        codingExecutionId: crypto.randomUUID(),
        passedTests: hiddenTests.length,
        totalTests: hiddenTests.length,
        weightedScore: maxMarks,
        verdict: 'AC' as const,
        runtimeMs: 12,
        stderrTruncated: '',
      };
    },
    async recoverStrandedGradingJobs() {
      return 0;
    },
  };
}

async function createRealAuthTestStack(overrides?: {
  nowFn?: () => number;
  codeRunner?: CodeExecutionAdapter;
}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proctor-sec-yug-'));
  tempDirs.push(tmpDir);

  const env = loadEnv({
    NODE_ENV: 'test',
    SQLITE_DB_PATH: path.join(tmpDir, 'sec-yug.db'),
    EVIDENCE_DIR: path.join(tmpDir, 'evidence'),
    ALLOWED_WEB_ORIGIN: 'http://localhost:5173',
  });

  const { db, sqlite } = openDatabase(env.SQLITE_DB_PATH);
  const nowMs = overrides?.nowFn ? overrides.nowFn() : Date.now();
  await seedDatabase({ db, sqlite, nowMs });

  const ctx = await buildServer({
    db,
    sqlite,
    env,
    nowFn: overrides?.nowFn,
    codeRunner: overrides?.codeRunner ?? createCountingCodeRunner(),
    appendAuditActionSync: createNoopAuditSync(),
    enableSweeper: false,
  });

  // buildServer only closes sqlite onClose when it opened it, so register cleanup hook
  ctx.app.addHook('onClose', async () => {
    sqlite.close();
  });
  openContexts.push(ctx);
  return ctx;
}

function extractSessionCookie(res: { cookies: Array<{ name: string; value: string }> }): string {
  const cookie = res.cookies.find((c) => c.name === SESSION_COOKIE_NAME);
  if (!cookie?.value) {
    throw new Error(`Expected ${SESSION_COOKIE_NAME} cookie in response`);
  }
  return cookie.value;
}

async function loginStudent(
  ctx: ServerContext,
  email: string,
  password = 'Pass@12345',
  userAgent = 'VitestAgent/1.0',
): Promise<string> {
  const res = await ctx.app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': userAgent,
    },
    payload: { email, password },
  });
  expect(res.statusCode).toBe(200);
  return extractSessionCookie(res);
}

async function consentAndStartAttempt(
  ctx: ServerContext,
  sid: string,
  examId = 'exam-cs301-mid',
  userAgent = 'VitestAgent/1.0',
  extraHeaders?: Record<string, string>,
): Promise<{ attemptId: string; questionOrderSeed: string }> {
  const consentRes = await ctx.app.inject({
    method: 'POST',
    url: `/api/exams/${examId}/attempts/consent`,
    cookies: { [SESSION_COOKIE_NAME]: sid },
    headers: {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': userAgent,
      ...extraHeaders,
    },
    payload: { consentVersion: 'v1.0', accepted: true },
  });
  expect(consentRes.statusCode).toBe(201);
  const { attemptId, questionOrderSeed } = consentRes.json() as {
    attemptId: string;
    questionOrderSeed: string;
  };

  // Transition CONSENTED -> IN_PROGRESS directly in SQLite when portrait fixtures are absent
  const now = Date.now();
  ctx.sqlite
    .prepare(
      `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
    )
    .run(now, now + 60 * 60 * 1000, attemptId);

  return { attemptId, questionOrderSeed };
}

describe('Security: Yug — Auth & Exam Core (#1, #2, #3, #10, #11, #15, #16)', () => {
  it('#1 BOLA/IDOR: Student A cannot read, sync, answer, submit, view result, or appeal Student B attempt (403)', async () => {
    const ctx = await createRealAuthTestStack();
    const sidA = await loginStudent(ctx, 'student1@college.edu');
    const sidB = await loginStudent(ctx, 'student2@college.edu');

    const { attemptId: attemptB } = await consentAndStartAttempt(ctx, sidB);

    const reqHeaders = {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'VitestAgent/1.0',
    };

    const rQuestions = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptB}/questions`,
      cookies: { [SESSION_COOKIE_NAME]: sidA },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    expect(rQuestions.statusCode).toBe(403);
    expect(rQuestions.json().error).toBe('FORBIDDEN');

    const rSync = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptB}/sync`,
      cookies: { [SESSION_COOKIE_NAME]: sidA },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    expect(rSync.statusCode).toBe(403);
    expect(rSync.json().error).toBe('FORBIDDEN');

    const rAnswers = await ctx.app.inject({
      method: 'PUT',
      url: `/api/attempts/${attemptB}/answers`,
      cookies: { [SESSION_COOKIE_NAME]: sidA },
      headers: reqHeaders,
      payload: {
        questionId: 'q-mcq-1',
        response: { optionId: 'b' },
        clientRevision: 1,
      },
    });
    expect(rAnswers.statusCode).toBe(403);
    expect(rAnswers.json().error).toBe('FORBIDDEN');

    const rSubmit = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptB}/submit`,
      cookies: { [SESSION_COOKIE_NAME]: sidA },
      headers: reqHeaders,
      payload: {},
    });
    expect(rSubmit.statusCode).toBe(403);
    expect(rSubmit.json().error).toBe('FORBIDDEN');

    // Also test post-FINALIZED /result and /appeal BOLA
    ctx.sqlite
      .prepare(`UPDATE attempts SET status = 'FINALIZED', auto_score = 10, final_score = 10 WHERE id = ?`)
      .run(attemptB);

    const rResult = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptB}/result`,
      cookies: { [SESSION_COOKIE_NAME]: sidA },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    expect(rResult.statusCode).toBe(403);
    expect(rResult.json().error).toBe('FORBIDDEN');

    const rAppeal = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptB}/appeal`,
      cookies: { [SESSION_COOKIE_NAME]: sidA },
      headers: reqHeaders,
      payload: { note: 'Cross-student appeal attempt' },
    });
    expect(rAppeal.statusCode).toBe(403);
    expect(rAppeal.json().error).toBe('FORBIDDEN');
  });

  it('#2 Answer-key & hidden-test leakage: GET /questions never leaks answerKeyJson/hiddenTestsJson/hidden expectedStdout/weight and ERP never leaks hashes', async () => {
    const ctx = await createRealAuthTestStack();

    // Set both accessCodeHash and sebConfigKeyHash on a second exam to verify ERP projection strips them
    const sebKeyHash = 'a'.repeat(64);
    const accessHash = await hash('SECRET-CODE');
    const now = Date.now();
    ctx.sqlite
      .prepare(
        `INSERT INTO exams (id, course_id, title, status, starts_at, ends_at, duration_min, access_code_hash, require_seb, seb_config_key_hash, policy_json, created_at)
         VALUES (?, ?, ?, 'ACTIVE', ?, ?, 60, ?, 1, ?, '{}', ?)`,
      )
      .run(
        'exam-cs301-secret',
        'course-cs301',
        'Protected Exam',
        now - 60_000,
        now + 3_600_000,
        accessHash,
        sebKeyHash,
        now,
      );

    const sid = await loginStudent(ctx, 'student1@college.edu');

    const erpRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/erp/courses/course-cs301/exams',
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    expect(erpRes.statusCode).toBe(200);
    const erpText = erpRes.body;
    expect(erpText).not.toContain('accessCodeHash');
    expect(erpText).not.toContain('sebConfigKeyHash');
    expect(erpText).not.toContain(sebKeyHash);
    expect(erpText).not.toContain(accessHash);

    const protectedSummary = (erpRes.json() as Array<Record<string, unknown>>).find(
      (e) => e.id === 'exam-cs301-secret',
    );
    expect(protectedSummary).toBeDefined();
    expect(protectedSummary!.requiresAccessCode).toBe(true);
    expect(protectedSummary!.requireSeb).toBe(true);

    // Now test GET /api/attempts/:id/questions on seeded exam
    const { attemptId } = await consentAndStartAttempt(ctx, sid);

    // Give hidden tests distinctive stdout values to prove they never appear in /questions
    ctx.sqlite
      .prepare(`UPDATE questions SET hidden_tests_json = ? WHERE id = ?`)
      .run(
        JSON.stringify([
          {
            id: 'h-secret-1',
            stdin: '100 200\n',
            expectedStdout: 'HIDDEN_SENTINEL_STDOUT_9911',
            comparisonMode: 'EXACT_TRIM',
            timeLimitMs: 3000,
            weight: 3,
          },
        ]),
        'q-code-1',
      );

    const qRes1 = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/questions`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    expect(qRes1.statusCode).toBe(200);

    const qRes2 = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/questions`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    expect(qRes2.statusCode).toBe(200);

    // Deterministic shuffle under questionOrderSeed
    expect(qRes1.body).toBe(qRes2.body);

    const rawBody = qRes1.body;
    expect(rawBody).not.toContain('answerKeyJson');
    expect(rawBody).not.toContain('answerKey');
    expect(rawBody).not.toContain('hiddenTestsJson');
    expect(rawBody).not.toContain('hiddenTests');
    expect(rawBody).not.toContain('HIDDEN_SENTINEL_STDOUT_9911');
    expect(rawBody).not.toContain('"weight"');

    const items = qRes1.json() as unknown[];
    expect(items).toHaveLength(4);
    for (const item of items) {
      const parsed = PublicQuestionSchema.safeParse(item);
      expect(parsed.success).toBe(true);
    }
  });

  it('#10 Concurrent login lock: second session during IN_PROGRESS revokes old session, logs HARD concurrent_session_detected, and handles CONSENTED/IN_PROGRESS consent takeover', async () => {
    const ctx = await createRealAuthTestStack();

    // Part A: IN_PROGRESS on Session 1 -> second login on Session 2 revokes Session 1
    const sid1 = await loginStudent(ctx, 'student1@college.edu', 'Pass@12345', 'DeviceOne/1.0');
    const { attemptId } = await consentAndStartAttempt(
      ctx,
      sid1,
      'exam-cs301-mid',
      'DeviceOne/1.0',
    );

    const sid2 = await loginStudent(ctx, 'student1@college.edu', 'Pass@12345', 'DeviceTwo/2.0');
    expect(sid2).not.toBe(sid1);

    // Session 1 must now be revoked (401 UNAUTHORIZED)
    const oldMeRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/auth/me',
      cookies: { [SESSION_COOKIE_NAME]: sid1 },
      headers: { 'user-agent': 'DeviceOne/1.0' },
    });
    expect(oldMeRes.statusCode).toBe(401);

    const oldSyncRes = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/sync`,
      cookies: { [SESSION_COOKIE_NAME]: sid1 },
      headers: { 'user-agent': 'DeviceOne/1.0' },
    });
    expect(oldSyncRes.statusCode).toBe(401);

    // Session 2 can sync and use rotated beaconToken
    const sync2 = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/sync`,
      cookies: { [SESSION_COOKIE_NAME]: sid2 },
      headers: { 'user-agent': 'DeviceTwo/2.0' },
    });
    expect(sync2.statusCode).toBe(200);
    expect(sync2.json().beaconToken).toBeTruthy();

    // SERVER HARD concurrent_session_detected must be persisted
    const eventsAfterLoginTakeover = ctx.sqlite
      .prepare(
        `SELECT source, severity, event_type AS eventType FROM violation_events WHERE attempt_id = ?`,
      )
      .all(attemptId) as Array<{ source: string; severity: string; eventType: string }>;
    expect(eventsAfterLoginTakeover).toHaveLength(1);
    expect(eventsAfterLoginTakeover[0]!.source).toBe('SERVER');
    expect(eventsAfterLoginTakeover[0]!.severity).toBe('HARD');
    expect(eventsAfterLoginTakeover[0]!.eventType).toBe('concurrent_session_detected');

    // Part B: Session 3 logs in while CONSENTED on another student, then Session 2 vs Session 3 consent/takeover:
    // Student 2 consents on SessA (CONSENTED), SessB logs in while still CONSENTED,
    // SessA starts attempt -> IN_PROGRESS, then SessB calls POST /consent -> triggers takeover & revokes SessA.
    const sessA = await loginStudent(ctx, 'student2@college.edu', 'Pass@12345', 'BrowserA/1.0');
    const consentA = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: sessA },
      headers: {
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'x-requested-with': 'ProctoringClient',
        'user-agent': 'BrowserA/1.0',
      },
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(consentA.statusCode).toBe(201);
    const att2Id = consentA.json().attemptId as string;

    // SessB logs in while attempt is still CONSENTED (does not revoke SessA yet)
    const sessB = await loginStudent(ctx, 'student2@college.edu', 'Pass@12345', 'BrowserB/2.0');

    // SessA transitions to IN_PROGRESS
    const now = Date.now();
    ctx.sqlite
      .prepare(
        `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
      )
      .run(now, now + 3_600_000, att2Id);

    // SessB later calls POST /consent -> must take over IN_PROGRESS attempt, revoke SessA, and log HARD concurrent_session_detected
    const consentB = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: sessB },
      headers: {
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'x-requested-with': 'ProctoringClient',
        'user-agent': 'BrowserB/2.0',
      },
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(consentB.statusCode).toBe(200);

    const sessACheck = await ctx.app.inject({
      method: 'GET',
      url: '/api/auth/me',
      cookies: { [SESSION_COOKIE_NAME]: sessA },
      headers: { 'user-agent': 'BrowserA/1.0' },
    });
    expect(sessACheck.statusCode).toBe(401);

    const att2Events = ctx.sqlite
      .prepare(`SELECT severity, event_type AS eventType FROM violation_events WHERE attempt_id = ?`)
      .all(att2Id) as Array<{ severity: string; eventType: string }>;
    expect(att2Events).toHaveLength(1);
    expect(att2Events[0]!.severity).toBe('HARD');
    expect(att2Events[0]!.eventType).toBe('concurrent_session_detected');
  });

  it('#10b Concurrent login blocked by exam policy (blockConcurrentLogin: true): second POST /api/auth/login returns 409 without cookie and keeps Session 1 active', async () => {
    const ctx = await createRealAuthTestStack();
    const now = Date.now();
    ctx.sqlite
      .prepare(
        `INSERT INTO exams (id, course_id, title, status, starts_at, ends_at, duration_min, access_code_hash, require_seb, seb_config_key_hash, policy_json, created_at)
         VALUES (?, ?, ?, 'ACTIVE', ?, ?, 60, NULL, 0, NULL, ?, ?)`,
      )
      .run(
        'exam-cs301-strict',
        'course-cs301',
        'Strict Single-Session Exam',
        now - 60_000,
        now + 3_600_000,
        JSON.stringify({ blockConcurrentLogin: true }),
        now,
      );

    const sid1 = await loginStudent(ctx, 'student1@college.edu', 'Pass@12345', 'DeviceOne/1.0');
    await consentAndStartAttempt(ctx, sid1, 'exam-cs301-strict', 'DeviceOne/1.0');

    // Second login from another device must be rejected with 409 CONFLICT and zero session cookie
    const blockedLogin = await ctx.app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: {
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'x-requested-with': 'ProctoringClient',
        'user-agent': 'DeviceTwo/2.0',
      },
      payload: { email: 'student1@college.edu', password: 'Pass@12345' },
    });
    expect(blockedLogin.statusCode).toBe(409);
    expect(blockedLogin.json().error).toBe('CONFLICT');
    expect(blockedLogin.cookies.find((c) => c.name === SESSION_COOKIE_NAME)).toBeUndefined();

    // Session 1 must remain active
    const meRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/auth/me',
      cookies: { [SESSION_COOKIE_NAME]: sid1 },
      headers: { 'user-agent': 'DeviceOne/1.0' },
    });
    expect(meRes.statusCode).toBe(200);
    expect(meRes.json().id).toBe('stu-01');
  });

  it('#11 Atomic double-submit CAS: 5 parallel POST /submit calls with final inline code run 1 grading job using latest sourceCode', async () => {
    let gradeCalls = 0;
    const seenSourceCodes: string[] = [];

    const ctx = await createRealAuthTestStack({
      codeRunner: createCountingCodeRunner({
        delayMs: 40,
        onGrade: (sourceCode) => {
          gradeCalls++;
          seenSourceCodes.push(sourceCode);
        },
      }),
    });

    const sid = await loginStudent(ctx, 'student1@college.edu');
    const { attemptId } = await consentAndStartAttempt(ctx, sid);

    const reqHeaders = {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'VitestAgent/1.0',
    };

    // Save older revision first
    const putRes = await ctx.app.inject({
      method: 'PUT',
      url: `/api/attempts/${attemptId}/answers`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: reqHeaders,
      payload: {
        questionId: 'q-code-1',
        response: { sourceCode: 'print("stale-v1")' },
        clientRevision: 1,
      },
    });
    expect(putRes.statusCode).toBe(200);

    const latestSourceCode = 'a, b = map(int, input().split())\nprint(a + b)\n';
    const submitPayload = {
      finalAnswers: [
        {
          questionId: 'q-code-1',
          response: { sourceCode: latestSourceCode },
          clientRevision: 2,
        },
      ],
    };

    // Fire 5 parallel POST /submit requests concurrently
    const results = await Promise.all(
      Array.from({ length: 5 }, () =>
        ctx.app.inject({
          method: 'POST',
          url: `/api/attempts/${attemptId}/submit`,
          cookies: { [SESSION_COOKIE_NAME]: sid },
          headers: reqHeaders,
          payload: submitPayload,
        }),
      ),
    );

    for (const r of results) {
      expect(r.statusCode).toBe(200);
    }

    expect(gradeCalls).toBe(1);
    expect(seenSourceCodes).toEqual([latestSourceCode]);

    const finalAttempt = ctx.sqlite
      .prepare(`SELECT status, auto_score AS autoScore FROM attempts WHERE id = ?`)
      .get(attemptId) as { status: string; autoScore: number | null };
    expect(finalAttempt.status).toBe('GRADED');
    expect(finalAttempt.autoScore).toBe(10);
  });

  it('#15 Brute-force protection: 6th failed login within 60s returns 429 while a different user on same IP is not blocked', async () => {
    let fakeNow = 1_760_000_000_000;
    const ctx = await createRealAuthTestStack({ nowFn: () => fakeNow });

    const headers = {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'VitestAgent/1.0',
    };

    for (let i = 1; i <= 5; i++) {
      const failRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/auth/login',
        headers,
        payload: { email: 'student1@college.edu', password: `WrongPass#${i}` },
      });
      expect(failRes.statusCode).toBe(401);
      fakeNow += 1_000;
    }

    // 6th failed attempt within 60s -> 429 RATE_LIMITED
    const sixthRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers,
      payload: { email: 'student1@college.edu', password: 'WrongPass#6' },
    });
    expect(sixthRes.statusCode).toBe(429);
    expect(sixthRes.json().error).toBe('RATE_LIMITED');

    // Different legitimate user on the same 127.0.0.1 IP must NOT be blocked
    const otherUserRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers,
      payload: { email: 'student2@college.edu', password: 'Pass@12345' },
    });
    expect(otherUserRes.statusCode).toBe(200);

    // After the 60s sliding window expires, valid login for student1 succeeds
    fakeNow += 65_000;
    const recoveredRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers,
      payload: { email: 'student1@college.edu', password: 'Pass@12345' },
    });
    expect(recoveredRes.statusCode).toBe(200);
  });

  it('#16 SEB canonical hash check: valid query-preserved hash (fragment stripped) passes; missing/wrong hash returns 403 SEB_REQUIRED', async () => {
    const ctx = await createRealAuthTestStack();
    const sebConfigKeyHash = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const now = Date.now();

    ctx.sqlite
      .prepare(
        `INSERT INTO exams (id, course_id, title, status, starts_at, ends_at, duration_min, access_code_hash, require_seb, seb_config_key_hash, policy_json, created_at)
         VALUES (?, ?, ?, 'ACTIVE', ?, ?, 60, NULL, 1, ?, '{}', ?)`,
      )
      .run(
        'exam-cs301-seb',
        'course-cs301',
        'SEB Locked Exam',
        now - 60_000,
        now + SCORING_CONFIG_V1.embeddingRetentionMs,
        sebConfigKeyHash,
        now,
      );

    const sid = await loginStudent(ctx, 'student1@college.edu');
    const host = 'localhost:5173';
    const consentPath = '/api/exams/exam-cs301-seb/attempts/consent?launch=1';
    const validConsentHash = crypto
      .createHash('sha256')
      .update(`http://${host}${consentPath}${sebConfigKeyHash}`)
      .digest('hex');

    // Missing SEB header on consent -> 403 SEB_REQUIRED
    const missingConsent = await ctx.app.inject({
      method: 'POST',
      url: `${consentPath}#section`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: {
        host,
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'x-requested-with': 'ProctoringClient',
        'user-agent': 'VitestAgent/1.0',
      },
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(missingConsent.statusCode).toBe(403);
    expect(missingConsent.json().error).toBe('SEB_REQUIRED');

    // Wrong SEB hash on consent -> 403 SEB_REQUIRED
    const wrongConsent = await ctx.app.inject({
      method: 'POST',
      url: `${consentPath}#section`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: {
        host,
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'x-requested-with': 'ProctoringClient',
        'x-safeexambrowser-configkeyhash': 'f'.repeat(64),
        'user-agent': 'VitestAgent/1.0',
      },
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(wrongConsent.statusCode).toBe(403);
    expect(wrongConsent.json().error).toBe('SEB_REQUIRED');

    // Valid canonical SEB hash on consent (with #fragment stripped and ?launch=1 preserved) -> 201
    const okConsent = await ctx.app.inject({
      method: 'POST',
      url: `${consentPath}#section`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: {
        host,
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'x-requested-with': 'ProctoringClient',
        'x-safeexambrowser-configkeyhash': validConsentHash,
        'user-agent': 'VitestAgent/1.0',
      },
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(okConsent.statusCode).toBe(201);
    const attemptId = okConsent.json().attemptId as string;

    ctx.sqlite
      .prepare(
        `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
      )
      .run(now, now + 3_600_000, attemptId);

    const questionsPathWithQuery = `/api/attempts/${attemptId}/questions?foo=bar`;
    const questionsPathNoQuery = `/api/attempts/${attemptId}/questions`;

    // Hash computed WITHOUT ?foo=bar must fail when request includes ?foo=bar (proves query preserved)
    const queryDroppedHash = crypto
      .createHash('sha256')
      .update(`http://${host}${questionsPathNoQuery}${sebConfigKeyHash}`)
      .digest('hex');

    const badQ = await ctx.app.inject({
      method: 'GET',
      url: `${questionsPathWithQuery}#frag`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: {
        host,
        'x-safeexambrowser-configkeyhash': queryDroppedHash,
        'user-agent': 'VitestAgent/1.0',
      },
    });
    expect(badQ.statusCode).toBe(403);
    expect(badQ.json().error).toBe('SEB_REQUIRED');

    // Valid canonical SEB hash preserving ?foo=bar and stripping #frag -> 200
    const validQHash = crypto
      .createHash('sha256')
      .update(`http://${host}${questionsPathWithQuery}${sebConfigKeyHash}`)
      .digest('hex');

    const okQ = await ctx.app.inject({
      method: 'GET',
      url: `${questionsPathWithQuery}#frag`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: {
        host,
        'x-safeexambrowser-configkeyhash': validQHash,
        'user-agent': 'VitestAgent/1.0',
      },
    });
    expect(okQ.statusCode).toBe(200);
  });

  it('NAT rate-limit isolation: 11 students on 127.0.0.1 pass /consent (max 10/min per session) and 6 pass /submit (max 5/min per session) while single-session 6th /submit returns 429', async () => {
    const ctx = await createRealAuthTestStack();
    const csrfHeaders = {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'ClassroomNatBrowser/1.0',
    };

    const sessionsList: Array<{ sid: string; attemptId: string }> = [];
    for (let i = 1; i <= 11; i++) {
      const sid = await loginStudent(
        ctx,
        `student${i}@college.edu`,
        'Pass@12345',
        'ClassroomNatBrowser/1.0',
      );
      const consentRes = await ctx.app.inject({
        method: 'POST',
        url: '/api/exams/exam-cs301-mid/attempts/consent',
        cookies: { [SESSION_COOKIE_NAME]: sid },
        headers: csrfHeaders,
        payload: { consentVersion: 'v1.0', accepted: true },
      });
      expect(consentRes.statusCode).toBe(201);
      sessionsList.push({
        sid,
        attemptId: consentRes.json().attemptId as string,
      });
    }

    const now = Date.now();
    for (let i = 0; i < 6; i++) {
      const { sid, attemptId } = sessionsList[i]!;
      ctx.sqlite
        .prepare(
          `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
        )
        .run(now, now + 3_600_000, attemptId);

      const submitRes = await ctx.app.inject({
        method: 'POST',
        url: `/api/attempts/${attemptId}/submit`,
        cookies: { [SESSION_COOKIE_NAME]: sid },
        headers: csrfHeaders,
        payload: {},
      });
      expect(submitRes.statusCode).toBe(200);
    }

    // Same single session hitting /submit 5 more times (2nd..5th pass, 6th returns 429)
    const first = sessionsList[0]!;
    for (let n = 2; n <= 5; n++) {
      const okFollowUp = await ctx.app.inject({
        method: 'POST',
        url: `/api/attempts/${first.attemptId}/submit`,
        cookies: { [SESSION_COOKIE_NAME]: first.sid },
        headers: csrfHeaders,
        payload: {},
      });
      expect(okFollowUp.statusCode).toBe(200);
    }
    const sixthSameSession = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${first.attemptId}/submit`,
      cookies: { [SESSION_COOKIE_NAME]: first.sid },
      headers: csrfHeaders,
      payload: {},
    });
    expect(sixthSameSession.statusCode).toBe(429);
    expect(sixthSameSession.json().error).toBe('RATE_LIMITED');
  });

  it('post-exam re-login: student can read GET /result and submit POST /appeal with a new session after FINALIZED, while Student B gets 403', async () => {
    const ctx = await createRealAuthTestStack();
    const csrfHeaders = {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'VitestAgent/1.0',
    };

    const sidA1 = await loginStudent(ctx, 'student1@college.edu', 'Pass@12345', 'VitestAgent/1.0');
    const consentRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: sidA1 },
      headers: csrfHeaders,
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(consentRes.statusCode).toBe(201);
    const attemptId = consentRes.json().attemptId as string;

    const now = Date.now();
    ctx.sqlite
      .prepare(
        `UPDATE attempts
         SET status = 'FINALIZED', started_at = ?, ends_at = ?, submitted_at = ?, auto_score = 10, final_score = 10
         WHERE id = ?`,
      )
      .run(now - 7_200_000, now - 3_600_000, now - 3_600_000, attemptId);

    // Log out old session and re-authenticate with brand-new session sidA2
    const logoutRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/auth/logout',
      cookies: { [SESSION_COOKIE_NAME]: sidA1 },
      headers: csrfHeaders,
    });
    expect(logoutRes.statusCode).toBe(200);

    const sidA2 = await loginStudent(ctx, 'student1@college.edu', 'Pass@12345', 'VitestAgent/1.0');
    const resView = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/result`,
      cookies: { [SESSION_COOKIE_NAME]: sidA2 },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    expect(resView.statusCode).toBe(200);
    expect(resView.json().finalScore).toBe(10);

    const appealRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/appeal`,
      cookies: { [SESSION_COOKIE_NAME]: sidA2 },
      headers: csrfHeaders,
      payload: { note: 'Please review my question 2 grading.' },
    });
    expect(appealRes.statusCode).toBe(200);
    expect(appealRes.json().appealStatus).toBe('OPEN');
    expect(appealRes.json().legalHold).toBe(true);

    // Student B must still receive 403 on both /result and /appeal
    const sidB = await loginStudent(ctx, 'student2@college.edu', 'Pass@12345', 'VitestAgent/1.0');
    const bResult = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/result`,
      cookies: { [SESSION_COOKIE_NAME]: sidB },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    expect(bResult.statusCode).toBe(403);

    const bAppeal = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/appeal`,
      cookies: { [SESSION_COOKIE_NAME]: sidB },
      headers: csrfHeaders,
      payload: { note: 'Unauthorized appeal attempt.' },
    });
    expect(bAppeal.statusCode).toBe(403);
  });

  it('grading crash recovery: rolls stranded GRADING attempt back to IN_PROGRESS on exception so retry succeeds', async () => {
    let calls = 0;
    const flakyRunner: CodeExecutionAdapter = {
      async runSampleTests({ sampleTests }) {
        return sampleTests.map((t) => ({
          id: t.id,
          stdout: t.expectedStdout,
          stderr: '',
          verdict: 'AC' as const,
          runtimeMs: 5,
        }));
      },
      async gradeHiddenTests({ maxMarks, hiddenTests }) {
        calls++;
        if (calls === 1) {
          throw new Error('Simulated Docker grader crash');
        }
        return {
          codingExecutionId: crypto.randomUUID(),
          passedTests: hiddenTests.length,
          totalTests: hiddenTests.length,
          weightedScore: maxMarks,
          verdict: 'AC' as const,
          runtimeMs: 12,
          stderrTruncated: '',
        };
      },
      async recoverStrandedGradingJobs() {
        return 0;
      },
    };

    const ctx = await createRealAuthTestStack({ codeRunner: flakyRunner });
    const csrfHeaders = {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'VitestAgent/1.0',
    };

    const sid = await loginStudent(ctx, 'student1@college.edu', 'Pass@12345', 'VitestAgent/1.0');
    const consentRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: csrfHeaders,
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    const attemptId = consentRes.json().attemptId as string;

    const now = Date.now();
    ctx.sqlite
      .prepare(
        `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
      )
      .run(now, now + 3_600_000, attemptId);

    const firstSubmit = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/submit`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: csrfHeaders,
      payload: {
        finalAnswers: [
          {
            questionId: 'q-code-1',
            response: { sourceCode: 'a, b = map(int, input().split())\nprint(a + b)\n' },
            clientRevision: 1,
          },
        ],
      },
    });
    expect(firstSubmit.statusCode).toBe(500);

    const afterCrash = ctx.sqlite
      .prepare(`SELECT status, submitted_at AS submittedAt FROM attempts WHERE id = ?`)
      .get(attemptId) as { status: string; submittedAt: number | null };
    expect(afterCrash.status).toBe('IN_PROGRESS');
    expect(afterCrash.submittedAt).toBeNull();

    const retrySubmit = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/submit`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: csrfHeaders,
      payload: {},
    });
    expect(retrySubmit.statusCode).toBe(200);
    expect(retrySubmit.json().status).toBe('GRADED');
    expect(retrySubmit.json().autoScore).toBe(10);
    expect(calls).toBe(2);
  });

  it('POST /beacon-flush accepts text/plain JSON payloads within grace window and rejects expired grace window with 409', async () => {
    let fakeNow = Date.now();
    const ctx = await createRealAuthTestStack({ nowFn: () => fakeNow });
    const csrfHeaders = {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'VitestAgent/1.0',
    };

    const sid = await loginStudent(ctx, 'student1@college.edu', 'Pass@12345', 'VitestAgent/1.0');
    const consentRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: csrfHeaders,
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    const attemptId = consentRes.json().attemptId as string;

    const endsAt = fakeNow + 60_000;
    ctx.sqlite
      .prepare(
        `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
      )
      .run(fakeNow, endsAt, attemptId);

    const syncRes = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/sync`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    const beaconToken = syncRes.json().beaconToken as string;

    const textPlainPayload = JSON.stringify({
      beaconToken,
      answers: [
        {
          questionId: 'q-mcq-1',
          response: { optionId: 'b' },
          clientRevision: 1,
        },
      ],
      events: [],
    });

    const okBeacon = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/beacon-flush`,
      headers: {
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'content-type': 'text/plain;charset=UTF-8',
      },
      payload: textPlainPayload,
    });
    expect(okBeacon.statusCode).toBe(200);

    const savedRow = ctx.sqlite
      .prepare(`SELECT response_json AS responseJson FROM attempt_answers WHERE attempt_id = ? AND question_id = 'q-mcq-1'`)
      .get(attemptId) as { responseJson: string } | undefined;
    expect(savedRow).toBeDefined();
    expect(JSON.parse(savedRow!.responseJson)).toEqual({ optionId: 'b' });

    // Advance past endsAt + autoSubmitGraceMs + 1_000 -> 409 INVALID_STATE_TRANSITION
    fakeNow = endsAt + SCORING_CONFIG_V1.autoSubmitGraceMs + 1_000;
    const lateBeacon = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/beacon-flush`,
      headers: {
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'content-type': 'text/plain',
      },
      payload: textPlainPayload,
    });
    expect(lateBeacon.statusCode).toBe(409);
    expect(lateBeacon.json().error).toBe('INVALID_STATE_TRANSITION');
  });

  it.todo(
    '#3 Hidden-test leakage: GET /questions & real Docker /run-sample never expose hiddenTestsJson or expectedStdout',
  );

  it('Fix #1: loadEnv throws in production when any secret is missing or equals its dev default and succeeds when all 3 are non-default', () => {
    const validProd = {
      NODE_ENV: 'production',
      EVIDENCE_ENC_KEY_V1: 'f'.repeat(64),
      SESSION_SECRET: 'prod-session-secret-non-default-32-chars',
      BEACON_HMAC_SECRET: 'prod-beacon-secret-non-default-32-chars',
    };

    const ok = loadEnv(validProd);
    expect(ok.NODE_ENV).toBe('production');
    expect(ok.EVIDENCE_ENC_KEY_V1).toBe('f'.repeat(64));

    const badCases: Array<Partial<Record<string, string | undefined>>> = [
      { ...validProd, EVIDENCE_ENC_KEY_V1: undefined },
      { ...validProd, EVIDENCE_ENC_KEY_V1: DEV_EVIDENCE_ENC_KEY_V1 },
      { ...validProd, EVIDENCE_ENC_KEY_V1: DEV_EVIDENCE_ENC_KEY_V1.toUpperCase() },
      { ...validProd, SESSION_SECRET: undefined },
      { ...validProd, SESSION_SECRET: DEV_SESSION_SECRET },
      { ...validProd, BEACON_HMAC_SECRET: undefined },
      { ...validProd, BEACON_HMAC_SECRET: DEV_BEACON_HMAC_SECRET },
    ];

    for (const bad of badCases) {
      expect(() => loadEnv(bad)).toThrow(/non-default secrets/);
    }
  });

  it('Fix #2: POST /submit rejects non-empty finalAnswers past grace window (409) while empty POST /submit still grades saved answers (200)', async () => {
    let fakeNow = 1_760_000_000_000;
    const ctx = await createRealAuthTestStack({ nowFn: () => fakeNow });
    const csrfHeaders = {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'VitestAgent/1.0',
    };

    const sid = await loginStudent(ctx, 'student1@college.edu');
    const consentRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: csrfHeaders,
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(consentRes.statusCode).toBe(201);
    const attemptId = consentRes.json().attemptId as string;

    const endsAt = fakeNow + 60_000;
    ctx.sqlite
      .prepare(
        `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
      )
      .run(fakeNow, endsAt, attemptId);

    // Save a correct MCQ answer (seedHelper sets q-mcq-1 answerKey optionId: 'b', maxMarks: 2)
    const putRes = await ctx.app.inject({
      method: 'PUT',
      url: `/api/attempts/${attemptId}/answers`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: csrfHeaders,
      payload: {
        questionId: 'q-mcq-1',
        response: { optionId: 'b' },
        clientRevision: 1,
      },
    });
    expect(putRes.statusCode).toBe(200);

    // Advance past endsAt + autoSubmitGraceMs
    fakeNow = endsAt + SCORING_CONFIG_V1.autoSubmitGraceMs + 1_000;

    // Non-empty finalAnswers past grace window -> 409 INVALID_STATE_TRANSITION
    const lateFinalAnswersRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/submit`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: csrfHeaders,
      payload: {
        finalAnswers: [
          {
            questionId: 'q-mcq-1',
            response: { optionId: 'a' },
            clientRevision: 2,
          },
        ],
      },
    });
    expect(lateFinalAnswersRes.statusCode).toBe(409);
    expect(lateFinalAnswersRes.json().error).toBe('INVALID_STATE_TRANSITION');

    // Empty POST /submit (no finalAnswers) past grace window -> 200 and grades saved answers
    const emptySubmitRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/submit`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: csrfHeaders,
      payload: {},
    });
    expect(emptySubmitRes.statusCode).toBe(200);
    expect(emptySubmitRes.json().status).toBe('GRADED');
    expect(emptySubmitRes.json().autoScore).toBe(2);
  });

  it('Fix #3a & #3b: requireCsrf rejects missing Origin (403 CSRF_FAILED) and requireSebIfEnabled normalizes uppercase hex (200)', async () => {
    const ctx = await createRealAuthTestStack();
    const sebConfigKeyHash = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const now = Date.now();

    ctx.sqlite
      .prepare(
        `INSERT INTO exams (id, course_id, title, status, starts_at, ends_at, duration_min, access_code_hash, require_seb, seb_config_key_hash, policy_json, created_at)
         VALUES (?, ?, ?, 'ACTIVE', ?, ?, 60, NULL, 1, ?, '{}', ?)`,
      )
      .run(
        'exam-cs301-seb-upper',
        'course-cs301',
        'SEB Uppercase Hex Exam',
        now - 60_000,
        now + 3_600_000,
        sebConfigKeyHash,
        now,
      );

    // #3a: Protected mutation omitting Origin (even with X-Requested-With: ProctoringClient) -> 403 CSRF_FAILED
    const noOriginLogin = await ctx.app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: {
        'x-requested-with': 'ProctoringClient',
        'user-agent': 'VitestAgent/1.0',
      },
      payload: { email: 'student1@college.edu', password: 'Pass@12345' },
    });
    expect(noOriginLogin.statusCode).toBe(403);
    expect(noOriginLogin.json().error).toBe('CSRF_FAILED');

    const sid = await loginStudent(ctx, 'student1@college.edu');
    const noOriginConsent = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: {
        'x-requested-with': 'ProctoringClient',
        'user-agent': 'VitestAgent/1.0',
      },
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(noOriginConsent.statusCode).toBe(403);
    expect(noOriginConsent.json().error).toBe('CSRF_FAILED');

    // #3b: Uppercase hex on X-SafeExamBrowser-ConfigKeyHash -> normalized and accepted (201/200)
    const host = 'localhost:5173';
    const consentPath = '/api/exams/exam-cs301-seb-upper/attempts/consent';
    const upperConsentHash = crypto
      .createHash('sha256')
      .update(`http://${host}${consentPath}${sebConfigKeyHash}`)
      .digest('hex')
      .toUpperCase();

    const consentRes = await ctx.app.inject({
      method: 'POST',
      url: consentPath,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: {
        host,
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'x-requested-with': 'ProctoringClient',
        'x-safeexambrowser-configkeyhash': upperConsentHash,
        'user-agent': 'VitestAgent/1.0',
      },
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(consentRes.statusCode).toBe(201);
    const attemptId = consentRes.json().attemptId as string;

    ctx.sqlite
      .prepare(
        `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
      )
      .run(now, now + 3_600_000, attemptId);

    const questionsPath = `/api/attempts/${attemptId}/questions`;
    const upperQuestionsHash = crypto
      .createHash('sha256')
      .update(`http://${host}${questionsPath}${sebConfigKeyHash}`)
      .digest('hex')
      .toUpperCase();

    const qRes = await ctx.app.inject({
      method: 'GET',
      url: questionsPath,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: {
        host,
        'x-safeexambrowser-configkeyhash': upperQuestionsHash,
        'user-agent': 'VitestAgent/1.0',
      },
    });
    expect(qRes.statusCode).toBe(200);
  });

  it('Fix #4: sweepExpiredAttemptsOnce invokes onError with { attemptId } on failure and buildServer() wires enableSweeper cleanly', async () => {
    let fakeNow = 1_760_000_000_000;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proctor-sec-yug-sweep-'));
    tempDirs.push(tmpDir);

    const env = loadEnv({
      NODE_ENV: 'test',
      SQLITE_DB_PATH: path.join(tmpDir, 'sweep.db'),
      EVIDENCE_DIR: path.join(tmpDir, 'evidence'),
      ALLOWED_WEB_ORIGIN: 'http://localhost:5173',
    });
    const { db, sqlite } = openDatabase(env.SQLITE_DB_PATH);
    await seedDatabase({ db, sqlite, nowMs: fakeNow });

    const failingRunner: CodeExecutionAdapter = {
      async runSampleTests() {
        return [];
      },
      async gradeHiddenTests() {
        throw new Error('Simulated sweeper grader failure');
      },
      async recoverStrandedGradingJobs() {
        return 0;
      },
    };

    const ctx = await buildServer({
      db,
      sqlite,
      env,
      nowFn: () => fakeNow,
      codeRunner: failingRunner,
      appendAuditActionSync: createNoopAuditSync(),
      enableSweeper: true,
    });
    ctx.app.addHook('onClose', async () => {
      sqlite.close();
    });
    openContexts.push(ctx);

    const sid = await loginStudent(ctx, 'student1@college.edu');
    const { attemptId } = await consentAndStartAttempt(ctx, sid);
    const endsAt = fakeNow + 60_000;
    ctx.sqlite
      .prepare(`UPDATE attempts SET started_at = ?, ends_at = ? WHERE id = ?`)
      .run(fakeNow, endsAt, attemptId);

    const putRes = await ctx.app.inject({
      method: 'PUT',
      url: `/api/attempts/${attemptId}/answers`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: {
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'x-requested-with': 'ProctoringClient',
        'user-agent': 'VitestAgent/1.0',
      },
      payload: {
        questionId: 'q-code-1',
        response: { sourceCode: 'print(1)' },
        clientRevision: 1,
      },
    });
    expect(putRes.statusCode).toBe(200);

    fakeNow = endsAt + SCORING_CONFIG_V1.autoSubmitGraceMs + 1_000;
    const recordedErrors: Array<{ err: unknown; attemptId?: string }> = [];
    const submittedCount = await sweepExpiredAttemptsOnce({
      db: ctx.db,
      sqlite: ctx.sqlite,
      codeRunner: failingRunner,
      evaluateAttemptSync: createTriageEvaluator({ db: ctx.db, nowFn: () => fakeNow }),
      nowFn: () => fakeNow,
      onError: (err, errorCtx) => {
        recordedErrors.push({ err, attemptId: errorCtx?.attemptId });
      },
    });

    expect(submittedCount).toBe(0);
    expect(recordedErrors).toHaveLength(1);
    expect(recordedErrors[0]!.attemptId).toBe(attemptId);
    expect((recordedErrors[0]!.err as Error).message).toContain('Simulated sweeper grader failure');
  });

  it('Fix #5: GET /api/attempts/:id/sync on fresh heartbeatSeqStore hydrates MAX(seq) from CLIENT events and clamps SERVER-only events to 0', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proctor-sec-yug-sync-'));
    tempDirs.push(tmpDir);
    const dbPath = path.join(tmpDir, 'sync.db');
    const evidenceDir = path.join(tmpDir, 'evidence');
    const now = 1_760_000_000_000;

    const env = loadEnv({
      NODE_ENV: 'test',
      SQLITE_DB_PATH: dbPath,
      EVIDENCE_DIR: evidenceDir,
      ALLOWED_WEB_ORIGIN: 'http://localhost:5173',
    });

    // Server instance 1: login, consent, start attempt
    const opened1 = openDatabase(dbPath);
    await seedDatabase({ db: opened1.db, sqlite: opened1.sqlite, nowMs: now });
    const ctx1 = await buildServer({
      db: opened1.db,
      sqlite: opened1.sqlite,
      env,
      nowFn: () => now,
      codeRunner: createCountingCodeRunner(),
      appendAuditActionSync: createNoopAuditSync(),
      enableSweeper: false,
    });
    const sid = await loginStudent(ctx1, 'student1@college.edu');
    const { attemptId } = await consentAndStartAttempt(ctx1, sid);

    // Only SERVER negative-seq event exists -> fresh store must clamp lastAcceptedSeq to 0
    opened1.sqlite
      .prepare(
        `INSERT INTO violation_events
         (id, attempt_id, seq, source, event_type, severity, client_start_ts, client_end_ts, server_received_at, duration_ms, peak_confidence, raw_metrics_json, is_correlated_artifact)
         VALUES (?, ?, -1, 'SERVER', 'concurrent_session_detected', 'HARD', ?, ?, ?, 0, 1, '{}', 0)`,
      )
      .run(crypto.randomUUID(), attemptId, now, now, now);
    await ctx1.app.close();
    opened1.sqlite.close();

    // Server instance 2 (fresh heartbeatSeqStore): SERVER-only negative seq -> lastAcceptedSeq: 0
    const opened2 = openDatabase(dbPath);
    const ctx2 = await buildServer({
      db: opened2.db,
      sqlite: opened2.sqlite,
      env,
      nowFn: () => now,
      heartbeatSeqStore: new Map(),
      codeRunner: createCountingCodeRunner(),
      appendAuditActionSync: createNoopAuditSync(),
      enableSweeper: false,
    });
    const syncServerOnly = await ctx2.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/sync`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    expect(syncServerOnly.statusCode).toBe(200);
    expect(syncServerOnly.json().lastAcceptedSeq).toBe(0);

    // Persist CLIENT violation_events (seq 2 and 7)
    opened2.sqlite
      .prepare(
        `INSERT INTO violation_events
         (id, attempt_id, seq, source, event_type, severity, client_start_ts, client_end_ts, server_received_at, duration_ms, peak_confidence, raw_metrics_json, is_correlated_artifact)
         VALUES
           (?, ?, 2, 'CLIENT', 'head_away', 'SOFT', ?, ?, ?, 4500, 0.9, '{}', 0),
           (?, ?, 7, 'CLIENT', 'tab_blur', 'SOFT', ?, ?, ?, 3500, 1.0, '{}', 0)`,
      )
      .run(
        crypto.randomUUID(),
        attemptId,
        now,
        now + 4500,
        now,
        crypto.randomUUID(),
        attemptId,
        now,
        now + 3500,
        now,
      );
    await ctx2.app.close();
    opened2.sqlite.close();

    // Server instance 3 (fresh empty heartbeatSeqStore): must hydrate MAX(seq) = 7
    const opened3 = openDatabase(dbPath);
    const ctx3 = await buildServer({
      db: opened3.db,
      sqlite: opened3.sqlite,
      env,
      nowFn: () => now,
      heartbeatSeqStore: new Map(),
      codeRunner: createCountingCodeRunner(),
      appendAuditActionSync: createNoopAuditSync(),
      enableSweeper: false,
    });
    ctx3.app.addHook('onClose', async () => {
      opened3.sqlite.close();
    });
    openContexts.push(ctx3);

    const syncHydrated = await ctx3.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/sync`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    expect(syncHydrated.statusCode).toBe(200);
    expect(syncHydrated.json().lastAcceptedSeq).toBe(7);
  });

  it('Fix #8: POST /submit with overdue unclaimed PENDING spot-check marks it MISSED, logs SERVER HARD server_spot_check_fail, and triages RED', async () => {
    const fakeNow = 1_760_000_000_000;
    const ctx = await createRealAuthTestStack({ nowFn: () => fakeNow });
    const csrfHeaders = {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'VitestAgent/1.0',
    };

    const sid = await loginStudent(ctx, 'student1@college.edu');
    const { attemptId } = await consentAndStartAttempt(ctx, sid);
    ctx.sqlite
      .prepare(`UPDATE attempts SET started_at = ?, ends_at = ? WHERE id = ?`)
      .run(fakeNow - 60_000, fakeNow + 3_540_000, attemptId);

    // Insert overdue unclaimed PENDING spot-check (deadline_at < fakeNow)
    ctx.sqlite
      .prepare(
        `INSERT INTO spot_checks (id, attempt_id, nonce, liveness_type, expected_params_json, issued_at, deadline_at, responded_at, status)
         VALUES (?, ?, ?, 'SILENT_KEYFRAME', '{}', ?, ?, NULL, 'PENDING')`,
      )
      .run('sc-submit-overdue', attemptId, 'nonce-overdue-1', fakeNow - 20_000, fakeNow - 10_000);

    const submitRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/submit`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: csrfHeaders,
      payload: {},
    });
    expect(submitRes.statusCode).toBe(200);
    expect(submitRes.json().status).toBe('GRADED');
    expect(submitRes.json().triageBucket).toBe('RED');

    const scAfter = ctx.sqlite
      .prepare(`SELECT status FROM spot_checks WHERE id = ?`)
      .get('sc-submit-overdue') as { status: string };
    expect(scAfter.status).toBe('MISSED');

    const events = ctx.sqlite
      .prepare(
        `SELECT source, severity, event_type AS eventType, raw_metrics_json AS rawMetricsJson
         FROM violation_events WHERE attempt_id = ?`,
      )
      .all(attemptId) as Array<{
      source: string;
      severity: string;
      eventType: string;
      rawMetricsJson: string;
    }>;
    expect(events).toHaveLength(1);
    expect(events[0]!.source).toBe('SERVER');
    expect(events[0]!.severity).toBe('HARD');
    expect(events[0]!.eventType).toBe('server_spot_check_fail');
    expect(JSON.parse(events[0]!.rawMetricsJson).reason).toBe('spot_check_missed_on_submit');
  });

  it('Fix #11: POST /api/attempts/:id/beacon-flush returns 401 UNAUTHORIZED when activeSessionId is revoked or expired', async () => {
    let fakeNow = 1_760_000_000_000;
    const ctx = await createRealAuthTestStack({ nowFn: () => fakeNow });
    const csrfHeaders = {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'VitestAgent/1.0',
    };

    const sid = await loginStudent(ctx, 'student1@college.edu');
    const consentRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: csrfHeaders,
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(consentRes.statusCode).toBe(201);
    const attemptId = consentRes.json().attemptId as string;

    ctx.sqlite
      .prepare(`UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`)
      .run(fakeNow, fakeNow + 600_000, attemptId);

    const syncRes = await ctx.app.inject({
      method: 'GET',
      url: `/api/attempts/${attemptId}/sync`,
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: { 'user-agent': 'VitestAgent/1.0' },
    });
    expect(syncRes.statusCode).toBe(200);
    const beaconToken = syncRes.json().beaconToken as string;

    const attRow = ctx.sqlite
      .prepare(`SELECT active_session_id AS activeSessionId FROM attempts WHERE id = ?`)
      .get(attemptId) as { activeSessionId: string };

    const payload = JSON.stringify({ beaconToken, answers: [], events: [] });

    // 1) Revoke active session -> 401 UNAUTHORIZED
    ctx.sqlite
      .prepare(`UPDATE sessions SET revoked_at = ? WHERE id = ?`)
      .run(fakeNow, attRow.activeSessionId);

    const revokedRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/beacon-flush`,
      headers: {
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'content-type': 'text/plain',
      },
      payload,
    });
    expect(revokedRes.statusCode).toBe(401);
    expect(revokedRes.json().error).toBe('UNAUTHORIZED');

    // 2) Clear revoked_at, set expires_at <= now -> 401 UNAUTHORIZED
    ctx.sqlite
      .prepare(`UPDATE sessions SET revoked_at = NULL, expires_at = ? WHERE id = ?`)
      .run(fakeNow, attRow.activeSessionId);

    const expiredRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/attempts/${attemptId}/beacon-flush`,
      headers: {
        origin: ctx.env.ALLOWED_WEB_ORIGIN,
        'content-type': 'text/plain',
      },
      payload,
    });
    expect(expiredRes.statusCode).toBe(401);
    expect(expiredRes.json().error).toBe('UNAUTHORIZED');
  });

  it('Fix #8 clock consistency: buildServer({ nowFn }) propagates nowFn to default evaluateAttemptSync for unsubmitted attempts', async () => {
    const fakeNow = 1_700_000_000_000;
    const ctx = await createRealAuthTestStack({ nowFn: () => fakeNow });
    const csrfHeaders = {
      origin: ctx.env.ALLOWED_WEB_ORIGIN,
      'x-requested-with': 'ProctoringClient',
      'user-agent': 'VitestAgent/1.0',
    };

    const sid = await loginStudent(ctx, 'student1@college.edu');
    const consentRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/exams/exam-cs301-mid/attempts/consent',
      cookies: { [SESSION_COOKIE_NAME]: sid },
      headers: csrfHeaders,
      payload: { consentVersion: 'v1.0', accepted: true },
    });
    expect(consentRes.statusCode).toBe(201);
    const attemptId = consentRes.json().attemptId as string;

    ctx.sqlite
      .prepare(`UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`)
      .run(fakeNow, fakeNow + 60_000, attemptId);

    // Active PENDING spot-check with deadline 10s in the future relative to fakeNow
    ctx.sqlite
      .prepare(
        `INSERT INTO spot_checks (id, attempt_id, nonce, liveness_type, expected_params_json, issued_at, deadline_at, responded_at, status)
         VALUES (?, ?, ?, 'SILENT_KEYFRAME', '{}', ?, ?, NULL, 'PENDING')`,
      )
      .run('sc-clock-probe', attemptId, 'nonce-clock-probe', fakeNow, fakeNow + 10_000);

    const res = ctx.deps.evaluateAttemptSync(attemptId);
    expect(res.triageBucket).toBe('GREEN');
    expect(res.riskSummary.hardCount).toBe(0);
  });
});
