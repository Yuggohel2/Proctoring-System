import crypto from 'node:crypto';
import { verify } from '@node-rs/argon2';
import {
  AccommodationFlagsSchema,
  AnswerUpsertSchema,
  AppealRequestSchema,
  BaselineMetricsSchema,
  BeaconFlushRequestSchema,
  ConsentRequestSchema,
  ERROR_CODES,
  PublicQuestionSchema,
  SCORING_CONFIG_V1,
  SampleTestPublicSchema,
  SubmitRequestSchema,
  SyncResponseSchema,
  TestCaseSchema,
  type AnswerUpsert,
  type AttemptStatus,
  type TriageBucket,
} from '@proctor/shared';
import { and, asc, eq, gt, isNull, lt } from 'drizzle-orm';
import type { FastifyPluginAsync } from 'fastify';
import { z } from 'zod';
import type { CodeExecutionAdapter } from '../contracts/codingAndAudit.js';
import type { EvaluateAttemptSync, HeartbeatNonceStore } from '../contracts/mlAndTriage.js';
import type { AppDatabase, SqliteConnection } from '../db/index.js';
import {
  attemptAnswers,
  attempts,
  enrollments,
  exams,
  questions,
  sessions,
  spotChecks,
  violationEvents,
} from '../db/schema.js';
import type { AppEnv } from '../env.js';
import {
  extractIpPrefix,
  rateLimitKeyBySessionOrIp,
  type SecurityHelpers,
} from '../plugins/security.js';

export interface AttemptCoreRoutesOptions {
  db?: AppDatabase;
  sqlite?: SqliteConnection;
  env?: AppEnv;
  security?: SecurityHelpers;
  nonceStore?: HeartbeatNonceStore;
  heartbeatSeqStore?: Map<string, number>;
  codeRunner?: CodeExecutionAdapter;
  evaluateAttemptSync?: EvaluateAttemptSync;
  nowFn?: () => number;
}

export interface SubmitAndGradeDeps {
  db: AppDatabase;
  sqlite: SqliteConnection;
  codeRunner: CodeExecutionAdapter;
  evaluateAttemptSync: EvaluateAttemptSync;
  nowFn?: () => number;
}

export type SubmitAndGradeOutcome =
  | {
      ok: true;
      attemptId: string;
      status: AttemptStatus;
      autoScore: number | null;
      triageBucket: TriageBucket | null;
    }
  | {
      ok: false;
      statusCode: 400 | 404 | 409;
      error: string;
      message: string;
    };

const SERVER_ONLY_EVENT_TYPES = new Set([
  'erp_enrollment_mismatch',
  'erp_low_confidence_match',
  'server_spot_check_fail',
  'concurrent_session_detected',
  'liveness_luminance_low_delta',
]);

const MANDATORY_HARD_CLIENT_EVENTS = new Set([
  'identity_mismatch',
  'static_or_looped_video',
  'multi_face',
  'camera_device_switched',
  'automation_driver_detected',
  'dom_tamper_watermark_removed',
  'blur_then_external_paste',
]);

const ALWAYS_SOFT_CLIENT_EVENTS = new Set([
  'head_away',
  'audio_visual_speech',
  'network_drop',
  'multi_monitor_detected',
  'virtual_camera_suspected',
]);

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

const EnrollmentEmbeddingSchema = z.array(z.number().finite()).length(128);
const McqOptionsSchema = z.array(z.object({ optionId: z.string(), text: z.string() }));

function safeJsonParse(raw: string | null | undefined): unknown {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function seededShuffle<T>(items: readonly T[], seed: string): T[] {
  const copy = [...items];
  for (let i = copy.length - 1; i > 0; i--) {
    const digest = crypto.createHash('sha256').update(`${seed}:${i}`).digest();
    const j = digest.readUInt32BE(0) % (i + 1);
    const tmp = copy[i]!;
    copy[i] = copy[j]!;
    copy[j] = tmp;
  }
  return copy;
}

function upsertAnswerTx(
  db: AppDatabase,
  attemptId: string,
  ans: AnswerUpsert,
  now: number,
): number {
  const existing = db
    .select({
      id: attemptAnswers.id,
      clientRevision: attemptAnswers.clientRevision,
    })
    .from(attemptAnswers)
    .where(
      and(eq(attemptAnswers.attemptId, attemptId), eq(attemptAnswers.questionId, ans.questionId)),
    )
    .get();

  if (!existing) {
    db.insert(attemptAnswers)
      .values({
        id: crypto.randomUUID(),
        attemptId,
        questionId: ans.questionId,
        responseJson: JSON.stringify(ans.response),
        clientRevision: ans.clientRevision,
        autoScore: null,
        updatedAt: now,
      })
      .run();
    return ans.clientRevision;
  }

  if (ans.clientRevision >= existing.clientRevision) {
    db.update(attemptAnswers)
      .set({
        responseJson: JSON.stringify(ans.response),
        clientRevision: ans.clientRevision,
        updatedAt: now,
      })
      .where(eq(attemptAnswers.id, existing.id))
      .run();
    return ans.clientRevision;
  }

  return existing.clientRevision;
}

async function verifyExamAccessCode(storedHash: string, providedCode: string): Promise<boolean> {
  if (storedHash.startsWith('$argon2')) {
    try {
      return await verify(storedHash, providedCode);
    } catch {
      return false;
    }
  }
  if (/^[0-9a-f]{64}$/i.test(storedHash)) {
    const digest = crypto.createHash('sha256').update(providedCode).digest('hex');
    const a = Buffer.from(digest, 'utf8');
    const b = Buffer.from(storedHash.toLowerCase(), 'utf8');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  return false;
}

export async function submitAndGradeAttempt(
  deps: SubmitAndGradeDeps,
  params: { attemptId: string; finalAnswers?: AnswerUpsert[] },
): Promise<SubmitAndGradeOutcome> {
  const { db, sqlite, codeRunner, evaluateAttemptSync } = deps;
  const now = (deps.nowFn ?? (() => Date.now()))();
  const { attemptId, finalAnswers } = params;

  let wonCas = false;
  let examId = '';
  let earlyOutcome: SubmitAndGradeOutcome | null = null;

  sqlite
    .transaction(() => {
      const attempt = db.select().from(attempts).where(eq(attempts.id, attemptId)).get();
      if (!attempt) {
        earlyOutcome = {
          ok: false,
          statusCode: 404,
          error: ERROR_CODES.NOT_FOUND,
          message: 'Attempt not found',
        };
        return;
      }

      if (attempt.status === 'CONSENTED') {
        earlyOutcome = {
          ok: false,
          statusCode: 409,
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Attempt has not been enrolled/started yet',
        };
        return;
      }

      if (attempt.status !== 'IN_PROGRESS') {
        earlyOutcome = {
          ok: true,
          attemptId: attempt.id,
          status: attempt.status,
          autoScore: attempt.autoScore,
          triageBucket: attempt.triageBucket,
        };
        return;
      }

      if (
        finalAnswers &&
        finalAnswers.length > 0 &&
        attempt.endsAt !== null &&
        now > attempt.endsAt + SCORING_CONFIG_V1.autoSubmitGraceMs
      ) {
        earlyOutcome = {
          ok: false,
          statusCode: 409,
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Submission grace window expired for finalAnswers',
        };
        return;
      }

      if (finalAnswers && finalAnswers.length > 0) {
        const examQuestionRows = db
          .select({ id: questions.id })
          .from(questions)
          .where(eq(questions.examId, attempt.examId))
          .all();
        const validIds = new Set(examQuestionRows.map((q) => q.id));
        for (const ans of finalAnswers) {
          if (!validIds.has(ans.questionId)) {
            earlyOutcome = {
              ok: false,
              statusCode: 400,
              error: ERROR_CODES.VALIDATION_ERROR,
              message: `Question ${ans.questionId} does not belong to this exam`,
            };
            return;
          }
        }
        for (const ans of finalAnswers) {
          upsertAnswerTx(db, attemptId, ans, now);
        }
      }

      const cas = sqlite
        .prepare(
          `UPDATE attempts
           SET status = 'GRADING', submitted_at = ?
           WHERE id = ? AND status = 'IN_PROGRESS'`,
        )
        .run(now, attemptId);

      if (cas.changes !== 1) {
        const current = db.select().from(attempts).where(eq(attempts.id, attemptId)).get()!;
        earlyOutcome = {
          ok: true,
          attemptId: current.id,
          status: current.status,
          autoScore: current.autoScore,
          triageBucket: current.triageBucket,
        };
        return;
      }

      const overdueSpotChecks = db
        .select({ id: spotChecks.id })
        .from(spotChecks)
        .where(
          and(
            eq(spotChecks.attemptId, attemptId),
            eq(spotChecks.status, 'PENDING'),
            isNull(spotChecks.respondedAt),
            lt(spotChecks.deadlineAt, now),
          ),
        )
        .all();

      if (overdueSpotChecks.length > 0) {
        const minRow = sqlite
          .prepare(`SELECT seq FROM violation_events WHERE attempt_id = ? ORDER BY seq ASC LIMIT 1`)
          .get(attemptId) as { seq: number } | undefined;
        let nextSeq = minRow && minRow.seq < 0 ? minRow.seq - 1 : -1;

        const markMissedStmt = sqlite.prepare(
          `UPDATE spot_checks
           SET status = 'MISSED'
           WHERE id = ? AND status = 'PENDING' AND responded_at IS NULL`,
        );

        for (const row of overdueSpotChecks) {
          const missRes = markMissedStmt.run(row.id);
          if (missRes.changes === 1) {
            db.insert(violationEvents)
              .values({
                id: crypto.randomUUID(),
                attemptId,
                seq: nextSeq--,
                source: 'SERVER',
                eventType: 'server_spot_check_fail',
                severity: 'HARD',
                clientStartTs: now,
                clientEndTs: now,
                serverReceivedAt: now,
                durationMs: 0,
                peakConfidence: 1,
                rawMetricsJson: JSON.stringify({
                  reason: 'spot_check_missed_on_submit',
                  spotCheckId: row.id,
                }),
                isCorrelatedArtifact: false,
              })
              .run();
          }
        }
      }

      wonCas = true;
      examId = attempt.examId;
    })
    .immediate();

  if (earlyOutcome) return earlyOutcome;
  if (!wonCas) {
    const current = db.select().from(attempts).where(eq(attempts.id, attemptId)).get()!;
    return {
      ok: true,
      attemptId: current.id,
      status: current.status,
      autoScore: current.autoScore,
      triageBucket: current.triageBucket,
    };
  }

  let totalAutoScore = 0;
  let triage: ReturnType<EvaluateAttemptSync>;

  try {
    const examQuestions = db
      .select()
      .from(questions)
      .where(eq(questions.examId, examId))
      .orderBy(asc(questions.orderIdx))
      .all();

    const savedAnswers = db
      .select()
      .from(attemptAnswers)
      .where(eq(attemptAnswers.attemptId, attemptId))
      .all();
    const answerByQid = new Map(savedAnswers.map((a) => [a.questionId, a]));

    const perAnswerScores: Array<{ answerId: string; score: number }> = [];

    for (const q of examQuestions) {
      const ans = answerByQid.get(q.id);
      if (!ans) continue;

      const response = safeJsonParse(ans.responseJson) as Record<string, unknown> | null;
      let qScore = 0;

      if (q.type === 'MCQ') {
        const key = safeJsonParse(q.answerKeyJson) as Record<string, unknown> | null;
        if (
          response &&
          typeof response.optionId === 'string' &&
          key &&
          typeof key.optionId === 'string' &&
          response.optionId === key.optionId
        ) {
          qScore = q.maxMarks;
        }
      } else if (q.type === 'FILL_BLANK' || q.type === 'ONE_WORD') {
        const key = safeJsonParse(q.answerKeyJson) as Record<string, unknown> | null;
        if (
          response &&
          typeof response.text === 'string' &&
          key &&
          typeof key.text === 'string' &&
          response.text.trim().toLowerCase() === key.text.trim().toLowerCase()
        ) {
          qScore = q.maxMarks;
        }
      } else if (q.type === 'CODING') {
        const sourceCode =
          response && typeof response.sourceCode === 'string' ? response.sourceCode : '';
        const rawHidden = safeJsonParse(q.hiddenTestsJson);
        const parsedHidden = z.array(TestCaseSchema).safeParse(rawHidden);
        if (sourceCode.length > 0 && parsedHidden.success && parsedHidden.data.length > 0) {
          const res = await codeRunner.gradeHiddenTests({
            attemptId,
            questionId: q.id,
            sourceCode,
            maxMarks: q.maxMarks,
            hiddenTests: parsedHidden.data,
          });
          qScore = res.weightedScore;
        }
      }

      perAnswerScores.push({ answerId: ans.id, score: qScore });
      totalAutoScore += qScore;
    }

    triage = evaluateAttemptSync(attemptId);

    sqlite
      .transaction(() => {
        for (const item of perAnswerScores) {
          db.update(attemptAnswers)
            .set({ autoScore: item.score })
            .where(eq(attemptAnswers.id, item.answerId))
            .run();
        }
        db.update(attempts)
          .set({
            status: 'GRADED',
            autoScore: totalAutoScore,
            triageBucket: triage.triageBucket,
            riskSummaryJson: JSON.stringify(triage.riskSummary),
            ruleVersion: triage.ruleVersion,
          })
          .where(eq(attempts.id, attemptId))
          .run();
      })
      .immediate();
  } catch (err) {
    // Roll back stranded GRADING status so retries or autoSubmitSweeper can recover.
    sqlite
      .transaction(() => {
        sqlite
          .prepare(
            `UPDATE attempts
             SET status = 'IN_PROGRESS', submitted_at = NULL
             WHERE id = ? AND status = 'GRADING'`,
          )
          .run(attemptId);
      })
      .immediate();
    throw err;
  }

  return {
    ok: true,
    attemptId,
    status: 'GRADED',
    autoScore: totalAutoScore,
    triageBucket: triage.triageBucket,
  };
}

/** Owned by Yug — M1: consent, questions, sync, answers, beacon-flush, submit, result, appeal */
export const attemptCoreRoutes: FastifyPluginAsync<AttemptCoreRoutesOptions> = async (app, opts) => {
  if (
    !opts.db ||
    !opts.sqlite ||
    !opts.env ||
    !opts.security ||
    !opts.nonceStore ||
    !opts.heartbeatSeqStore ||
    !opts.codeRunner ||
    !opts.evaluateAttemptSync
  ) {
    const notImpl = async (
      _req: unknown,
      reply: { code: (n: number) => { send: (b: unknown) => unknown } },
    ) => reply.code(501).send({ error: ERROR_CODES.NOT_IMPLEMENTED, owner: 'Yug' });

    app.post('/api/exams/:examId/attempts/consent', notImpl);
    app.get('/api/attempts/:id/questions', notImpl);
    app.get('/api/attempts/:id/sync', notImpl);
    app.put('/api/attempts/:id/answers', notImpl);
    app.post('/api/attempts/:id/beacon-flush', notImpl);
    app.post('/api/attempts/:id/submit', notImpl);
    app.get('/api/attempts/:id/result', notImpl);
    app.post('/api/attempts/:id/appeal', notImpl);
    return;
  }

  const { db, sqlite, env, security, nonceStore, heartbeatSeqStore, codeRunner, evaluateAttemptSync } =
    opts;
  const nowFn = opts.nowFn ?? (() => Date.now());

  // 1) POST /api/exams/:examId/attempts/consent
  app.post<{ Params: { examId: string } }>(
    '/api/exams/:examId/attempts/consent',
    {
      preHandler: [
        security.requireCsrf,
        security.requireAuth,
        security.requireRole('STUDENT'),
        security.requireSebIfEnabled,
      ],
      config: {
        rateLimit: {
          max: 10,
          timeWindow: '1 minute',
          keyGenerator: rateLimitKeyBySessionOrIp,
        },
      },
    },
    async (req, reply) => {
      const parsed = ConsentRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          details: parsed.error.flatten(),
        });
      }

      if (!req.authUser!.isAdultVerified) {
        return reply.code(403).send({
          error: ERROR_CODES.AGE_GATE_REQUIRED,
          message: 'Verified adult status (>= 18) is required under DPDP Rule 10',
        });
      }

      const exam = db.select().from(exams).where(eq(exams.id, req.params.examId)).get();
      if (!exam) {
        return reply.code(404).send({ error: ERROR_CODES.NOT_FOUND, message: 'Exam not found' });
      }

      const enrolled = db
        .select({ courseId: enrollments.courseId })
        .from(enrollments)
        .where(
          and(eq(enrollments.courseId, exam.courseId), eq(enrollments.studentId, req.authUser!.id)),
        )
        .get();
      if (!enrolled) {
        return reply.code(403).send({
          error: ERROR_CODES.FORBIDDEN,
          message: 'Student is not enrolled in this course',
        });
      }

      const now = nowFn();
      if (exam.status !== 'ACTIVE' || now < exam.startsAt || now >= exam.endsAt) {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Exam is not currently open',
        });
      }

      if (exam.accessCodeHash !== null) {
        const providedCode = parsed.data.accessCode ?? '';
        const codeOk = providedCode ? await verifyExamAccessCode(exam.accessCodeHash, providedCode) : false;
        if (!codeOk) {
          return reply.code(403).send({
            error: ERROR_CODES.FORBIDDEN,
            message: 'Invalid or missing exam access code',
          });
        }
      }

      const policy = safeJsonParse(exam.policyJson) as Record<string, unknown> | null;
      const blockConcurrentLogin = policy?.blockConcurrentLogin === true;

      let statusCode = 200;
      let responseBody: Record<string, unknown> = {};

      sqlite
        .transaction(() => {
          const existing = db
            .select()
            .from(attempts)
            .where(and(eq(attempts.examId, exam.id), eq(attempts.studentId, req.authUser!.id)))
            .get();

          if (!existing) {
            const attemptId = crypto.randomUUID();
            const questionOrderSeed = crypto.randomBytes(16).toString('hex');
            const beaconToken = security.computeBeaconToken(attemptId, req.authSession!.id);
            db.insert(attempts)
              .values({
                id: attemptId,
                examId: exam.id,
                studentId: req.authUser!.id,
                status: 'CONSENTED',
                activeSessionId: req.authSession!.id,
                beaconSecretHash: security.sha256Hex(beaconToken),
                questionOrderSeed,
                consentAcceptedAt: now,
                consentVersion: parsed.data.consentVersion,
                consentIpHash: security.sha256Hex(req.ip),
              })
              .run();
            statusCode = 201;
            responseBody = { attemptId, status: 'CONSENTED', questionOrderSeed };
            return;
          }

          if (existing.status === 'CONSENTED') {
            if (existing.activeSessionId !== req.authSession!.id) {
              const beaconToken = security.computeBeaconToken(existing.id, req.authSession!.id);
              db.update(attempts)
                .set({
                  activeSessionId: req.authSession!.id,
                  beaconSecretHash: security.sha256Hex(beaconToken),
                })
                .where(eq(attempts.id, existing.id))
                .run();
            }
            statusCode = 200;
            responseBody = {
              attemptId: existing.id,
              status: existing.status,
              questionOrderSeed: existing.questionOrderSeed,
            };
            return;
          }

          if (existing.status === 'IN_PROGRESS') {
            if (existing.activeSessionId !== req.authSession!.id) {
              if (blockConcurrentLogin) {
                statusCode = 409;
                responseBody = {
                  error: ERROR_CODES.CONFLICT,
                  message: 'Concurrent session login blocked by exam policy',
                };
                return;
              }
              security.takeoverActiveAttemptSessionTx({
                attemptId: existing.id,
                oldSessionId: existing.activeSessionId,
                newSessionId: req.authSession!.id,
                nowMs: now,
              });
            }
            statusCode = 200;
            responseBody = {
              attemptId: existing.id,
              status: existing.status,
              questionOrderSeed: existing.questionOrderSeed,
            };
            return;
          }

          statusCode = 409;
          responseBody = {
            error: ERROR_CODES.INVALID_STATE_TRANSITION,
            message: `Attempt already in terminal/post-exam state (${existing.status})`,
          };
        })
        .immediate();

      return reply.code(statusCode).send(responseBody);
    },
  );

  // 2) GET /api/attempts/:id/questions
  app.get<{ Params: { id: string } }>(
    '/api/attempts/:id/questions',
    {
      preHandler: [
        security.requireAuth,
        security.requireRole('STUDENT'),
        security.requireAttemptOwnership,
        security.requireSebIfEnabled,
      ],
      config: {
        rateLimit: {
          max: 30,
          timeWindow: '1 minute',
          keyGenerator: rateLimitKeyBySessionOrIp,
        },
      },
    },
    async (req, reply) => {
      const attempt = req.attempt!;
      if (attempt.status !== 'IN_PROGRESS') {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: `Questions unavailable in status ${attempt.status}`,
        });
      }

      const rows = db
        .select()
        .from(questions)
        .where(eq(questions.examId, attempt.examId))
        .orderBy(asc(questions.orderIdx))
        .all();

      const shuffledQuestions = seededShuffle(rows, attempt.questionOrderSeed);

      return shuffledQuestions.map((q) => {
        const projected: Record<string, unknown> = {
          id: q.id,
          type: q.type,
          promptMarkdown: q.promptMarkdown,
          maxMarks: q.maxMarks,
          timeLimitMs: q.timeLimitMs,
        };

        if (q.type === 'MCQ' && q.optionsJson) {
          const parsedOpts = McqOptionsSchema.safeParse(safeJsonParse(q.optionsJson));
          if (parsedOpts.success) {
            const optSeed = security.sha256Hex(`${attempt.questionOrderSeed}:${q.id}`);
            projected.options = seededShuffle(parsedOpts.data, optSeed);
          }
        }

        if (q.type === 'CODING') {
          if (q.starterCode !== null) {
            projected.starterCode = q.starterCode;
          }
          if (q.sampleTestsJson) {
            const rawSamples = safeJsonParse(q.sampleTestsJson);
            if (Array.isArray(rawSamples)) {
              projected.sampleTests = rawSamples.map((item) => SampleTestPublicSchema.parse(item));
            }
          }
          projected.language = q.language;
        }

        return PublicQuestionSchema.parse(projected);
      });
    },
  );

  // 3) GET /api/attempts/:id/sync
  app.get<{ Params: { id: string } }>(
    '/api/attempts/:id/sync',
    {
      preHandler: [
        security.requireAuth,
        security.requireRole('STUDENT'),
        security.requireAttemptOwnership,
        security.requireSebIfEnabled,
      ],
      config: {
        rateLimit: {
          max: 30,
          timeWindow: '1 minute',
          keyGenerator: rateLimitKeyBySessionOrIp,
        },
      },
    },
    async (req, reply) => {
      const attempt = req.attempt!;
      if (attempt.status !== 'IN_PROGRESS') {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: `Sync unavailable in status ${attempt.status}`,
        });
      }

      const now = nowFn();
      const remainingMs = Math.max(0, (attempt.endsAt ?? now) - now);

      const savedRows = db
        .select()
        .from(attemptAnswers)
        .where(eq(attemptAnswers.attemptId, attempt.id))
        .all();

      const savedAnswers: AnswerUpsert[] = [];
      for (const row of savedRows) {
        const parsedAns = AnswerUpsertSchema.safeParse({
          questionId: row.questionId,
          response: safeJsonParse(row.responseJson),
          clientRevision: row.clientRevision,
        });
        if (parsedAns.success) {
          savedAnswers.push(parsedAns.data);
        }
      }

      const challengeNonce = nonceStore.getCurrentNonce(attempt.id) ?? nonceStore.issueNonce(attempt.id);
      const beaconToken = security.computeBeaconToken(attempt.id, attempt.activeSessionId);
      let lastAcceptedSeq = heartbeatSeqStore.get(attempt.id);
      if (lastAcceptedSeq === undefined) {
        const row = sqlite
          .prepare(
            `SELECT COALESCE(MAX(seq), 0) AS maxSeq
             FROM violation_events
             WHERE attempt_id = ? AND source = 'CLIENT'`,
          )
          .get(attempt.id) as { maxSeq: number } | undefined;
        lastAcceptedSeq = Math.max(0, row?.maxSeq ?? 0);
      }

      const embParsed = EnrollmentEmbeddingSchema.safeParse(
        safeJsonParse(attempt.enrollmentEmbeddingJson),
      );
      const baselineParsed = BaselineMetricsSchema.safeParse(
        safeJsonParse(attempt.baselineMetricsJson),
      );
      const accommParsed = AccommodationFlagsSchema.safeParse(
        safeJsonParse(attempt.accommodationJson),
      );

      const validated = SyncResponseSchema.parse({
        attemptId: attempt.id,
        status: attempt.status,
        remainingMs,
        savedAnswers,
        challengeNonce,
        beaconToken,
        lastAcceptedSeq,
        enrollmentEmbedding: embParsed.success ? embParsed.data : null,
        baselineMetrics: baselineParsed.success ? baselineParsed.data : null,
        accommodationFlags: accommParsed.success ? accommParsed.data : AccommodationFlagsSchema.parse({}),
        enrolledDeviceId: attempt.enrolledDeviceId ?? null,
      });

      return {
        ...validated,
        startedAt: attempt.startedAt,
        endsAt: attempt.endsAt,
        questionOrderSeed: attempt.questionOrderSeed,
      };
    },
  );

  // 4) PUT /api/attempts/:id/answers
  app.put<{ Params: { id: string } }>(
    '/api/attempts/:id/answers',
    {
      preHandler: [
        security.requireCsrf,
        security.requireAuth,
        security.requireRole('STUDENT'),
        security.requireAttemptOwnership,
        security.requireSebIfEnabled,
      ],
      config: {
        rateLimit: {
          max: 60,
          timeWindow: '1 minute',
          keyGenerator: rateLimitKeyBySessionOrIp,
        },
      },
    },
    async (req, reply) => {
      const parsed = AnswerUpsertSchema.safeParse(req.body);
      if (!parsed.success) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          details: parsed.error.flatten(),
        });
      }

      const attempt = req.attempt!;
      const now = nowFn();
      if (
        attempt.status !== 'IN_PROGRESS' ||
        now > (attempt.endsAt ?? 0) + SCORING_CONFIG_V1.autoSubmitGraceMs
      ) {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Attempt is not accepting answers',
        });
      }

      const question = db
        .select({ id: questions.id })
        .from(questions)
        .where(and(eq(questions.id, parsed.data.questionId), eq(questions.examId, attempt.examId)))
        .get();
      if (!question) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          message: 'Question does not belong to this attempt exam',
        });
      }

      let storedRevision = parsed.data.clientRevision;
      sqlite
        .transaction(() => {
          storedRevision = upsertAnswerTx(db, attempt.id, parsed.data, now);
        })
        .immediate();

      return { ok: true, questionId: parsed.data.questionId, clientRevision: storedRevision };
    },
  );

  // 5) POST /api/attempts/:id/beacon-flush (NO X-Requested-With, NO cookie auth; Origin + HMAC beaconToken)
  app.post<{ Params: { id: string } }>(
    '/api/attempts/:id/beacon-flush',
    {
      config: {
        rateLimit: {
          max: 10,
          timeWindow: '1 minute',
          keyGenerator: (req) =>
            `beacon:${(req.params as { id?: string })?.id ?? ''}:${extractIpPrefix(req.ip)}`,
        },
      },
    },
    async (req, reply) => {
      const rawOrigin = req.headers.origin;
      const origin = Array.isArray(rawOrigin) ? rawOrigin[0] : rawOrigin;
      if (!origin || !security.timingSafeEqualStrings(origin, env.ALLOWED_WEB_ORIGIN)) {
        return reply.code(403).send({
          error: ERROR_CODES.CSRF_FAILED,
          message: 'Origin mismatch on beacon-flush',
        });
      }

      let rawBody: unknown = req.body;
      if (typeof rawBody === 'string') {
        try {
          rawBody = JSON.parse(rawBody);
        } catch {
          return reply.code(400).send({
            error: ERROR_CODES.VALIDATION_ERROR,
            message: 'Invalid JSON payload in beacon-flush',
          });
        }
      }

      const parsed = BeaconFlushRequestSchema.safeParse(rawBody);
      if (!parsed.success) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          details: parsed.error.flatten(),
        });
      }

      const attempt = db.select().from(attempts).where(eq(attempts.id, req.params.id)).get();
      if (!attempt) {
        return reply.code(404).send({ error: ERROR_CODES.NOT_FOUND, message: 'Attempt not found' });
      }
      if (attempt.status !== 'IN_PROGRESS') {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: `Beacon flush rejected for status ${attempt.status}`,
        });
      }

      const expectedToken = security.computeBeaconToken(attempt.id, attempt.activeSessionId);
      if (!security.timingSafeEqualStrings(parsed.data.beaconToken, expectedToken)) {
        return reply.code(403).send({
          error: ERROR_CODES.UNAUTHORIZED,
          message: 'Invalid beaconToken',
        });
      }

      const now = nowFn();
      const activeSession = db
        .select({ id: sessions.id })
        .from(sessions)
        .where(
          and(
            eq(sessions.id, attempt.activeSessionId),
            isNull(sessions.revokedAt),
            gt(sessions.expiresAt, now),
          ),
        )
        .get();
      if (!activeSession) {
        return reply.code(401).send({
          error: ERROR_CODES.UNAUTHORIZED,
          message: 'Active session is revoked or expired',
        });
      }

      if (now > (attempt.endsAt ?? 0) + SCORING_CONFIG_V1.autoSubmitGraceMs) {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Beacon flush grace window expired',
        });
      }

      const minTs = attempt.startedAt ?? attempt.consentAcceptedAt;
      const maxTs = now + 5_000;

      sqlite
        .transaction(() => {
          if (parsed.data.answers.length > 0) {
            const examQuestionRows = db
              .select({ id: questions.id })
              .from(questions)
              .where(eq(questions.examId, attempt.examId))
              .all();
            const validIds = new Set(examQuestionRows.map((q) => q.id));
            for (const ans of parsed.data.answers) {
              if (!validIds.has(ans.questionId)) continue;
              upsertAnswerTx(db, attempt.id, ans, now);
            }
          }

          if (parsed.data.events.length > 0) {
            const existingRows = db
              .select({
                seq: violationEvents.seq,
                eventType: violationEvents.eventType,
              })
              .from(violationEvents)
              .where(eq(violationEvents.attemptId, attempt.id))
              .all();

            const existingSeqs = new Set(existingRows.map((r) => r.seq));
            let cumulativeFaceMissingCount = existingRows.filter(
              (r) => r.eventType === 'face_missing',
            ).length;
            const remainingQuota = Math.max(
              0,
              SCORING_CONFIG_V1.maxEventsPerAttempt - existingRows.length,
            );
            let insertedInBatch = 0;

            for (const ev of parsed.data.events) {
              if (insertedInBatch >= remainingQuota) break;
              if (SERVER_ONLY_EVENT_TYPES.has(ev.eventType)) continue;
              if (existingSeqs.has(ev.seq)) continue;
              existingSeqs.add(ev.seq);

              const clampedStart = Math.max(minTs, Math.min(maxTs, ev.clientStartTs));
              const clampedEnd = Math.max(clampedStart, Math.min(maxTs, ev.clientEndTs));
              const clampedDuration = Math.max(0, Math.min(ev.durationMs, clampedEnd - clampedStart));

              let authoritativeSeverity: 'HARD' | 'SOFT' | 'INFO' = ev.severity;
              if (MANDATORY_HARD_CLIENT_EVENTS.has(ev.eventType)) {
                authoritativeSeverity = 'HARD';
              } else if (ALWAYS_SOFT_CLIENT_EVENTS.has(ev.eventType)) {
                authoritativeSeverity = 'SOFT';
              } else if (ev.eventType === 'face_missing') {
                cumulativeFaceMissingCount++;
                authoritativeSeverity =
                  clampedDuration >= SCORING_CONFIG_V1.faceMissingHardMs ||
                  cumulativeFaceMissingCount >= SCORING_CONFIG_V1.faceMissingHardCount
                    ? 'HARD'
                    : 'SOFT';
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

              db.insert(violationEvents)
                .values({
                  id: crypto.randomUUID(),
                  attemptId: attempt.id,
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
                  isCorrelatedArtifact: false,
                })
                .onConflictDoNothing()
                .run();
              insertedInBatch++;
            }
          }
        })
        .immediate();

      return { ok: true };
    },
  );

  // 6) POST /api/attempts/:id/submit
  app.post<{ Params: { id: string } }>(
    '/api/attempts/:id/submit',
    {
      preHandler: [
        security.requireCsrf,
        security.requireAuth,
        security.requireRole('STUDENT'),
        security.requireAttemptOwnership,
      ],
      config: {
        rateLimit: {
          max: 5,
          timeWindow: '1 minute',
          keyGenerator: rateLimitKeyBySessionOrIp,
        },
      },
    },
    async (req, reply) => {
      const parsed = SubmitRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          details: parsed.error.flatten(),
        });
      }

      const outcome = await submitAndGradeAttempt(
        { db, sqlite, codeRunner, evaluateAttemptSync, nowFn },
        { attemptId: req.params.id, finalAnswers: parsed.data.finalAnswers },
      );

      if (!outcome.ok) {
        return reply.code(outcome.statusCode).send({
          error: outcome.error,
          message: outcome.message,
        });
      }

      return {
        attemptId: outcome.attemptId,
        status: outcome.status,
        autoScore: outcome.autoScore,
        triageBucket: outcome.triageBucket,
      };
    },
  );

  // 7) GET /api/attempts/:id/result
  app.get<{ Params: { id: string } }>(
    '/api/attempts/:id/result',
    {
      preHandler: [security.requireAuth, security.requireRole('STUDENT'), security.requireAttemptOwnership],
      config: {
        rateLimit: {
          max: 30,
          timeWindow: '1 minute',
          keyGenerator: rateLimitKeyBySessionOrIp,
        },
      },
    },
    async (req, reply) => {
      const attempt = req.attempt!;
      if (attempt.status !== 'FINALIZED') {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: `Results unavailable until FINALIZED (current: ${attempt.status})`,
        });
      }

      const examQuestions = db
        .select({
          id: questions.id,
          type: questions.type,
          maxMarks: questions.maxMarks,
        })
        .from(questions)
        .where(eq(questions.examId, attempt.examId))
        .orderBy(asc(questions.orderIdx))
        .all();

      const savedAnswers = db
        .select({
          questionId: attemptAnswers.questionId,
          autoScore: attemptAnswers.autoScore,
        })
        .from(attemptAnswers)
        .where(eq(attemptAnswers.attemptId, attempt.id))
        .all();
      const answerByQid = new Map(savedAnswers.map((a) => [a.questionId, a]));

      const questionResults = examQuestions.map((q) => {
        const ans = answerByQid.get(q.id);
        const qAutoScore = ans?.autoScore ?? 0;
        let verdict: 'CORRECT' | 'PARTIAL' | 'INCORRECT' | 'UNANSWERED';
        if (!ans) {
          verdict = 'UNANSWERED';
        } else if (qAutoScore >= q.maxMarks) {
          verdict = 'CORRECT';
        } else if (qAutoScore > 0) {
          verdict = 'PARTIAL';
        } else {
          verdict = 'INCORRECT';
        }
        return {
          questionId: q.id,
          type: q.type,
          maxMarks: q.maxMarks,
          autoScore: qAutoScore,
          verdict,
        };
      });

      return {
        attemptId: attempt.id,
        status: attempt.status,
        finalScore: attempt.finalScore,
        autoScore: attempt.autoScore,
        appealStatus: attempt.appealStatus,
        appealNote: attempt.appealNote,
        questions: questionResults,
      };
    },
  );

  // 8) POST /api/attempts/:id/appeal
  app.post<{ Params: { id: string } }>(
    '/api/attempts/:id/appeal',
    {
      preHandler: [
        security.requireCsrf,
        security.requireAuth,
        security.requireRole('STUDENT'),
        security.requireAttemptOwnership,
      ],
      config: {
        rateLimit: {
          max: 5,
          timeWindow: '1 minute',
          keyGenerator: rateLimitKeyBySessionOrIp,
        },
      },
    },
    async (req, reply) => {
      const parsed = AppealRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          details: parsed.error.flatten(),
        });
      }

      const attempt = req.attempt!;
      if (attempt.status !== 'FINALIZED' || attempt.appealStatus !== 'NONE') {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Appeal only allowed once on a FINALIZED attempt',
        });
      }

      const cas = sqlite
        .prepare(
          `UPDATE attempts
           SET appeal_status = 'OPEN', appeal_note = ?, legal_hold = 1
           WHERE id = ? AND status = 'FINALIZED' AND appeal_status = 'NONE'`,
        )
        .run(parsed.data.note, attempt.id);

      if (cas.changes !== 1) {
        return reply.code(409).send({
          error: ERROR_CODES.INVALID_STATE_TRANSITION,
          message: 'Appeal could not be submitted',
        });
      }

      return {
        attemptId: attempt.id,
        appealStatus: 'OPEN',
        legalHold: true,
      };
    },
  );
};
