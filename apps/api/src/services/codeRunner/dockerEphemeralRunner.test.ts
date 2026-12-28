import { eq } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import { SCORING_CONFIG_V1 } from '@proctor/shared';
import { openDatabase } from '../../db/index.js';
import {
  attemptAnswers,
  attempts,
  codingExecutions,
  courses,
  exams,
  questions,
  sessions,
  users,
} from '../../db/schema.js';
import {
  AsyncSemaphore,
  DEFAULT_GRADER_IMAGE,
  DockerEphemeralRunner,
  buildDockerRunArgs,
  compareOutputs,
  computeCpuLimitSec,
  computeWeightedPartialScore,
  createDockerEphemeralRunner,
  evaluateSingleTestResult,
  sanitizeHarnessPayload,
  truncateUtf8Bytes,
  type ExecContainerFn,
  type HarnessPayload,
} from './dockerEphemeralRunner.js';

function createSeededDb() {
  const { db, sqlite } = openDatabase(':memory:');
  const now = 1_750_000_000_000;

  db.insert(users)
    .values([
      {
        id: 'prof-cr',
        role: 'PROFESSOR',
        enrollmentNo: 'P-CR',
        name: 'Prof Runner',
        email: 'prof.cr@test.edu',
        passwordHash: 'h',
        dobSource: 'ERP_VERIFIED',
        isAdultVerified: true,
        createdAt: now,
      },
      {
        id: 'stu-cr',
        role: 'STUDENT',
        enrollmentNo: 'S-CR',
        name: 'Stu Runner',
        email: 'stu.cr@test.edu',
        passwordHash: 'h',
        dobSource: 'ERP_VERIFIED',
        isAdultVerified: true,
        createdAt: now,
      },
    ])
    .run();

  db.insert(sessions)
    .values({
      id: 'sess-cr',
      userId: 'stu-cr',
      tokenHash: 'tok-cr',
      ipPrefix: '127.0.0',
      userAgentHash: 'ua',
      createdAt: now,
      expiresAt: now + 3_600_000,
    })
    .run();

  db.insert(courses)
    .values({ id: 'course-cr', code: 'CS201', title: 'Algorithms', professorId: 'prof-cr' })
    .run();

  db.insert(exams)
    .values({
      id: 'exam-cr',
      courseId: 'course-cr',
      title: 'Coding Exam',
      status: 'ACTIVE',
      startsAt: now - 60_000,
      endsAt: now + 3_600_000,
      durationMin: 60,
      createdAt: now,
    })
    .run();

  db.insert(questions)
    .values([
      {
        id: 'q-mcq-cr',
        examId: 'exam-cr',
        orderIdx: 0,
        type: 'MCQ',
        promptMarkdown: 'Pick B',
        optionsJson: JSON.stringify([
          { optionId: 'a', text: 'A' },
          { optionId: 'b', text: 'B' },
        ]),
        answerKeyJson: JSON.stringify({ optionId: 'b' }),
        maxMarks: 4,
        timeLimitMs: 3000,
      },
      {
        id: 'q-code-cr',
        examId: 'exam-cr',
        orderIdx: 1,
        type: 'CODING',
        promptMarkdown: 'Add two numbers',
        hiddenTestsJson: JSON.stringify([
          {
            id: 'h1',
            stdin: '2 3\n',
            expectedStdout: '5\n',
            comparisonMode: 'EXACT_TRIM',
            timeLimitMs: 2000,
            weight: 1,
          },
          {
            id: 'h2',
            stdin: '10 20\n',
            expectedStdout: '30\n',
            comparisonMode: 'EXACT_TRIM',
            timeLimitMs: 2000,
            weight: 3,
          },
        ]),
        language: 'python',
        maxMarks: 10,
        timeLimitMs: 3000,
      },
    ])
    .run();

  db.insert(attempts)
    .values({
      id: 'att-cr',
      examId: 'exam-cr',
      studentId: 'stu-cr',
      status: 'IN_PROGRESS',
      activeSessionId: 'sess-cr',
      questionOrderSeed: 'seed-cr',
      consentAcceptedAt: now,
      consentVersion: 'v1',
      consentIpHash: 'ip',
      startedAt: now,
      endsAt: now + 3_600_000,
    })
    .run();

  return { db, sqlite, now };
}

describe('DockerEphemeralRunner pure helpers & security invariants', () => {
  it('compares outputs accurately across EXACT_TRIM, LINE_TRIM, and FLOAT_EPS_1E6', () => {
    // EXACT_TRIM
    expect(compareOutputs('  42 \r\n', '42\n', 'EXACT_TRIM')).toBe(true);
    expect(compareOutputs('42\n43', '42\n44', 'EXACT_TRIM')).toBe(false);

    // LINE_TRIM
    expect(compareOutputs('  1 2  \r\n  3 4 \n\n', '1 2\n3 4', 'LINE_TRIM')).toBe(true);
    expect(compareOutputs('1 2\n\n3 4', '1 2\n3 4', 'LINE_TRIM')).toBe(false);

    // FLOAT_EPS_1E6
    expect(compareOutputs('3.14159265  2.0000001\n', '3.141593 2.0', 'FLOAT_EPS_1E6')).toBe(true);
    expect(compareOutputs('3.1415', '3.1416', 'FLOAT_EPS_1E6')).toBe(false);
    expect(compareOutputs('ans= 1.0000004', 'ans= 1.0', 'FLOAT_EPS_1E6')).toBe(true);
    expect(compareOutputs('NaN', '1.0', 'FLOAT_EPS_1E6')).toBe(false);
    expect(compareOutputs('Infinity', 'Infinity', 'FLOAT_EPS_1E6')).toBe(true);
    expect(compareOutputs('', '   ', 'FLOAT_EPS_1E6')).toBe(true);
    expect(compareOutputs('1.0 2.0', '1.0', 'FLOAT_EPS_1E6')).toBe(false);
  });

  it('computes dynamic CPU ulimit = ceil(sum(timeLimitMs)/1000) + 5', () => {
    expect(computeCpuLimitSec([{ timeLimitMs: 2000 }])).toBe(7);
    expect(
      computeCpuLimitSec(
        Array.from({ length: 10 }, () => ({ timeLimitMs: 3000 })),
      ),
    ).toBe(35);
    expect(computeCpuLimitSec([{ timeLimitMs: 500 }, { timeLimitMs: 600 }])).toBe(7);
  });

  it('builds locked non-privileged Docker args with zero host bind mounts', () => {
    const args = buildDockerRunArgs({
      containerName: 'proctor-grader-abc123',
      cpuLimitSec: 17,
    });
    expect(args).toContain('--rm');
    expect(args).toContain('--network');
    expect(args).toContain('none');
    expect(args).toContain('--read-only');
    expect(args).toContain('--tmpfs');
    expect(args).toContain('/tmp:rw,noexec,nosuid,size=16m');
    expect(args).toContain('--memory');
    expect(args).toContain('128m');
    expect(args).toContain('--memory-swap');
    expect(args).toContain('--cpus');
    expect(args).toContain('0.5');
    expect(args).toContain('--pids-limit');
    expect(args).toContain('32');
    expect(args).toContain('--cap-drop=ALL');
    expect(args).toContain('--security-opt');
    expect(args).toContain('no-new-privileges:true');
    expect(args).toContain('--user');
    expect(args).toContain('65534:65534');
    expect(args).toContain('cpu=17:17');
    expect(args).toContain('fsize=1048576:1048576');
    expect(args).toContain(DEFAULT_GRADER_IMAGE);
    expect(args).not.toContain('-v');
    expect(args).not.toContain('--volume');
    expect(args).not.toContain('--mount');
  });

  it('strips expectedStdout, comparisonMode, and weight from container payload and enforces 65_536 byte code cap', () => {
    const payload = sanitizeHarnessPayload('print(input())', [
      {
        id: 't1',
        stdin: 'hi\n',
        timeLimitMs: 2000,
        expectedStdout: 'SECRET_ANSWER_12345',
        weight: 99,
        comparisonMode: 'EXACT_TRIM',
      } as { id: string; stdin: string; timeLimitMs: number },
    ]);

    const serialized = JSON.stringify(payload);
    expect(serialized).not.toContain('SECRET_ANSWER_12345');
    expect(serialized).not.toContain('expectedStdout');
    expect(serialized).not.toContain('weight');
    expect(serialized).not.toContain('comparisonMode');
    expect(payload.inputs).toEqual([{ id: 't1', stdin: 'hi\n', timeLimitMs: 2000 }]);

    const tooBig = 'x'.repeat(SCORING_CONFIG_V1.maxSourceCodeBytes + 1);
    expect(() => sanitizeHarnessPayload(tooBig, [])).toThrow(/exceeds/);

    // Oversized aggregate stdin batch (> 2 MiB JSON payload) rejected cleanly before spawning Docker
    const hugeBatch = Array.from({ length: 40 }, (_, i) => ({
      id: `big-${i}`,
      stdin: 'A'.repeat(60_000),
      timeLimitMs: 1000,
    }));
    expect(() => sanitizeHarnessPayload('print(1)', hugeBatch)).toThrow(/Harness payload exceeds/);
  });

  it('truncates multi-byte UTF-8 safely without splitting characters', () => {
    const s = 'ab€€cd'; // 'a'(1) 'b'(1) '€'(3) '€'(3) 'c'(1) 'd'(1) = 10 bytes
    expect(truncateUtf8Bytes(s, 6)).toBe('ab€');
    expect(Buffer.byteLength(truncateUtf8Bytes(s, 6), 'utf8')).toBeLessThanOrEqual(6);
  });

  it('computes weighted partial credit and maps TLE/MLE/RE/WA/AC verdicts cleanly', () => {
    const tests = Array.from({ length: 10 }, (_, idx) => ({ weight: 1, id: `t${idx}` }));
    const passedFlags = [false, false, false, false, true, true, true, true, true, true];
    expect(computeWeightedPartialScore(tests, passedFlags, 10)).toBe(6);
    expect(computeWeightedPartialScore(tests, passedFlags, 100)).toBe(60);

    // Unequal weights: pass weight 3 out of (1 + 3) = 75% of 10 = 7.5
    expect(computeWeightedPartialScore([{ weight: 1 }, { weight: 3 }], [false, true], 10)).toBe(
      7.5,
    );

    expect(
      evaluateSingleTestResult(
        { id: '1', stdout: '', stderr: '', exitCode: -9, timedOut: true, runtimeMs: 3001 },
        '5',
        'EXACT_TRIM',
      ).verdict,
    ).toBe('TLE');
    expect(
      evaluateSingleTestResult(
        { id: '1', stdout: '', stderr: '', exitCode: 137, timedOut: false, runtimeMs: 200 },
        '5',
        'EXACT_TRIM',
      ).verdict,
    ).toBe('MLE');
    expect(
      evaluateSingleTestResult(
        { id: '1', stdout: '', stderr: 'ZeroDivisionError', exitCode: 1, timedOut: false, runtimeMs: 20 },
        '5',
        'EXACT_TRIM',
      ).verdict,
    ).toBe('RE');
  });
});

describe('AsyncSemaphore (direct permit transfer under contention)', () => {
  it('strictly enforces maxConcurrent=2 and never allows microtask races to exceed maxConcurrent=1', async () => {
    const sem1 = new AsyncSemaphore(1);
    let active = 0;
    let maxObserved = 0;
    let releaseFirst!: () => void;

    const pA = sem1.run(async () => {
      active++;
      maxObserved = Math.max(maxObserved, active);
      await new Promise<void>((r) => {
        releaseFirst = r;
      });
      active--;
    });

    const pB = sem1.run(async () => {
      active++;
      maxObserved = Math.max(maxObserved, active);
      await Promise.resolve();
      active--;
    });

    const pC = Promise.resolve().then(() =>
      sem1.run(async () => {
        active++;
        maxObserved = Math.max(maxObserved, active);
        await Promise.resolve();
        active--;
      }),
    );

    releaseFirst();
    await Promise.all([pA, pB, pC]);
    expect(maxObserved).toBe(1);
    expect(sem1.getActiveCount()).toBe(0);

    const sem2 = new AsyncSemaphore(2);
    let active2 = 0;
    let maxObserved2 = 0;
    await Promise.all(
      Array.from({ length: 6 }, () =>
        sem2.run(async () => {
          active2++;
          maxObserved2 = Math.max(maxObserved2, active2);
          await new Promise((r) => setTimeout(r, 10));
          active2--;
        }),
      ),
    );
    expect(maxObserved2).toBe(2);
    expect(sem2.getActiveCount()).toBe(0);
  });
});

describe('DockerEphemeralRunner integration with real SQLite + multi-TLE partial credit + crash recovery', () => {
  it('grades 4 TLEs + 6 ACs as exact 60% partial credit (verdict TLE, never ERR) and persists coding_executions', async () => {
    const { db, sqlite } = createSeededDb();
    try {
      let capturedPayload: HarnessPayload | null = null;
      let capturedCpuLimit = 0;

      const execStub: ExecContainerFn = async ({ payload, cpuLimitSec }) => {
        capturedPayload = payload;
        capturedCpuLimit = cpuLimitSec;
        return {
          kind: 'OK',
          dockerStderr: '',
          wallMs: 2500,
          response: {
            results: payload.inputs.map((inp, idx) =>
              idx < 4
                ? {
                    id: inp.id,
                    stdout: '',
                    stderr: '',
                    exitCode: -9,
                    timedOut: true,
                    runtimeMs: inp.timeLimitMs,
                  }
                : {
                    id: inp.id,
                    stdout: `${idx * 10}\n`,
                    stderr: '',
                    exitCode: 0,
                    timedOut: false,
                    runtimeMs: 12,
                  },
            ),
          },
        };
      };

      const runner = createDockerEphemeralRunner({
        db,
        sqlite,
        maxConcurrentJobs: 2,
        execContainerFn: execStub,
      });

      const hiddenTests = Array.from({ length: 10 }, (_, idx) => ({
        id: `h-${idx + 1}`,
        stdin: `${idx}\n`,
        expectedStdout: `${idx * 10}\n`,
        comparisonMode: 'EXACT_TRIM' as const,
        timeLimitMs: 1000,
        weight: 1,
      }));

      const grade = await runner.gradeHiddenTests({
        attemptId: 'att-cr',
        questionId: 'q-code-cr',
        sourceCode: 'print(int(input()) * 10)',
        maxMarks: 10,
        hiddenTests,
      });

      // Verify zero expectedStdout leaked in payload + dynamic CPU ulimit (10 * 1s + 5 = 15)
      expect(JSON.stringify(capturedPayload)).not.toContain('expectedStdout');
      expect(capturedCpuLimit).toBe(15);

      expect(grade.passedTests).toBe(6);
      expect(grade.totalTests).toBe(10);
      expect(grade.weightedScore).toBe(6);
      expect(grade.verdict).toBe('TLE');

      const row = db
        .select()
        .from(codingExecutions)
        .where(eq(codingExecutions.id, grade.codingExecutionId))
        .get()!;
      expect(row.kind).toBe('HIDDEN');
      expect(row.status).toBe('DONE');
      expect(row.passedTests).toBe(6);
      expect(row.totalTests).toBe(10);
      expect(row.weightedScore).toBe(6);
      expect(row.verdict).toBe('TLE');
    } finally {
      sqlite.close();
    }
  });

  it('recovers stranded GRADING attempts and marks orphaned QUEUED/RUNNING executions as ERROR on startup', async () => {
    const { db, sqlite, now } = createSeededDb();
    try {
      // Simulate server crash mid-grading: attempt stuck in GRADING + 1 orphaned RUNNING execution
      db.update(attempts)
        .set({ status: 'GRADING', submittedAt: now })
        .where(eq(attempts.id, 'att-cr'))
        .run();

      db.insert(attemptAnswers)
        .values([
          {
            id: 'ans-mcq',
            attemptId: 'att-cr',
            questionId: 'q-mcq-cr',
            responseJson: JSON.stringify({ optionId: 'b' }), // correct -> 4 marks
            clientRevision: 1,
            autoScore: null,
            updatedAt: now,
          },
          {
            id: 'ans-code',
            attemptId: 'att-cr',
            questionId: 'q-code-cr',
            responseJson: JSON.stringify({ sourceCode: 'a,b=map(int,input().split());print(a+b)' }),
            clientRevision: 1,
            autoScore: null,
            updatedAt: now,
          },
        ])
        .run();

      db.insert(codingExecutions)
        .values({
          id: 'orphan-exec-1',
          attemptId: 'att-cr',
          questionId: 'q-code-cr',
          kind: 'HIDDEN',
          sourceCode: 'old',
          language: 'python',
          status: 'RUNNING',
          passedTests: 0,
          totalTests: 2,
          weightedScore: 0,
          verdict: 'ERR',
          runtimeMs: 0,
          stderrTruncated: '',
          executedAt: now - 5_000,
        })
        .run();

      const runner = new DockerEphemeralRunner({
        db,
        sqlite,
        execContainerFn: async ({ payload }) => ({
          kind: 'OK',
          dockerStderr: '',
          wallMs: 50,
          response: {
            results: payload.inputs.map((inp) => {
              const [a, b] = inp.stdin.trim().split(/\s+/).map(Number);
              return {
                id: inp.id,
                stdout: `${(a ?? 0) + (b ?? 0)}\n`,
                stderr: '',
                exitCode: 0,
                timedOut: false,
                runtimeMs: 10,
              };
            }),
          },
        }),
      });

      const recovered = await runner.recoverStrandedGradingJobs();
      expect(recovered).toBe(1);

      // Orphan execution marked ERROR
      const orphan = db
        .select()
        .from(codingExecutions)
        .where(eq(codingExecutions.id, 'orphan-exec-1'))
        .get()!;
      expect(orphan.status).toBe('ERROR');

      // Attempt transitioned GRADING -> GRADED with 4 (MCQ) + 10 (CODING) = 14 marks
      const att = db.select().from(attempts).where(eq(attempts.id, 'att-cr')).get()!;
      expect(att.status).toBe('GRADED');
      expect(att.autoScore).toBe(14);
      expect(att.triageBucket).toBe('GREEN');
      expect(att.ruleVersion).toBe('v1.0');
    } finally {
      sqlite.close();
    }
  });

  it('persists SAMPLE executions, truncates long stderr to <= 2048 bytes, and rethrows infrastructure errors with ERROR status', async () => {
    const { db, sqlite } = createSeededDb();
    try {
      const longStderr = 'E'.repeat(5_000);
      const sampleRunner = createDockerEphemeralRunner({
        db,
        sqlite,
        execContainerFn: async ({ payload }) => ({
          kind: 'OK',
          dockerStderr: '',
          wallMs: 40,
          response: {
            results: payload.inputs.map((inp) => ({
              id: inp.id,
              stdout: '',
              stderr: longStderr,
              exitCode: 1,
              timedOut: false,
              runtimeMs: 15,
            })),
          },
        }),
      });

      const sampleRes = await sampleRunner.runSampleTests({
        attemptId: 'att-cr',
        questionId: 'q-code-cr',
        sourceCode: 'raise RuntimeError("boom")',
        sampleTests: [
          {
            id: 's1',
            stdin: '',
            expectedStdout: 'ok',
            comparisonMode: 'EXACT_TRIM',
            timeLimitMs: 2000,
          },
        ],
      });
      expect(sampleRes[0]!.verdict).toBe('RE');

      const rows = db.select().from(codingExecutions).all();
      expect(rows).toHaveLength(1);
      expect(rows[0]!.kind).toBe('SAMPLE');
      expect(rows[0]!.status).toBe('DONE');
      expect(Buffer.byteLength(rows[0]!.stderrTruncated, 'utf8')).toBeLessThanOrEqual(
        SCORING_CONFIG_V1.maxStderrStoredBytes,
      );

      // Infrastructure failure marks row ERROR and rethrows so caller can roll back GRADING
      const brokenRunner = createDockerEphemeralRunner({
        db,
        sqlite,
        execContainerFn: async () => {
          throw new Error('Cannot connect to the Docker daemon');
        },
      });
      await expect(
        brokenRunner.gradeHiddenTests({
          attemptId: 'att-cr',
          questionId: 'q-code-cr',
          sourceCode: 'print(1)',
          maxMarks: 10,
          hiddenTests: [
            {
              id: 'h1',
              stdin: '',
              expectedStdout: '1',
              comparisonMode: 'EXACT_TRIM',
              timeLimitMs: 1000,
              weight: 1,
            },
          ],
        }),
      ).rejects.toThrow(/Docker daemon/);

      const allRows = db.select().from(codingExecutions).all();
      expect(allRows).toHaveLength(2);
      expect(allRows.some((r) => r.status === 'ERROR' && r.kind === 'HIDDEN')).toBe(true);
    } finally {
      sqlite.close();
    }
  });

  it('rethrows oversized hidden-test batch configs instead of awarding 0, while returning ERR for oversized student code', async () => {
    const { db, sqlite } = createSeededDb();
    try {
      const runner = createDockerEphemeralRunner({
        db,
        sqlite,
        execContainerFn: async () => {
          throw new Error('Should not spawn Docker for invalid payloads');
        },
      });

      const oversizedTests = Array.from({ length: 40 }, (_, i) => ({
        id: `big-${i}`,
        stdin: 'A'.repeat(60_000),
        expectedStdout: 'ok',
        comparisonMode: 'EXACT_TRIM' as const,
        timeLimitMs: 1000,
        weight: 1,
      }));
      await expect(
        runner.gradeHiddenTests({
          attemptId: 'att-cr',
          questionId: 'q-code-cr',
          sourceCode: 'print(1)',
          maxMarks: 10,
          hiddenTests: oversizedTests,
        }),
      ).rejects.toThrow(/Harness payload exceeds/);

      const oversizedCode = 'x'.repeat(SCORING_CONFIG_V1.maxSourceCodeBytes + 1);
      const codeErr = await runner.gradeHiddenTests({
        attemptId: 'att-cr',
        questionId: 'q-code-cr',
        sourceCode: oversizedCode,
        maxMarks: 10,
        hiddenTests: [
          {
            id: 'h1',
            stdin: '',
            expectedStdout: '1',
            comparisonMode: 'EXACT_TRIM',
            timeLimitMs: 1000,
            weight: 1,
          },
        ],
      });
      expect(codeErr.verdict).toBe('ERR');
      expect(codeErr.weightedScore).toBe(0);
    } finally {
      sqlite.close();
    }
  });

  it('rolls back stranded GRADING attempt to IN_PROGRESS when Docker fails during recovery', async () => {
    const { db, sqlite, now } = createSeededDb();
    try {
      db.update(attempts)
        .set({ status: 'GRADING', submittedAt: now })
        .where(eq(attempts.id, 'att-cr'))
        .run();
      db.insert(attemptAnswers)
        .values({
          id: 'ans-retry',
          attemptId: 'att-cr',
          questionId: 'q-code-cr',
          responseJson: JSON.stringify({ sourceCode: 'print(1)' }),
          clientRevision: 1,
          autoScore: null,
          updatedAt: now,
        })
        .run();

      const brokenRunner = createDockerEphemeralRunner({
        db,
        sqlite,
        execContainerFn: async () => {
          throw new Error('Docker temporarily unavailable');
        },
      });
      const recovered = await brokenRunner.recoverStrandedGradingJobs();
      expect(recovered).toBe(0);

      const att = db.select().from(attempts).where(eq(attempts.id, 'att-cr')).get()!;
      expect(att.status).toBe('IN_PROGRESS');
      expect(att.submittedAt).toBeNull();
    } finally {
      sqlite.close();
    }
  });
});
