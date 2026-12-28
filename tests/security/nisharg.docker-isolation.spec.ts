import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { SubmitRequestSchema } from '../../packages/shared/src/index.js';
import type { AppendAuditActionSync } from '../../apps/api/src/contracts/codingAndAudit.js';
import { openDatabase } from '../../apps/api/src/db/index.js';
import { seedDatabase } from '../../apps/api/src/db/seedHelper.js';
import { loadEnv } from '../../apps/api/src/env.js';
import { SESSION_COOKIE_NAME } from '../../apps/api/src/plugins/security.js';
import { buildServer, type ServerContext } from '../../apps/api/src/server.js';
import {
  DEFAULT_GRADER_IMAGE,
  buildDockerRunArgs,
  createDockerEphemeralRunner,
  sanitizeHarnessPayload,
} from '../../apps/api/src/services/codeRunner/index.js';

/**
 * Owned by Nisharg — Security Tests #4, #5 (split from Mitansh for 4 GB RAM compatibility).
 * NEVER mock better-sqlite3, onnxruntime-node, child_process, or docker here.
 * NEVER import createDevCodingAndAuditStubs or createDevMlAndTriageStubs here.
 */

const DOCKER_BIN = process.env.DOCKER_BIN || 'docker';
const REQUIRE_DOCKER = process.env.CI === 'true' || process.env.REQUIRE_DOCKER_TESTS === '1';

function checkDockerGraderReady(): { available: boolean; reason?: string } {
  try {
    execFileSync(DOCKER_BIN, ['image', 'inspect', DEFAULT_GRADER_IMAGE], {
      stdio: 'pipe',
      timeout: 10_000,
    });
    return { available: true };
  } catch (err) {
    return {
      available: false,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

const tempDirs: string[] = [];
const openContexts: ServerContext[] = [];

afterEach(async () => {
  while (openContexts.length > 0) {
    const ctx = openContexts.pop()!;
    await ctx.app.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function createMinimalAuditSync(): AppendAuditActionSync {
  return () => ({
    id: crypto.randomUUID(),
    entryHash: crypto.createHash('sha256').update('sec-docker-audit').digest('hex'),
  });
}

function extractSid(res: { cookies: Array<{ name: string; value: string }> }): string {
  const cookie = res.cookies.find((c) => c.name === SESSION_COOKIE_NAME);
  if (!cookie?.value) {
    throw new Error(`Missing ${SESSION_COOKIE_NAME} cookie`);
  }
  return cookie.value;
}

describe('Security: Nisharg — Static Docker Boundary Invariants (#4, #5)', () => {
  it('#4a SubmitRequestSchema strips client-forged score/verdict fields', () => {
    const parsed = SubmitRequestSchema.parse({
      finalAnswers: [
        {
          questionId: 'q-code-1',
          response: { sourceCode: 'print(999)' },
          clientRevision: 1,
        },
      ],
      autoScore: 100,
      finalScore: 100,
      weightedScore: 100,
      passedTests: 10,
      verdict: 'AC',
      triageBucket: 'GREEN',
    }) as Record<string, unknown>;

    expect('autoScore' in parsed).toBe(false);
    expect('finalScore' in parsed).toBe(false);
    expect('weightedScore' in parsed).toBe(false);
    expect('passedTests' in parsed).toBe(false);
    expect('verdict' in parsed).toBe(false);
    expect('triageBucket' in parsed).toBe(false);
  });

  it('#5a Container payload & Docker args strictly exclude expectedStdout, weights, and host bind mounts', () => {
    const sentinel = 'SECRET_EXPECTED_STDOUT_NEVER_IN_CONTAINER';
    const payload = sanitizeHarnessPayload('print(1)', [
      {
        id: 'h1',
        stdin: '1\n',
        timeLimitMs: 1000,
        expectedStdout: sentinel,
        weight: 5,
      } as { id: string; stdin: string; timeLimitMs: number },
    ]);
    const serialized = JSON.stringify(payload);
    expect(serialized).not.toContain(sentinel);
    expect(serialized).not.toContain('expectedStdout');
    expect(serialized).not.toContain('weight');

    const args = buildDockerRunArgs({ containerName: 'proctor-sec-check', cpuLimitSec: 10 });
    expect(args).toContain('--network');
    expect(args).toContain('none');
    expect(args).toContain('--read-only');
    expect(args).toContain('--cap-drop=ALL');
    expect(args).toContain('no-new-privileges:true');
    expect(args).toContain('65534:65534');
    expect(args).toContain('cpu=10:10');
    expect(args).not.toContain('-v');
    expect(args).not.toContain('--volume');
    expect(args).not.toContain('--mount');
  });
});

const dockerStatus = checkDockerGraderReady();

if (!dockerStatus.available && REQUIRE_DOCKER) {
  describe('Security: Nisharg — Docker Grader Isolation & Score Integrity (#4, #5) (REQUIRED)', () => {
    it(`requires ${DEFAULT_GRADER_IMAGE} image and running Docker daemon in CI`, () => {
      throw new Error(
        `Docker image ${DEFAULT_GRADER_IMAGE} unavailable with REQUIRE_DOCKER_TESTS/CI enabled: ${dockerStatus.reason}`,
      );
    });
  });
} else {
  describe.skipIf(!dockerStatus.available)(
    'Security: Nisharg — Docker Grader Isolation & Score Integrity (#4, #5)',
    () => {
      it(
        '#4 Client coding-score forgery: tampered submit payload cannot alter server Docker score',
        async () => {
          const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proctor-sec-docker-4-'));
          tempDirs.push(tmpDir);

          const fakeNow = 1_765_000_000_000;
          const env = loadEnv({
            NODE_ENV: 'test',
            SQLITE_DB_PATH: path.join(tmpDir, 'sec4.db'),
            EVIDENCE_DIR: path.join(tmpDir, 'evidence'),
            ALLOWED_WEB_ORIGIN: 'http://localhost:5173',
          });

          const { db, sqlite } = openDatabase(env.SQLITE_DB_PATH);
          await seedDatabase({ db, sqlite, nowMs: fakeNow });

          const codeRunner = createDockerEphemeralRunner({
            db,
            sqlite,
            env,
            dockerBin: DOCKER_BIN,
            nowFn: () => fakeNow,
          });

          const ctx = await buildServer({
            db,
            sqlite,
            env,
            nowFn: () => fakeNow,
            codeRunner,
            appendAuditActionSync: createMinimalAuditSync(),
            enableSweeper: false,
          });
          ctx.app.addHook('onClose', async () => {
            sqlite.close();
          });
          openContexts.push(ctx);

          const csrfHeaders = {
            origin: env.ALLOWED_WEB_ORIGIN,
            'x-requested-with': 'ProctoringClient',
            'user-agent': 'SecDockerTest/1.0',
          };

          // Student 1 submits WRONG Python code with forged 100% score fields in POST /submit
          const login1 = await ctx.app.inject({
            method: 'POST',
            url: '/api/auth/login',
            headers: csrfHeaders,
            payload: { email: 'student1@college.edu', password: 'Pass@12345' },
          });
          expect(login1.statusCode).toBe(200);
          const sid1 = extractSid(login1);

          const consent1 = await ctx.app.inject({
            method: 'POST',
            url: '/api/exams/exam-cs301-mid/attempts/consent',
            cookies: { [SESSION_COOKIE_NAME]: sid1 },
            headers: csrfHeaders,
            payload: { consentVersion: 'v1.0', accepted: true },
          });
          expect(consent1.statusCode).toBe(201);
          const att1 = (consent1.json() as { attemptId: string }).attemptId;

          sqlite
            .prepare(
              `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
            )
            .run(fakeNow, fakeNow + 3_600_000, att1);

          const tamperedSubmit1 = await ctx.app.inject({
            method: 'POST',
            url: `/api/attempts/${att1}/submit`,
            cookies: { [SESSION_COOKIE_NAME]: sid1 },
            headers: csrfHeaders,
            payload: {
              finalAnswers: [
                {
                  questionId: 'q-code-1',
                  response: { sourceCode: 'print(999999)\n' },
                  clientRevision: 1,
                },
              ],
              // Forged client score fields (must be ignored completely)
              autoScore: 100,
              finalScore: 100,
              weightedScore: 10,
              passedTests: 2,
              verdict: 'AC',
              triageBucket: 'GREEN',
            },
          });

          expect(tamperedSubmit1.statusCode).toBe(200);
          const body1 = tamperedSubmit1.json() as { status: string; autoScore: number };
          expect(body1.status).toBe('GRADED');
          expect(body1.autoScore).toBe(0);

          const exec1 = sqlite
            .prepare(
              `SELECT kind, status, passed_tests AS passedTests, total_tests AS totalTests, weighted_score AS weightedScore, verdict
               FROM coding_executions WHERE attempt_id = ?`,
            )
            .get(att1) as {
            kind: string;
            status: string;
            passedTests: number;
            totalTests: number;
            weightedScore: number;
            verdict: string;
          };
          expect(exec1).toEqual({
            kind: 'HIDDEN',
            status: 'DONE',
            passedTests: 0,
            totalTests: 2,
            weightedScore: 0,
            verdict: 'WA',
          });

          // Student 2 submits CORRECT Python code alongside forged autoScore: 0 -> Docker grades full 10/10
          const login2 = await ctx.app.inject({
            method: 'POST',
            url: '/api/auth/login',
            headers: csrfHeaders,
            payload: { email: 'student2@college.edu', password: 'Pass@12345' },
          });
          expect(login2.statusCode).toBe(200);
          const sid2 = extractSid(login2);

          const consent2 = await ctx.app.inject({
            method: 'POST',
            url: '/api/exams/exam-cs301-mid/attempts/consent',
            cookies: { [SESSION_COOKIE_NAME]: sid2 },
            headers: csrfHeaders,
            payload: { consentVersion: 'v1.0', accepted: true },
          });
          expect(consent2.statusCode).toBe(201);
          const att2 = (consent2.json() as { attemptId: string }).attemptId;

          sqlite
            .prepare(
              `UPDATE attempts SET status = 'IN_PROGRESS', started_at = ?, ends_at = ? WHERE id = ?`,
            )
            .run(fakeNow, fakeNow + 3_600_000, att2);

          const submit2 = await ctx.app.inject({
            method: 'POST',
            url: `/api/attempts/${att2}/submit`,
            cookies: { [SESSION_COOKIE_NAME]: sid2 },
            headers: csrfHeaders,
            payload: {
              finalAnswers: [
                {
                  questionId: 'q-code-1',
                  response: { sourceCode: 'a, b = map(int, input().split())\nprint(a + b)\n' },
                  clientRevision: 1,
                },
              ],
              autoScore: 0,
              verdict: 'WA',
            },
          });

          expect(submit2.statusCode).toBe(200);
          const body2 = submit2.json() as { status: string; autoScore: number };
          expect(body2.status).toBe('GRADED');
          expect(body2.autoScore).toBe(10);

          const exec2 = sqlite
            .prepare(
              `SELECT status, passed_tests AS passedTests, weighted_score AS weightedScore, verdict
               FROM coding_executions WHERE attempt_id = ?`,
            )
            .get(att2) as {
            status: string;
            passedTests: number;
            weightedScore: number;
            verdict: string;
          };
          expect(exec2).toEqual({
            status: 'DONE',
            passedTests: 2,
            weightedScore: 10,
            verdict: 'AC',
          });
        },
        30_000,
      );

      it(
        '#5 Docker isolation & partial credit: no expectedStdout in container, /tmp wipe, os.killpg, 4 TLEs + 6 ACs = 60%',
        async () => {
          const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proctor-sec-docker-5-'));
          tempDirs.push(tmpDir);

          const fakeNow = 1_765_000_000_000;
          const env = loadEnv({
            NODE_ENV: 'test',
            SQLITE_DB_PATH: path.join(tmpDir, 'sec5.db'),
            EVIDENCE_DIR: path.join(tmpDir, 'evidence'),
          });

          const { db, sqlite } = openDatabase(env.SQLITE_DB_PATH);
          try {
            await seedDatabase({ db, sqlite, nowMs: fakeNow });

            // Seed a valid session + attempt for FK compliance
            sqlite
              .prepare(
                `INSERT INTO sessions (id, user_id, token_hash, ip_prefix, user_agent_hash, created_at, expires_at)
                 VALUES ('sess-sec5', 'stu-01', 'tok-sec5', '127.0.0', 'ua', ?, ?)`,
              )
              .run(fakeNow, fakeNow + 3_600_000);
            sqlite
              .prepare(
                `INSERT INTO attempts (id, exam_id, student_id, status, active_session_id, question_order_seed, consent_accepted_at, consent_version, consent_ip_hash, started_at, ends_at)
                 VALUES ('att-sec5', 'exam-cs301-mid', 'stu-01', 'IN_PROGRESS', 'sess-sec5', 'seed5', ?, 'v1', 'ip', ?, ?)`,
              )
              .run(fakeNow, fakeNow, fakeNow + 3_600_000);

            const runner = createDockerEphemeralRunner({
              db,
              sqlite,
              env,
              dockerBin: DOCKER_BIN,
              nowFn: () => fakeNow,
            });

            // 5a) Verify zero expectedStdout inside container + full sandbox isolation
            const secretExpected = 'SECRET_EXPECTED_SENTINEL_987654321';
            const probeCode = [
              'import json, os, socket, subprocess',
              'sentinel = "SECRET_" + "EXPECTED_" + "SENTINEL_" + "987654321"',
              'leaked = any(sentinel in k or sentinel in v for k, v in os.environ.items())',
              'for p in ("/runner/harness.py", "/proc/self/cmdline", "/tmp/solution.py"):',
              '    try:',
              '        if sentinel in open(p, "rb").read().decode("utf-8", "ignore"):',
              '            leaked = True',
              '    except OSError:',
              '        pass',
              'blocked = {}',
              'for name, fn in [',
              '    ("write_runner", lambda: open("/runner/evil", "w").write("x")),',
              '    ("write_solution", lambda: open("/tmp/solution.py", "w").write("x")),',
              '    ("net", lambda: socket.create_connection(("1.1.1.1", 53), timeout=1)),',
              ']:',
              '    try:',
              '        fn()',
              '        blocked[name] = False',
              '    except Exception:',
              '        blocked[name] = True',
              'try:',
              '    p = os.path.join(os.getcwd(), "x.sh")',
              '    open(p, "w").write("#!/bin/sh\\necho hi\\n")',
              '    os.chmod(p, 0o755)',
              '    subprocess.check_call([p])',
              '    blocked["noexec_tmp"] = False',
              'except Exception:',
              '    blocked["noexec_tmp"] = True',
              'if os.getuid() == 65534 and not leaked and all(blocked.values()):',
              '    print("ISOLATION_OK")',
              'else:',
              '    print(json.dumps({"uid": os.getuid(), "leaked": leaked, "blocked": blocked}))',
            ].join('\n');

            const isoSample = await runner.runSampleTests({
              attemptId: 'att-sec5',
              questionId: 'q-code-1',
              sourceCode: probeCode,
              sampleTests: [
                {
                  id: 'iso-1',
                  stdin: '',
                  expectedStdout: `${secretExpected}\n`,
                  comparisonMode: 'EXACT_TRIM',
                  timeLimitMs: 3000,
                },
              ],
            });
            expect(isoSample).toHaveLength(1);
            expect(isoSample[0]!.stdout.trim()).toBe('ISOLATION_OK');
            // Must be WA because container never saw secretExpected
            expect(isoSample[0]!.verdict).toBe('WA');

            // 5b) Verify /tmp wipe (nested chmod 000 dir + direct /tmp file + solution.py unlink attempt) + os.killpg orphan reaping
            const sabotageCode = [
              'import os, subprocess, sys, time',
              'mode = input().strip()',
              'if mode == "sabotage":',
              '    os.makedirs("locked/deep", exist_ok=True)',
              '    open("locked/deep/junk.txt", "w").write("x" * 1024)',
              '    os.chmod("locked/deep/junk.txt", 0o400)',
              '    os.chmod("locked/deep", 0o000)',
              '    os.chmod("locked", 0o000)',
              '    open("/tmp/direct_leak.txt", "w").write("leaked")',
              '    try:',
              '        os.unlink("/tmp/solution.py")',
              '        os.mkdir("/tmp/solution.py")',
              '    except OSError:',
              '        pass',
              '    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)',
              '    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])',
              '    while True:',
              '        pass',
              'else:',
              '    time.sleep(0.05)',
              '    survivors = 0',
              '    my_pid = os.getpid()',
              '    for name in os.listdir("/proc"):',
              '        if not name.isdigit() or int(name) == my_pid:',
              '            continue',
              '        try:',
              '            cmd = open(f"/proc/{name}/cmdline", "rb").read().decode("utf-8", "ignore")',
              '            if "time.sleep(30)" in cmd:',
              '                survivors += 1',
              '        except OSError:',
              '            pass',
              '    print(f"cwd={os.listdir(\'.\')}|tmp={sorted(os.listdir(\'/tmp\'))}|survivors={survivors}")',
            ].join('\n');

            const wipeGrade = await runner.gradeHiddenTests({
              attemptId: 'att-sec5',
              questionId: 'q-code-1',
              sourceCode: sabotageCode,
              maxMarks: 10,
              hiddenTests: [
                {
                  id: 'sabotage',
                  stdin: 'sabotage\n',
                  expectedStdout: 'never\n',
                  comparisonMode: 'EXACT_TRIM',
                  timeLimitMs: 600,
                  weight: 1,
                },
                {
                  id: 'verify-clean',
                  stdin: 'verify\n',
                  expectedStdout: "cwd=[]|tmp=['run_1', 'solution.py']|survivors=0\n",
                  comparisonMode: 'EXACT_TRIM',
                  timeLimitMs: 2000,
                  weight: 1,
                },
              ],
            });
            expect(wipeGrade.passedTests).toBe(1);
            expect(wipeGrade.totalTests).toBe(2);
            expect(wipeGrade.weightedScore).toBe(5);
            expect(wipeGrade.verdict).toBe('TLE');

            // 5c) Multi-TLE partial credit: 4 TLEs + 6 ACs = exact 60% (6 out of 10 marks), NEVER container ERR
            const partialCode = [
              'parts = input().split()',
              'if parts[0] == "tle":',
              '    while True:',
              '        pass',
              'print(int(parts[1]) * 2)',
            ].join('\n');

            const tenTests = Array.from({ length: 10 }, (_, idx) =>
              idx < 4
                ? {
                    id: `tle-${idx + 1}`,
                    stdin: 'tle\n',
                    expectedStdout: '0\n',
                    comparisonMode: 'EXACT_TRIM' as const,
                    timeLimitMs: 500,
                    weight: 1,
                  }
                : {
                    id: `ac-${idx + 1}`,
                    stdin: `ok ${idx + 1}\n`,
                    expectedStdout: `${(idx + 1) * 2}\n`,
                    comparisonMode: 'EXACT_TRIM' as const,
                    timeLimitMs: 2000,
                    weight: 1,
                  },
            );

            const partialGrade = await runner.gradeHiddenTests({
              attemptId: 'att-sec5',
              questionId: 'q-code-1',
              sourceCode: partialCode,
              maxMarks: 10,
              hiddenTests: tenTests,
            });

            expect(partialGrade.totalTests).toBe(10);
            expect(partialGrade.passedTests).toBe(6);
            expect(partialGrade.weightedScore).toBe(6); // Exact 60% partial credit
            expect(partialGrade.verdict).toBe('TLE'); // Never ERR!

            const partialRow = sqlite
              .prepare(
                `SELECT status, passed_tests AS passedTests, total_tests AS totalTests, weighted_score AS weightedScore, verdict
                 FROM coding_executions WHERE id = ?`,
              )
              .get(partialGrade.codingExecutionId) as {
              status: string;
              passedTests: number;
              totalTests: number;
              weightedScore: number;
              verdict: string;
            };
            expect(partialRow).toEqual({
              status: 'DONE',
              passedTests: 6,
              totalTests: 10,
              weightedScore: 6,
              verdict: 'TLE',
            });

            // 5d) Crash recovery: stranded GRADING attempt recovered via real Docker grading
            sqlite
              .prepare(
                `INSERT INTO sessions (id, user_id, token_hash, ip_prefix, user_agent_hash, created_at, expires_at)
                 VALUES ('sess-sec5-b', 'stu-02', 'tok-sec5-b', '127.0.0', 'ua', ?, ?)`,
              )
              .run(fakeNow, fakeNow + 3_600_000);
            sqlite
              .prepare(
                `INSERT INTO attempts (id, exam_id, student_id, status, active_session_id, question_order_seed, consent_accepted_at, consent_version, consent_ip_hash, started_at, ends_at, submitted_at)
                 VALUES ('att-stranded', 'exam-cs301-mid', 'stu-02', 'GRADING', 'sess-sec5-b', 'seed-str', ?, 'v1', 'ip', ?, ?, ?)`,
              )
              .run(fakeNow, fakeNow, fakeNow + 3_600_000, fakeNow + 10_000);
            sqlite
              .prepare(
                `INSERT INTO attempt_answers (id, attempt_id, question_id, response_json, client_revision, auto_score, updated_at)
                 VALUES ('ans-stranded-1', 'att-stranded', 'q-code-1', ?, 1, NULL, ?)`,
              )
              .run(
                JSON.stringify({ sourceCode: 'a, b = map(int, input().split())\nprint(a + b)\n' }),
                fakeNow + 10_000,
              );

            const recovered = await runner.recoverStrandedGradingJobs();
            expect(recovered).toBe(1);

            const recoveredAttempt = sqlite
              .prepare(`SELECT status, auto_score AS autoScore FROM attempts WHERE id = 'att-stranded'`)
              .get() as { status: string; autoScore: number };
            expect(recoveredAttempt).toEqual({ status: 'GRADED', autoScore: 10 });
          } finally {
            sqlite.close();
          }
        },
        45_000,
      );
    },
  );
}
