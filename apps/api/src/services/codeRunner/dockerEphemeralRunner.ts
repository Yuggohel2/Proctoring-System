import { execFile, type ExecFileException } from 'node:child_process';
import crypto from 'node:crypto';
import {
  SCORING_CONFIG_V1,
  TestCaseSchema,
  type ComparisonMode,
  type Verdict,
} from '@proctor/shared';
import { asc, eq, inArray } from 'drizzle-orm';
import { z } from 'zod';
import type {
  CodeExecutionAdapter,
  HiddenGradeResult,
  SampleTestResult,
} from '../../contracts/codingAndAudit.js';
import type { EvaluateAttemptSync } from '../../contracts/mlAndTriage.js';
import type { AppDatabase, SqliteConnection } from '../../db/index.js';
import { attemptAnswers, attempts, codingExecutions, questions } from '../../db/schema.js';
import type { AppEnv } from '../../env.js';
import { createTriageEvaluator } from '../triageEvaluator.js';

export const DEFAULT_GRADER_IMAGE = 'proctor-py-grader:1.0';
const MAX_HARNESS_INPUTS = 50;
const MAX_HARNESS_PAYLOAD_BYTES = 2 * 1024 * 1024;
const MIN_TEST_TIME_LIMIT_MS = 50;
const MAX_TEST_TIME_LIMIT_MS = 10_000;
const MAX_EXEC_BUFFER_BYTES = 16 * 1024 * 1024;
const STRICT_FLOAT_REGEX = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/;

export interface HarnessInputItem {
  id: string;
  stdin: string;
  timeLimitMs: number;
}

export interface HarnessPayload {
  sourceCode: string;
  inputs: HarnessInputItem[];
}

export interface RawHarnessResultItem {
  id: string;
  stdout: string;
  stderr: string;
  exitCode: number;
  timedOut: boolean;
  runtimeMs: number;
}

export interface RawHarnessResponse {
  results: RawHarnessResultItem[];
}

export type ContainerExecutionOutcome =
  | {
      kind: 'OK';
      response: RawHarnessResponse;
      dockerStderr: string;
      wallMs: number;
    }
  | {
      kind: 'CONTAINER_TLE' | 'CONTAINER_MLE';
      stderr: string;
      wallMs: number;
    };

export type ExecContainerFn = (params: {
  payload: HarnessPayload;
  cpuLimitSec: number;
  hostTimeoutMs: number;
  containerName: string;
  args: string[];
}) => Promise<ContainerExecutionOutcome>;

export interface DockerEphemeralRunnerOptions {
  db?: AppDatabase;
  sqlite?: SqliteConnection;
  env?: Pick<AppEnv, 'MAX_CONCURRENT_GRADERS'>;
  maxConcurrentJobs?: number;
  imageTag?: string;
  dockerBin?: string;
  evaluateAttemptSync?: EvaluateAttemptSync;
  nowFn?: () => number;
  /** Optional low-level executor override for unit tests inside services/codeRunner/ only. */
  execContainerFn?: ExecContainerFn;
}

/**
 * Race-free bounded concurrency semaphore.
 * Transfers permits directly to queued waiters so active count never exceeds maxConcurrent.
 */
export class AsyncSemaphore {
  private active = 0;
  private readonly queue: Array<() => void> = [];

  constructor(private readonly maxConcurrent: number) {
    if (!Number.isInteger(maxConcurrent) || maxConcurrent < 1) {
      throw new Error(`AsyncSemaphore maxConcurrent must be >= 1, got ${maxConcurrent}`);
    }
  }

  async run<T>(task: () => Promise<T>): Promise<T> {
    if (this.active < this.maxConcurrent) {
      this.active++;
    } else {
      await new Promise<void>((resolve) => this.queue.push(resolve));
    }

    try {
      return await task();
    } finally {
      const next = this.queue.shift();
      if (next) {
        // Transfer permit directly to the next queued waiter without decrementing active.
        next();
      } else {
        this.active--;
      }
    }
  }

  getActiveCount(): number {
    return this.active;
  }
}

export function truncateUtf8Bytes(input: string, maxBytes: number): string {
  if (maxBytes <= 0 || input.length === 0) return '';
  const buf = Buffer.from(input, 'utf8');
  if (buf.length <= maxBytes) return input;
  // Walk back from UTF-8 continuation bytes (10xxxxxx) so we never split a multi-byte char.
  let end = maxBytes;
  while (end > 0 && (buf[end]! & 0xc0) === 0x80) {
    end--;
  }
  return buf.subarray(0, end).toString('utf8');
}

function normalizeLineEndings(value: string): string {
  return value.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

function normalizeTrimmedLines(value: string): string[] {
  const lines = normalizeLineEndings(value)
    .split('\n')
    .map((line) => line.trim());
  while (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

/**
 * Trusted host-side output comparator supporting EXACT_TRIM, LINE_TRIM, and FLOAT_EPS_1E6.
 */
export function compareOutputs(
  actualStdout: string,
  expectedStdout: string,
  mode: ComparisonMode,
): boolean {
  if (mode === 'EXACT_TRIM') {
    return normalizeLineEndings(actualStdout).trim() === normalizeLineEndings(expectedStdout).trim();
  }

  if (mode === 'LINE_TRIM') {
    const actualLines = normalizeTrimmedLines(actualStdout);
    const expectedLines = normalizeTrimmedLines(expectedStdout);
    if (actualLines.length !== expectedLines.length) return false;
    for (let i = 0; i < actualLines.length; i++) {
      if (actualLines[i] !== expectedLines[i]) return false;
    }
    return true;
  }

  // FLOAT_EPS_1E6: whitespace-tokenized comparison with combined abs/rel 1e-6 tolerance on floats
  const actualTrimmed = normalizeLineEndings(actualStdout).trim();
  const expectedTrimmed = normalizeLineEndings(expectedStdout).trim();
  const actualTokens = actualTrimmed.length === 0 ? [] : actualTrimmed.split(/\s+/);
  const expectedTokens = expectedTrimmed.length === 0 ? [] : expectedTrimmed.split(/\s+/);

  if (actualTokens.length !== expectedTokens.length) return false;
  for (let i = 0; i < actualTokens.length; i++) {
    const a = actualTokens[i]!;
    const b = expectedTokens[i]!;
    if (STRICT_FLOAT_REGEX.test(a) && STRICT_FLOAT_REGEX.test(b)) {
      const na = Number(a);
      const nb = Number(b);
      if (!Number.isFinite(na) || !Number.isFinite(nb)) return false;
      const tolerance = 1e-6 * Math.max(1, Math.abs(nb));
      if (Math.abs(na - nb) > tolerance) return false;
    } else if (a !== b) {
      return false;
    }
  }
  return true;
}

export function clampTestTimeLimitMs(timeLimitMs: number): number {
  if (!Number.isFinite(timeLimitMs)) return SCORING_CONFIG_V1.hiddenRunTimeoutMs;
  return Math.max(MIN_TEST_TIME_LIMIT_MS, Math.min(Math.round(timeLimitMs), MAX_TEST_TIME_LIMIT_MS));
}

/**
 * Dynamic CPU ulimit formula from Section 5.1:
 *   cpuLimitSec = Math.ceil(sum(timeLimitMs) / 1000) + 5
 */
export function computeCpuLimitSec(inputs: ReadonlyArray<{ timeLimitMs: number }>): number {
  const totalMs = inputs.reduce((sum, tc) => sum + clampTestTimeLimitMs(tc.timeLimitMs), 0);
  return Math.ceil(totalMs / 1000) + 5;
}

/**
 * Builds the locked non-privileged Docker argument list (zero host -v bind mounts).
 */
export function buildDockerRunArgs(params: {
  containerName: string;
  cpuLimitSec: number;
  imageTag?: string;
}): string[] {
  const imageTag = params.imageTag ?? DEFAULT_GRADER_IMAGE;
  return [
    'run',
    '--rm',
    '-i',
    '--name',
    params.containerName,
    '--network',
    'none',
    '--read-only',
    '--tmpfs',
    '/tmp:rw,noexec,nosuid,size=16m',
    '--memory',
    '128m',
    '--memory-swap',
    '128m',
    '--cpus',
    '0.5',
    '--pids-limit',
    '32',
    '--cap-drop=ALL',
    '--security-opt',
    'no-new-privileges:true',
    '--user',
    '65534:65534',
    '--ulimit',
    `cpu=${params.cpuLimitSec}:${params.cpuLimitSec}`,
    '--ulimit',
    'fsize=1048576:1048576',
    imageTag,
    'python3',
    '-I',
    '/runner/harness.py',
  ];
}

/**
 * Strictly constructs the container stdin payload containing ONLY { sourceCode, inputs }.
 * expectedStdout, comparisonMode, and test weights NEVER enter the container.
 */
export function sanitizeHarnessPayload(
  sourceCode: string,
  tests: ReadonlyArray<{ id: string; stdin: string; timeLimitMs: number }>,
): HarnessPayload {
  if (Buffer.byteLength(sourceCode, 'utf8') > SCORING_CONFIG_V1.maxSourceCodeBytes) {
    throw new Error(`Source code exceeds ${SCORING_CONFIG_V1.maxSourceCodeBytes} UTF-8 bytes`);
  }
  if (tests.length > MAX_HARNESS_INPUTS) {
    throw new Error(`Test batch exceeds maximum of ${MAX_HARNESS_INPUTS} test cases`);
  }
  const payload: HarnessPayload = {
    sourceCode,
    inputs: tests.map((tc) => ({
      id: tc.id,
      stdin: tc.stdin,
      timeLimitMs: clampTestTimeLimitMs(tc.timeLimitMs),
    })),
  };
  if (Buffer.byteLength(JSON.stringify(payload), 'utf8') > MAX_HARNESS_PAYLOAD_BYTES) {
    throw new Error(`Harness payload exceeds ${MAX_HARNESS_PAYLOAD_BYTES} UTF-8 bytes`);
  }
  return payload;
}

export function evaluateSingleTestResult(
  raw: RawHarnessResultItem | undefined,
  expectedStdout: string,
  comparisonMode: ComparisonMode,
): {
  verdict: Verdict;
  passed: boolean;
  stdout: string;
  stderr: string;
  runtimeMs: number;
} {
  if (!raw) {
    return {
      verdict: 'ERR',
      passed: false,
      stdout: '',
      stderr: 'Missing harness result for test case',
      runtimeMs: 0,
    };
  }

  const stdout = truncateUtf8Bytes(raw.stdout ?? '', SCORING_CONFIG_V1.maxStdoutBytes);
  const stderr = truncateUtf8Bytes(raw.stderr ?? '', SCORING_CONFIG_V1.maxStdoutBytes);
  const runtimeMs = Math.max(0, Math.round(Number.isFinite(raw.runtimeMs) ? raw.runtimeMs : 0));

  if (raw.timedOut) {
    return { verdict: 'TLE', passed: false, stdout, stderr, runtimeMs };
  }
  if (raw.exitCode === 137 || raw.exitCode === -9) {
    return { verdict: 'MLE', passed: false, stdout, stderr, runtimeMs };
  }
  if (raw.exitCode !== 0) {
    const verdict: Verdict = /\bMemoryError\b/i.test(stderr) ? 'MLE' : 'RE';
    return { verdict, passed: false, stdout, stderr, runtimeMs };
  }

  const passed = compareOutputs(stdout, expectedStdout, comparisonMode);
  return {
    verdict: passed ? 'AC' : 'WA',
    passed,
    stdout,
    stderr,
    runtimeMs,
  };
}

function summarizeVerdict(verdicts: readonly Verdict[]): Verdict {
  if (verdicts.length === 0) return 'ERR';
  if (verdicts.every((v) => v === 'AC')) return 'AC';
  if (verdicts.includes('ERR')) return 'ERR';
  if (verdicts.includes('TLE')) return 'TLE';
  if (verdicts.includes('MLE')) return 'MLE';
  if (verdicts.includes('RE')) return 'RE';
  return 'WA';
}

export function computeWeightedPartialScore(
  tests: ReadonlyArray<{ weight: number }>,
  passedFlags: readonly boolean[],
  maxMarks: number,
): number {
  const totalWeight = tests.reduce((sum, tc) => sum + (tc.weight > 0 ? tc.weight : 0), 0);
  if (totalWeight <= 0 || maxMarks <= 0) return 0;
  let passedWeight = 0;
  for (let i = 0; i < tests.length; i++) {
    if (passedFlags[i] && tests[i]!.weight > 0) {
      passedWeight += tests[i]!.weight;
    }
  }
  const rawScore = (passedWeight / totalWeight) * maxMarks;
  return Math.round(rawScore * 10_000) / 10_000;
}

const RawHarnessResponseSchema = z.object({
  results: z.array(
    z.object({
      id: z.string(),
      stdout: z.string(),
      stderr: z.string(),
      exitCode: z.number().int(),
      timedOut: z.boolean(),
      runtimeMs: z.number(),
    }),
  ),
});

function killContainerBestEffort(dockerBin: string, containerName: string): Promise<void> {
  return new Promise((resolve) => {
    execFile(dockerBin, ['kill', containerName], { timeout: 5_000 }, () => {
      resolve();
    });
  });
}

function isDockerInfrastructureError(
  err: ExecFileException,
  exitCode: number | null,
  stderr: string,
): boolean {
  if (err.code === 'ENOENT' || err.code === 'EACCES') return true;
  if (exitCode === 125 || exitCode === 126 || exitCode === 127) return true;
  return /cannot connect to the docker daemon|is the docker daemon running|unable to find image|no such image|pull access denied|dockerdesktop|pipe\/docker_engine/i.test(
    `${err.message}\n${stderr}`,
  );
}

function createDefaultExecContainer(dockerBin: string): ExecContainerFn {
  return ({ payload, cpuLimitSec, hostTimeoutMs, containerName, args }) => {
    const start = Date.now();
    return new Promise((resolve, reject) => {
      const child = execFile(
        dockerBin,
        args,
        {
          timeout: hostTimeoutMs,
          killSignal: 'SIGKILL',
          maxBuffer: MAX_EXEC_BUFFER_BYTES,
        },
        (error, stdout, stderr) => {
          const wallMs = Date.now() - start;
          if (error) {
            const exitCode = typeof error.code === 'number' ? error.code : null;
            void killContainerBestEffort(dockerBin, containerName).finally(() => {
              if (isDockerInfrastructureError(error, exitCode, stderr)) {
                reject(
                  new Error(
                    `Docker grader infrastructure failure (wallMs=${wallMs}): ${error.message}${stderr ? `\n${stderr}` : ''}`,
                  ),
                );
                return;
              }
              if (error.killed || error.signal === 'SIGKILL' || exitCode === 152) {
                resolve({
                  kind: 'CONTAINER_TLE',
                  stderr: stderr || 'Execution exceeded container CPU or wall-clock limit',
                  wallMs,
                });
                return;
              }
              if (exitCode === 137) {
                const isCpuUlimitKill = wallMs >= cpuLimitSec * 1000 * 0.8;
                resolve({
                  kind: isCpuUlimitKill ? 'CONTAINER_TLE' : 'CONTAINER_MLE',
                  stderr:
                    stderr ||
                    (isCpuUlimitKill
                      ? 'Container killed after hitting CPU ulimit (exit 137)'
                      : 'Container killed by OOM/SIGKILL (exit 137)'),
                  wallMs,
                });
                return;
              }
              reject(
                new Error(
                  `Docker grader failed (wallMs=${wallMs}, code=${String(error.code)}): ${error.message}${stderr ? `\nstderr=${stderr}` : ''}`,
                ),
              );
            });
            return;
          }

          try {
            const json = JSON.parse(stdout) as unknown;
            const parsed = RawHarnessResponseSchema.safeParse(json);
            if (!parsed.success) {
              reject(
                new Error(
                  `Invalid harness JSON schema: ${parsed.error.message}${stderr ? `\nstderr=${stderr}` : ''}`,
                ),
              );
              return;
            }
            resolve({
              kind: 'OK',
              response: parsed.data,
              dockerStderr: stderr,
              wallMs,
            });
          } catch (parseErr) {
            reject(
              new Error(
                `Failed to parse harness JSON output: ${String(parseErr)}${stderr ? `\nstderr=${stderr}` : ''}`,
              ),
            );
          }
        },
      );

      if (!child.stdin) {
        void killContainerBestEffort(dockerBin, containerName).finally(() => {
          reject(new Error('Failed to open stdin pipe to docker run'));
        });
        return;
      }

      child.stdin.on('error', () => {
        // Completion callback handles child failure cleanly.
      });
      child.stdin.end(JSON.stringify(payload));
    });
  };
}

function safeJsonParse(raw: string | null | undefined): unknown {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/**
 * Hardened server-authoritative Docker code runner implementing frozen Seam 1 (`CodeExecutionAdapter`).
 * - Bounded concurrency semaphore (`MAX_CONCURRENT_GRADERS = 2`).
 * - Invokes `execFile('docker', args)` (never `exec()`) with zero host `-v` mounts.
 * - Never sends `expectedStdout` or test weights into the container.
 * - Evaluates outputs and weighted partial credit strictly on the trusted host.
 * - Persists `coding_executions` rows and recovers stranded `GRADING` attempts on startup.
 */
export class DockerEphemeralRunner implements CodeExecutionAdapter {
  private readonly db?: AppDatabase;
  private readonly sqlite?: SqliteConnection;
  private readonly semaphore: AsyncSemaphore;
  private readonly imageTag: string;
  private readonly dockerBin: string;
  private readonly nowFn: () => number;
  private readonly evaluateAttemptSync?: EvaluateAttemptSync;
  private readonly execContainer: ExecContainerFn;

  constructor(options: DockerEphemeralRunnerOptions = {}) {
    this.db = options.db;
    this.sqlite = options.sqlite;
    const configuredMax =
      options.maxConcurrentJobs ??
      options.env?.MAX_CONCURRENT_GRADERS ??
      Number(process.env.MAX_CONCURRENT_GRADERS ?? 2);
    const maxConcurrent = Number.isInteger(configuredMax) && configuredMax >= 1 ? configuredMax : 2;
    this.semaphore = new AsyncSemaphore(maxConcurrent);
    this.imageTag = options.imageTag ?? DEFAULT_GRADER_IMAGE;
    this.dockerBin = options.dockerBin ?? process.env.DOCKER_BIN ?? 'docker';
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.evaluateAttemptSync =
      options.evaluateAttemptSync ?? (options.db ? createTriageEvaluator({ db: options.db }) : undefined);
    this.execContainer = options.execContainerFn ?? createDefaultExecContainer(this.dockerBin);
  }

  private insertQueuedExecution(params: {
    id: string;
    attemptId: string;
    questionId: string;
    kind: 'SAMPLE' | 'HIDDEN';
    sourceCode: string;
    totalTests: number;
  }): void {
    if (!this.db) return;
    this.db
      .insert(codingExecutions)
      .values({
        id: params.id,
        attemptId: params.attemptId,
        questionId: params.questionId,
        kind: params.kind,
        sourceCode: params.sourceCode,
        language: 'python',
        status: 'QUEUED',
        passedTests: 0,
        totalTests: params.totalTests,
        weightedScore: 0,
        verdict: 'ERR',
        runtimeMs: 0,
        stderrTruncated: '',
        executedAt: this.nowFn(),
      })
      .run();
  }

  private markExecutionRunning(executionId: string): void {
    if (!this.db) return;
    this.db
      .update(codingExecutions)
      .set({ status: 'RUNNING', executedAt: this.nowFn() })
      .where(eq(codingExecutions.id, executionId))
      .run();
  }

  private finalizeExecutionRow(params: {
    executionId: string;
    status: 'DONE' | 'ERROR';
    passedTests: number;
    totalTests: number;
    weightedScore: number;
    verdict: Verdict;
    runtimeMs: number;
    stderrTruncated: string;
  }): void {
    if (!this.db) return;
    this.db
      .update(codingExecutions)
      .set({
        status: params.status,
        passedTests: params.passedTests,
        totalTests: params.totalTests,
        weightedScore: params.weightedScore,
        verdict: params.verdict,
        runtimeMs: params.runtimeMs,
        stderrTruncated: truncateUtf8Bytes(
          params.stderrTruncated,
          SCORING_CONFIG_V1.maxStderrStoredBytes,
        ),
        executedAt: this.nowFn(),
      })
      .where(eq(codingExecutions.id, params.executionId))
      .run();
  }

  private async runHarnessBatch(payload: HarnessPayload): Promise<ContainerExecutionOutcome> {
    const cpuLimitSec = computeCpuLimitSec(payload.inputs);
    const hostTimeoutMs = (cpuLimitSec + 10) * 1000;
    const containerName = `proctor-grader-${crypto.randomUUID().slice(0, 12)}`;
    const args = buildDockerRunArgs({
      containerName,
      cpuLimitSec,
      imageTag: this.imageTag,
    });
    return this.execContainer({
      payload,
      cpuLimitSec,
      hostTimeoutMs,
      containerName,
      args,
    });
  }

  async runSampleTests(params: {
    attemptId: string;
    questionId: string;
    sourceCode: string;
    sampleTests: Array<{
      id: string;
      stdin: string;
      expectedStdout: string;
      comparisonMode: ComparisonMode;
      timeLimitMs: number;
    }>;
  }): Promise<SampleTestResult[]> {
    const { attemptId, questionId, sourceCode, sampleTests } = params;
    if (sampleTests.length === 0) return [];

    const executionId = crypto.randomUUID();

    let payload: HarnessPayload;
    try {
      payload = sanitizeHarnessPayload(sourceCode, sampleTests);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.insertQueuedExecution({
        id: executionId,
        attemptId,
        questionId,
        kind: 'SAMPLE',
        sourceCode: truncateUtf8Bytes(sourceCode, SCORING_CONFIG_V1.maxSourceCodeBytes),
        totalTests: sampleTests.length,
      });
      this.finalizeExecutionRow({
        executionId,
        status: 'ERROR',
        passedTests: 0,
        totalTests: sampleTests.length,
        weightedScore: 0,
        verdict: 'ERR',
        runtimeMs: 0,
        stderrTruncated: message,
      });
      return sampleTests.map((tc) => ({
        id: tc.id,
        stdout: '',
        stderr: message,
        verdict: 'ERR',
        runtimeMs: 0,
      }));
    }

    this.insertQueuedExecution({
      id: executionId,
      attemptId,
      questionId,
      kind: 'SAMPLE',
      sourceCode,
      totalTests: sampleTests.length,
    });

    return this.semaphore.run(async () => {
      this.markExecutionRunning(executionId);
      try {
        const outcome = await this.runHarnessBatch(payload);

        if (outcome.kind !== 'OK') {
          const verdict: Verdict = outcome.kind === 'CONTAINER_TLE' ? 'TLE' : 'MLE';
          const stderr = truncateUtf8Bytes(outcome.stderr, SCORING_CONFIG_V1.maxStdoutBytes);
          this.finalizeExecutionRow({
            executionId,
            status: 'DONE',
            passedTests: 0,
            totalTests: sampleTests.length,
            weightedScore: 0,
            verdict,
            runtimeMs: outcome.wallMs,
            stderrTruncated: stderr,
          });
          return sampleTests.map((tc) => ({
            id: tc.id,
            stdout: '',
            stderr,
            verdict,
            runtimeMs: outcome.wallMs,
          }));
        }

        const results: SampleTestResult[] = [];
        let passedTests = 0;
        let totalRuntimeMs = 0;
        const stderrSnippets: string[] = [];

        for (let i = 0; i < sampleTests.length; i++) {
          const tc = sampleTests[i]!;
          const rawItem = outcome.response.results[i];
          const matched = rawItem && rawItem.id === tc.id ? rawItem : undefined;
          const evaluated = evaluateSingleTestResult(matched, tc.expectedStdout, tc.comparisonMode);
          if (evaluated.passed) passedTests++;
          totalRuntimeMs += evaluated.runtimeMs;
          if (evaluated.stderr.trim().length > 0) {
            stderrSnippets.push(`[${tc.id}] ${evaluated.stderr.trim()}`);
          }
          results.push({
            id: tc.id,
            stdout: evaluated.stdout,
            stderr: evaluated.stderr,
            verdict: evaluated.verdict,
            runtimeMs: evaluated.runtimeMs,
          });
        }

        this.finalizeExecutionRow({
          executionId,
          status: 'DONE',
          passedTests,
          totalTests: sampleTests.length,
          weightedScore: 0,
          verdict: summarizeVerdict(results.map((r) => r.verdict)),
          runtimeMs: totalRuntimeMs,
          stderrTruncated: stderrSnippets.join('\n'),
        });

        return results;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        this.finalizeExecutionRow({
          executionId,
          status: 'ERROR',
          passedTests: 0,
          totalTests: sampleTests.length,
          weightedScore: 0,
          verdict: 'ERR',
          runtimeMs: 0,
          stderrTruncated: message,
        });
        throw err;
      }
    });
  }

  async gradeHiddenTests(params: {
    attemptId: string;
    questionId: string;
    sourceCode: string;
    maxMarks: number;
    hiddenTests: Array<{
      id: string;
      stdin: string;
      expectedStdout: string;
      comparisonMode: ComparisonMode;
      timeLimitMs: number;
      weight: number;
    }>;
  }): Promise<HiddenGradeResult> {
    const { attemptId, questionId, sourceCode, maxMarks, hiddenTests } = params;
    const executionId = crypto.randomUUID();

    if (hiddenTests.length === 0) {
      this.insertQueuedExecution({
        id: executionId,
        attemptId,
        questionId,
        kind: 'HIDDEN',
        sourceCode: truncateUtf8Bytes(sourceCode, SCORING_CONFIG_V1.maxSourceCodeBytes),
        totalTests: 0,
      });
      this.finalizeExecutionRow({
        executionId,
        status: 'DONE',
        passedTests: 0,
        totalTests: 0,
        weightedScore: 0,
        verdict: 'ERR',
        runtimeMs: 0,
        stderrTruncated: 'No hidden tests configured',
      });
      return {
        codingExecutionId: executionId,
        passedTests: 0,
        totalTests: 0,
        weightedScore: 0,
        verdict: 'ERR',
        runtimeMs: 0,
        stderrTruncated: 'No hidden tests configured',
      };
    }

    let payload: HarnessPayload;
    try {
      payload = sanitizeHarnessPayload(sourceCode, hiddenTests);
    } catch (err) {
      const message = truncateUtf8Bytes(
        err instanceof Error ? err.message : String(err),
        SCORING_CONFIG_V1.maxStderrStoredBytes,
      );
      this.insertQueuedExecution({
        id: executionId,
        attemptId,
        questionId,
        kind: 'HIDDEN',
        sourceCode: truncateUtf8Bytes(sourceCode, SCORING_CONFIG_V1.maxSourceCodeBytes),
        totalTests: hiddenTests.length,
      });
      this.finalizeExecutionRow({
        executionId,
        status: 'ERROR',
        passedTests: 0,
        totalTests: hiddenTests.length,
        weightedScore: 0,
        verdict: 'ERR',
        runtimeMs: 0,
        stderrTruncated: message,
      });
      if (Buffer.byteLength(sourceCode, 'utf8') > SCORING_CONFIG_V1.maxSourceCodeBytes) {
        return {
          codingExecutionId: executionId,
          passedTests: 0,
          totalTests: hiddenTests.length,
          weightedScore: 0,
          verdict: 'ERR',
          runtimeMs: 0,
          stderrTruncated: message,
        };
      }
      throw err;
    }

    this.insertQueuedExecution({
      id: executionId,
      attemptId,
      questionId,
      kind: 'HIDDEN',
      sourceCode,
      totalTests: hiddenTests.length,
    });

    return this.semaphore.run(async () => {
      this.markExecutionRunning(executionId);
      try {
        const outcome = await this.runHarnessBatch(payload);

        if (outcome.kind !== 'OK') {
          const verdict: Verdict = outcome.kind === 'CONTAINER_TLE' ? 'TLE' : 'MLE';
          const stderrTruncated = truncateUtf8Bytes(
            outcome.stderr,
            SCORING_CONFIG_V1.maxStderrStoredBytes,
          );
          this.finalizeExecutionRow({
            executionId,
            status: 'DONE',
            passedTests: 0,
            totalTests: hiddenTests.length,
            weightedScore: 0,
            verdict,
            runtimeMs: outcome.wallMs,
            stderrTruncated,
          });
          return {
            codingExecutionId: executionId,
            passedTests: 0,
            totalTests: hiddenTests.length,
            weightedScore: 0,
            verdict,
            runtimeMs: outcome.wallMs,
            stderrTruncated,
          };
        }

        const passedFlags: boolean[] = [];
        const verdicts: Verdict[] = [];
        let passedTests = 0;
        let totalRuntimeMs = 0;
        const stderrSnippets: string[] = [];

        for (let i = 0; i < hiddenTests.length; i++) {
          const tc = hiddenTests[i]!;
          const rawItem = outcome.response.results[i];
          const matched = rawItem && rawItem.id === tc.id ? rawItem : undefined;
          const evaluated = evaluateSingleTestResult(matched, tc.expectedStdout, tc.comparisonMode);
          passedFlags.push(evaluated.passed);
          verdicts.push(evaluated.verdict);
          if (evaluated.passed) passedTests++;
          totalRuntimeMs += evaluated.runtimeMs;
          if (evaluated.stderr.trim().length > 0) {
            stderrSnippets.push(`[${tc.id}] ${evaluated.stderr.trim()}`);
          }
        }

        const weightedScore = computeWeightedPartialScore(hiddenTests, passedFlags, maxMarks);
        const verdict = summarizeVerdict(verdicts);
        const stderrTruncated = truncateUtf8Bytes(
          stderrSnippets.join('\n'),
          SCORING_CONFIG_V1.maxStderrStoredBytes,
        );

        this.finalizeExecutionRow({
          executionId,
          status: 'DONE',
          passedTests,
          totalTests: hiddenTests.length,
          weightedScore,
          verdict,
          runtimeMs: totalRuntimeMs,
          stderrTruncated,
        });

        return {
          codingExecutionId: executionId,
          passedTests,
          totalTests: hiddenTests.length,
          weightedScore,
          verdict,
          runtimeMs: totalRuntimeMs,
          stderrTruncated,
        };
      } catch (err) {
        const message = truncateUtf8Bytes(
          err instanceof Error ? err.message : String(err),
          SCORING_CONFIG_V1.maxStderrStoredBytes,
        );
        this.finalizeExecutionRow({
          executionId,
          status: 'ERROR',
          passedTests: 0,
          totalTests: hiddenTests.length,
          weightedScore: 0,
          verdict: 'ERR',
          runtimeMs: 0,
          stderrTruncated: message,
        });
        throw err;
      }
    });
  }

  /**
   * Startup crash recovery (Section 5.1):
   * - Marks any orphaned `coding_executions` rows in QUEUED/RUNNING as ERROR.
   * - Queries `attempts WHERE status = 'GRADING'` and re-runs deterministic + Docker hidden
   *   grading so a server crash/restart never permanently strands a student.
   */
  async recoverStrandedGradingJobs(): Promise<number> {
    if (!this.db || !this.sqlite) return 0;

    const db = this.db;
    const sqlite = this.sqlite;
    const evaluateAttempt = this.evaluateAttemptSync ?? createTriageEvaluator({ db });

    // 1) Close out orphaned QUEUED / RUNNING execution rows left from before crash
    if (this.semaphore.getActiveCount() === 0) {
      db.update(codingExecutions)
        .set({
          status: 'ERROR',
          verdict: 'ERR',
          stderrTruncated: 'Recovered after server restart before grading completed',
          executedAt: this.nowFn(),
        })
        .where(inArray(codingExecutions.status, ['QUEUED', 'RUNNING']))
        .run();
    }

    // 2) Re-grade every stranded attempt stuck in GRADING
    const stranded = db
      .select({ id: attempts.id, examId: attempts.examId })
      .from(attempts)
      .where(eq(attempts.status, 'GRADING'))
      .all();

    let recoveredCount = 0;

    for (const att of stranded) {
      try {
        const examQuestions = db
          .select()
          .from(questions)
          .where(eq(questions.examId, att.examId))
          .orderBy(asc(questions.orderIdx))
          .all();

        const savedAnswers = db
          .select()
          .from(attemptAnswers)
          .where(eq(attemptAnswers.attemptId, att.id))
          .all();
        const answerByQid = new Map(savedAnswers.map((a) => [a.questionId, a]));

        const perAnswerScores: Array<{ answerId: string; score: number }> = [];
        let totalAutoScore = 0;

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
              const res = await this.gradeHiddenTests({
                attemptId: att.id,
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

        const triage = evaluateAttempt(att.id);
        let transitioned = false;

        sqlite
          .transaction(() => {
            const cas = sqlite
              .prepare(
                `UPDATE attempts
                 SET status = 'GRADED',
                     auto_score = ?,
                     triage_bucket = ?,
                     risk_summary_json = ?,
                     rule_version = ?
                 WHERE id = ? AND status = 'GRADING'`,
              )
              .run(
                totalAutoScore,
                triage.triageBucket,
                JSON.stringify(triage.riskSummary),
                triage.ruleVersion,
                att.id,
              );

            if (cas.changes !== 1) return;
            transitioned = true;

            for (const item of perAnswerScores) {
              db.update(attemptAnswers)
                .set({ autoScore: item.score })
                .where(eq(attemptAnswers.id, item.answerId))
                .run();
            }
          })
          .immediate();

        if (transitioned) {
          recoveredCount++;
        }
      } catch {
        // Roll back to IN_PROGRESS so autoSubmitSweeper or student retry can recover once Docker returns.
        sqlite
          .transaction(() => {
            sqlite
              .prepare(
                `UPDATE attempts
                 SET status = 'IN_PROGRESS', submitted_at = NULL
                 WHERE id = ? AND status = 'GRADING'`,
              )
              .run(att.id);
          })
          .immediate();
      }
    }

    return recoveredCount;
  }
}

export function createDockerEphemeralRunner(
  options: DockerEphemeralRunnerOptions = {},
): DockerEphemeralRunner {
  return new DockerEphemeralRunner(options);
}
