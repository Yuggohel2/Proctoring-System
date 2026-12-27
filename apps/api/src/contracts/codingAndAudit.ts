import crypto from 'node:crypto';
import type { ComparisonMode, Verdict } from '@proctor/shared';

/**
 * FROZEN SEAM 1 (Yug <-> Nisharg [DockerEphemeralRunner] & Mitansh [auditChain]).
 * Do NOT modify on feature branches without a Lead PR approved by Yug.
 */

export interface SampleTestResult {
  id: string;
  stdout: string;
  stderr: string;
  verdict: Verdict;
  runtimeMs: number;
}

export interface HiddenGradeResult {
  codingExecutionId: string;
  passedTests: number;
  totalTests: number;
  weightedScore: number;
  verdict: Verdict;
  runtimeMs: number;
  stderrTruncated: string;
}

export interface CodeExecutionAdapter {
  runSampleTests(params: {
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
  }): Promise<SampleTestResult[]>;

  gradeHiddenTests(params: {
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
  }): Promise<HiddenGradeResult>;

  recoverStrandedGradingJobs(): Promise<number>;
}

export interface AuditActionInput {
  attemptId: string;
  actorId: string;
  actionType: string;
  note?: string;
  marksBefore?: number | null;
  marksAfter?: number | null;
  evidenceSha256List?: string[];
}

/** Must execute synchronously inside db.transaction(...).immediate() using canonicalJson. */
export type AppendAuditActionSync = (input: AuditActionInput) => { id: string; entryHash: string };

/**
 * Local-dev ONLY stub implementations for independent pre-M1 work.
 * NEVER import or use these inside tests/security/** or tests/integration/**.
 */
export function createDevCodingAndAuditStubs(): {
  codeRunner: CodeExecutionAdapter;
  appendAuditActionSync: AppendAuditActionSync;
} {
  return {
    codeRunner: {
      async runSampleTests({ sampleTests }) {
        return sampleTests.map((t) => ({
          id: t.id,
          stdout: '',
          stderr: '[dev-stub] DockerEphemeralRunner not wired yet (Nisharg M1 #24).',
          verdict: 'ERR',
          runtimeMs: 0,
        }));
      },
      async gradeHiddenTests({ hiddenTests }) {
        return {
          codingExecutionId: crypto.randomUUID(),
          passedTests: 0,
          totalTests: hiddenTests.length,
          weightedScore: 0,
          verdict: 'ERR',
          runtimeMs: 0,
          stderrTruncated: '[dev-stub] DockerEphemeralRunner not wired yet (Nisharg M1 #24).',
        };
      },
      async recoverStrandedGradingJobs() {
        return 0;
      },
    },
    appendAuditActionSync() {
      return {
        id: crypto.randomUUID(),
        entryHash: crypto.createHash('sha256').update('dev-stub-audit').digest('hex'),
      };
    },
  };
}
