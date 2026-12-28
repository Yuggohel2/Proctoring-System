import { SCORING_CONFIG_V1 } from '@proctor/shared';
import { and, eq, isNotNull, lte } from 'drizzle-orm';
import type { CodeExecutionAdapter } from '../contracts/codingAndAudit.js';
import type { EvaluateAttemptSync } from '../contracts/mlAndTriage.js';
import type { AppDatabase, SqliteConnection } from '../db/index.js';
import { attempts } from '../db/schema.js';
import { submitAndGradeAttempt } from '../routes/attemptCore.js';

export interface AutoSubmitSweeperDeps {
  db: AppDatabase;
  sqlite: SqliteConnection;
  codeRunner: CodeExecutionAdapter;
  evaluateAttemptSync: EvaluateAttemptSync;
  nowFn?: () => number;
  onError?: (err: unknown, context?: { attemptId?: string }) => void;
}

export async function sweepExpiredAttemptsOnce(deps: AutoSubmitSweeperDeps): Promise<number> {
  const now = (deps.nowFn ?? (() => Date.now()))();
  const cutoff = now - SCORING_CONFIG_V1.autoSubmitGraceMs;

  const expired = deps.db
    .select({ id: attempts.id })
    .from(attempts)
    .where(
      and(
        eq(attempts.status, 'IN_PROGRESS'),
        isNotNull(attempts.endsAt),
        lte(attempts.endsAt, cutoff),
      ),
    )
    .all();

  let submittedCount = 0;
  for (const row of expired) {
    try {
      const res = await submitAndGradeAttempt(deps, { attemptId: row.id });
      if (res.ok) submittedCount++;
    } catch (err) {
      // Isolate per-attempt errors so one failure does not stall other expired attempts
      deps.onError?.(err, { attemptId: row.id });
    }
  }
  return submittedCount;
}

/**
 * Owned by Yug — M1: 15-second auto-submit sweeper for expired IN_PROGRESS attempts.
 * Returns a no-op handle when called without deps (e.g. legacy call from index.ts).
 */
export function startAutoSubmitSweeper(
  intervalMs = 15_000,
  deps?: AutoSubmitSweeperDeps,
): { stop: () => void } {
  if (!deps) {
    return { stop() {} };
  }

  let running = false;
  const timer = setInterval(() => {
    if (running) return;
    running = true;
    void sweepExpiredAttemptsOnce(deps)
      .catch((err) => {
        deps.onError?.(err);
      })
      .finally(() => {
        running = false;
      });
  }, intervalMs);

  timer.unref();

  return {
    stop() {
      clearInterval(timer);
    },
  };
}
