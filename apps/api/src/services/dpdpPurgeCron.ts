import type { EvidenceStorageService } from '../contracts/mlAndTriage.js';

export interface DpdpPurgeSummary {
  purgedAssets: number;
  purgedEmbeddings: number;
  executedAt: number;
}

export interface DpdpPurgeCronOptions {
  evidenceStorage: EvidenceStorageService;
  /** Defaults to 1 hour (3_600_000 ms) per Section 3 / Phase 2.6. */
  intervalMs?: number;
  nowFn?: () => number;
  onRun?: (summary: DpdpPurgeSummary) => void;
  onError?: (err: unknown) => void;
}

export interface DpdpPurgeCronHandle {
  start(): void;
  stop(): void;
  runOnce(nowMs?: number): Promise<DpdpPurgeSummary | null>;
  isStarted(): boolean;
}

const DEFAULT_INTERVAL_MS = 60 * 60 * 1000;

/**
 * Hourly DPDP TTL Purge Cron (owned by Nisharg — Phase 2.6 / M3):
 * - Purges attempts.enrollmentEmbeddingJson 24h after FINALIZED.
 * - Unlinks expired (>30d) evidence_assets unless attempts.legalHold === true.
 * - Never deletes non-biometric audit_actions (retained >= 1 year per DPDP Rule 8).
 */
export function createDpdpPurgeCron(options: DpdpPurgeCronOptions): DpdpPurgeCronHandle {
  const {
    evidenceStorage,
    intervalMs = DEFAULT_INTERVAL_MS,
    nowFn = () => Date.now(),
    onRun,
    onError,
  } = options;

  let timer: ReturnType<typeof setInterval> | null = null;
  let inFlight = false;

  async function runOnce(overrideNowMs?: number): Promise<DpdpPurgeSummary | null> {
    if (inFlight) {
      return null;
    }
    inFlight = true;
    try {
      const executedAt = overrideNowMs ?? nowFn();
      const result = await evidenceStorage.purgeExpiredEvidence(executedAt);
      const summary: DpdpPurgeSummary = {
        purgedAssets: result.purgedAssets,
        purgedEmbeddings: result.purgedEmbeddings,
        executedAt,
      };
      onRun?.(summary);
      return summary;
    } catch (err) {
      onError?.(err);
      throw err;
    } finally {
      inFlight = false;
    }
  }

  return {
    start() {
      if (timer !== null) return;
      timer = setInterval(() => {
        void runOnce().catch(() => {
          // Error already forwarded to onError callback; keep cron loop alive
        });
      }, intervalMs);
      // Do not keep Node.js event loop alive solely for the background cron
      timer.unref();
    },

    stop() {
      if (timer !== null) {
        clearInterval(timer);
        timer = null;
      }
    },

    runOnce,

    isStarted() {
      return timer !== null;
    },
  };
}
