import crypto from 'node:crypto';
import { and, eq, isNotNull, isNull, lt } from 'drizzle-orm';
import {
  SCORING_CONFIG_V1,
  type LivenessType,
  type SpotCheckPrompt,
} from '@proctor/shared';
import type { HeartbeatNonceStore } from '../contracts/mlAndTriage.js';
import type { AppDatabase } from '../db/index.js';
import { spotChecks } from '../db/schema.js';

const LUMINANCE_TINT_PALETTE: ReadonlyArray<[number, number, number]> = [
  [255, 210, 110],
  [110, 215, 255],
  [255, 150, 210],
  [160, 255, 180],
];

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

const PROCESS_FALLBACK_NONCE_SECRET = crypto.randomBytes(32).toString('hex');
const DEFAULT_MAX_RESTART_NONCE_AGE_MS = 12 * 60 * 60 * 1000;
const NONCE_GEN_PATTERN = /^[1-9]\d*$/;
const NONCE_TS_PATTERN = /^\d+$/;
const NONCE_HEX32_PATTERN = /^[0-9a-f]{32}$/;

export interface HeartbeatNonceStoreOptions {
  hmacSecret?: string;
  nowFn?: () => number;
  maxRestartAgeMs?: number;
}

/**
 * Rolling 2-nonce heartbeat challenge store implementing frozen Seam 2 (`HeartbeatNonceStore`).
 * - Issues HMAC-SHA256-signed nonces (`<gen>.<ts>.<randHex32>.<macHex32>`).
 * - Normal runtime (`store.has(attemptId)`): strictly validates against in-memory [current, prev]
 *   rolling window without stateless fallback so expired replays fail with `valid: false`.
 * - Server restart cache miss (`!store.has(attemptId)`): verifies attemptId-bound HMAC + timestamp
 *   age, then rotates to `gen + 1` and hydrates the in-memory window.
 */
export function createHeartbeatNonceStore(
  options?: HeartbeatNonceStoreOptions,
): HeartbeatNonceStore {
  const secret = options?.hmacSecret ?? PROCESS_FALLBACK_NONCE_SECRET;
  const nowFn = options?.nowFn ?? (() => Date.now());
  const maxRestartAgeMs = options?.maxRestartAgeMs ?? DEFAULT_MAX_RESTART_NONCE_AGE_MS;
  const store = new Map<string, { current: string; prev?: string; gen: number }>();

  function computeNonceMac(
    attemptId: string,
    genStr: string,
    tsStr: string,
    randHex32: string,
  ): string {
    return crypto
      .createHmac('sha256', secret)
      .update(`${attemptId}:${genStr}:${tsStr}:${randHex32}`)
      .digest('hex')
      .slice(0, 32);
  }

  function mintNonce(attemptId: string, gen: number): string {
    const genStr = String(gen);
    const tsStr = String(nowFn());
    const randHex32 = crypto.randomBytes(16).toString('hex');
    const macHex32 = computeNonceMac(attemptId, genStr, tsStr, randHex32);
    return `${genStr}.${tsStr}.${randHex32}.${macHex32}`;
  }

  return {
    issueNonce(attemptId: string): string {
      const existing = store.get(attemptId);
      const gen = existing ? existing.gen + 1 : 1;
      const next = mintNonce(attemptId, gen);
      if (existing) {
        store.set(attemptId, { current: next, prev: existing.current, gen });
      } else {
        store.set(attemptId, { current: next, gen });
      }
      return next;
    },

    getCurrentNonce(attemptId: string): string | null {
      return store.get(attemptId)?.current ?? null;
    },

    validateAndRotateNonce(
      attemptId: string,
      providedNonce: string,
    ): { valid: boolean; nextNonce: string | null } {
      const entry = store.get(attemptId);
      if (entry) {
        const matchesCurrent = timingSafeStringEqual(entry.current, providedNonce);
        const matchesPrev =
          entry.prev !== undefined && timingSafeStringEqual(entry.prev, providedNonce);

        if (!matchesCurrent && !matchesPrev) {
          return { valid: false, nextNonce: null };
        }

        const nextGen = entry.gen + 1;
        const next = mintNonce(attemptId, nextGen);
        if (matchesCurrent) {
          // Normal progression: keep currentNonce as 1-packet-loss fallback
          store.set(attemptId, { current: next, prev: entry.current, gen: nextGen });
        } else {
          // Fallback recovery used: permanently expire prevNonce and lost currentNonce
          store.set(attemptId, { current: next, gen: nextGen });
        }

        return { valid: true, nextNonce: next };
      }

      // Server restart cache miss: verify signed nonce segments, HMAC bound to attemptId, and age
      const parts = providedNonce.split('.');
      if (parts.length !== 4) {
        return { valid: false, nextNonce: null };
      }
      const [genStr, tsStr, randHex32, macHex32] = parts as [string, string, string, string];
      if (
        !NONCE_GEN_PATTERN.test(genStr) ||
        !NONCE_TS_PATTERN.test(tsStr) ||
        !NONCE_HEX32_PATTERN.test(randHex32) ||
        !NONCE_HEX32_PATTERN.test(macHex32)
      ) {
        return { valid: false, nextNonce: null };
      }

      const gen = Number(genStr);
      const ts = Number(tsStr);
      if (!Number.isSafeInteger(gen) || gen < 1 || !Number.isSafeInteger(ts)) {
        return { valid: false, nextNonce: null };
      }

      const expectedMac = computeNonceMac(attemptId, genStr, tsStr, randHex32);
      if (!timingSafeStringEqual(macHex32, expectedMac)) {
        return { valid: false, nextNonce: null };
      }

      const now = nowFn();
      if (ts > now + 60_000 || now - ts > maxRestartAgeMs) {
        return { valid: false, nextNonce: null };
      }

      const nextGen = gen + 1;
      const next = mintNonce(attemptId, nextGen);
      store.set(attemptId, { current: next, prev: providedNonce, gen: nextGen });
      return { valid: true, nextNonce: next };
    },
  };
}

/**
 * In-memory 10-second sliding cohort correlation ring (Section 6.2).
 * Suppresses auto-escalation (isCorrelatedArtifact = true) ONLY when:
 *   activeCohortSize >= 10 AND affectedStudents / activeCohortSize >= 0.30.
 */
export class CohortCorrelationRing {
  private readonly activeByExam = new Map<string, Map<string, number>>();
  private readonly eventsByKey = new Map<string, Map<string, number>>();

  private readonly windowMs: number;
  private readonly minCohortSize: number;
  private readonly affectedRatio: number;

  constructor(options?: {
    windowMs?: number;
    minCohortSize?: number;
    affectedRatio?: number;
  }) {
    this.windowMs = options?.windowMs ?? SCORING_CONFIG_V1.correlationWindowMs;
    this.minCohortSize = options?.minCohortSize ?? SCORING_CONFIG_V1.correlationMinCohortSize;
    this.affectedRatio = options?.affectedRatio ?? SCORING_CONFIG_V1.correlationAffectedRatio;
  }

  private pruneMap(map: Map<string, number>, cutoffMs: number): void {
    for (const [id, ts] of map.entries()) {
      if (ts < cutoffMs) {
        map.delete(id);
      }
    }
  }

  recordHeartbeat(examId: string, attemptId: string, nowMs: number): void {
    let examMap = this.activeByExam.get(examId);
    if (!examMap) {
      examMap = new Map();
      this.activeByExam.set(examId, examMap);
    }
    examMap.set(attemptId, nowMs);
    this.pruneMap(examMap, nowMs - this.windowMs);
  }

  recordEvent(examId: string, attemptId: string, eventType: string, nowMs: number): void {
    this.recordHeartbeat(examId, attemptId, nowMs);
    const key = `${examId}:${eventType}`;
    let evMap = this.eventsByKey.get(key);
    if (!evMap) {
      evMap = new Map();
      this.eventsByKey.set(key, evMap);
    }
    evMap.set(attemptId, nowMs);
    this.pruneMap(evMap, nowMs - this.windowMs);
  }

  isCorrelatedArtifact(examId: string, eventType: string, nowMs: number): boolean {
    const cutoff = nowMs - this.windowMs;
    const examMap = this.activeByExam.get(examId);
    if (!examMap) return false;
    this.pruneMap(examMap, cutoff);
    if (examMap.size === 0) {
      this.activeByExam.delete(examId);
      return false;
    }

    const activeCohortSize = examMap.size;
    if (activeCohortSize < this.minCohortSize) {
      return false;
    }

    const key = `${examId}:${eventType}`;
    const evMap = this.eventsByKey.get(key);
    if (!evMap) return false;
    this.pruneMap(evMap, cutoff);
    if (evMap.size === 0) {
      this.eventsByKey.delete(key);
      return false;
    }

    return evMap.size / activeCohortSize >= this.affectedRatio;
  }
}

export interface SpotCheckSchedulerOptions {
  db: AppDatabase;
  /** Optional deterministic RNG for tests; defaults to crypto-backed uniform [0, 1). */
  randomFn?: () => number;
}

function cryptoRandom01(): number {
  return crypto.randomBytes(4).readUInt32BE(0) / 0x1_0000_0000;
}

export const STALE_SPOT_CHECK_CLAIM_MS = 60_000;

/**
 * Schedules 2-3 randomized server spot-checks per exam attempt.
 * - Uses SCREEN_LUMINANCE (4s deadline + tintRgb) ONLY when serverMeanLuma < 140.
 * - Uses SILENT_KEYFRAME (10s deadline) otherwise.
 * - Marks overdue PENDING spot-checks as MISSED so the heartbeat route logs server_spot_check_fail.
 */
export class SpotCheckScheduler {
  private readonly db: AppDatabase;
  private readonly rand: () => number;
  private readonly schedules = new Map<string, number[]>();

  constructor(options: SpotCheckSchedulerOptions) {
    this.db = options.db;
    this.rand = options.randomFn ?? cryptoRandom01;
  }

  initScheduleForAttempt(attemptId: string, startedAt: number, endsAt: number): number[] {
    const duration = Math.max(60_000, endsAt - startedAt);
    const count = this.rand() < 0.5 ? 2 : 3;
    const margin = Math.floor(duration * 0.1);
    const usable = Math.max(10_000, duration - 2 * margin);
    const segment = usable / count;

    const times: number[] = [];
    for (let i = 0; i < count; i++) {
      const segStart = startedAt + margin + i * segment;
      const offset = Math.floor(this.rand() * segment * 0.8 + segment * 0.1);
      times.push(Math.floor(segStart + offset));
    }
    times.sort((a, b) => a - b);
    this.schedules.set(attemptId, times);
    return [...times];
  }

  /**
   * Recovers abandoned spot-check claims (e.g. process crashed after setting respondedAt
   * but before writing the ONNX verdict) without penalizing the student as MISSED.
   */
  private recoverAbandonedClaims(attemptId: string, nowMs: number): void {
    const staleBefore = nowMs - STALE_SPOT_CHECK_CLAIM_MS;
    const abandoned = this.db
      .select({
        id: spotChecks.id,
        livenessType: spotChecks.livenessType,
        deadlineAt: spotChecks.deadlineAt,
        respondedAt: spotChecks.respondedAt,
      })
      .from(spotChecks)
      .where(
        and(
          eq(spotChecks.attemptId, attemptId),
          eq(spotChecks.status, 'PENDING'),
          isNotNull(spotChecks.respondedAt),
          lt(spotChecks.respondedAt, staleBefore),
        ),
      )
      .all();

    for (const row of abandoned) {
      if (row.respondedAt === null) continue;
      const windowMs =
        row.livenessType === 'SCREEN_LUMINANCE'
          ? SCORING_CONFIG_V1.luminanceSpotCheckDeadlineMs
          : SCORING_CONFIG_V1.spotCheckDeadlineMs;
      const recoveredDeadline = Math.max(row.deadlineAt, nowMs + windowMs);
      this.db
        .update(spotChecks)
        .set({ respondedAt: null, deadlineAt: recoveredDeadline })
        .where(
          and(
            eq(spotChecks.id, row.id),
            eq(spotChecks.status, 'PENDING'),
            eq(spotChecks.respondedAt, row.respondedAt),
          ),
        )
        .run();
    }
  }

  /**
   * Marks overdue UNCLAIMED PENDING spot-checks (respondedAt IS NULL) as MISSED.
   * Excludes on-time responses already claimed by POST /spot-check while ONNX runs.
   */
  expireOverdueSpotChecks(attemptId: string, nowMs: number): string[] {
    this.recoverAbandonedClaims(attemptId, nowMs);

    const overdue = this.db
      .select({ id: spotChecks.id })
      .from(spotChecks)
      .where(
        and(
          eq(spotChecks.attemptId, attemptId),
          eq(spotChecks.status, 'PENDING'),
          isNull(spotChecks.respondedAt),
          lt(spotChecks.deadlineAt, nowMs),
        ),
      )
      .all();

    const missedIds: string[] = [];
    for (const row of overdue) {
      this.db
        .update(spotChecks)
        .set({ status: 'MISSED' })
        .where(
          and(
            eq(spotChecks.id, row.id),
            eq(spotChecks.status, 'PENDING'),
            isNull(spotChecks.respondedAt),
          ),
        )
        .run();
      missedIds.push(row.id);
    }
    return missedIds;
  }

  maybeIssueSpotCheck(params: {
    attemptId: string;
    startedAt: number;
    endsAt: number;
    serverMeanLuma: number | null;
    nowMs: number;
  }): SpotCheckPrompt | undefined {
    const { attemptId, startedAt, endsAt, serverMeanLuma, nowMs } = params;

    if (nowMs >= endsAt) {
      this.schedules.delete(attemptId);
      return undefined;
    }

    this.recoverAbandonedClaims(attemptId, nowMs);

    // If an unclaimed PENDING spot-check already exists and still has time left,
    // re-send its prompt with remaining deadline (WITHOUT extending original deadlineAt)
    // so a dropped heartbeat HTTP response is cleanly recoverable on the next heartbeat.
    const existingPending = this.db
      .select({
        id: spotChecks.id,
        nonce: spotChecks.nonce,
        livenessType: spotChecks.livenessType,
        expectedParamsJson: spotChecks.expectedParamsJson,
        deadlineAt: spotChecks.deadlineAt,
        respondedAt: spotChecks.respondedAt,
      })
      .from(spotChecks)
      .where(and(eq(spotChecks.attemptId, attemptId), eq(spotChecks.status, 'PENDING')))
      .get();

    if (existingPending) {
      if (existingPending.respondedAt !== null) {
        return undefined; // Already claimed and undergoing ONNX verification
      }
      const remainingMs = existingPending.deadlineAt - nowMs;
      if (remainingMs <= 0) {
        return undefined;
      }
      let tintRgb: [number, number, number] | undefined;
      try {
        const parsed = JSON.parse(existingPending.expectedParamsJson) as {
          tintRgb?: [number, number, number];
        };
        if (Array.isArray(parsed.tintRgb) && parsed.tintRgb.length === 3) {
          tintRgb = parsed.tintRgb;
        }
      } catch {
        tintRgb = undefined;
      }
      return {
        nonce: existingPending.nonce,
        livenessType: existingPending.livenessType,
        deadlineMs: remainingMs,
        ...(tintRgb ? { tintRgb } : {}),
      };
    }

    let remaining = this.schedules.get(attemptId);
    if (!remaining) {
      const issuedCount = this.db
        .select({ id: spotChecks.id })
        .from(spotChecks)
        .where(eq(spotChecks.attemptId, attemptId))
        .all().length;
      const fresh = this.initScheduleForAttempt(attemptId, startedAt, endsAt);
      remaining = fresh.slice(issuedCount);
      this.schedules.set(attemptId, remaining);
    }

    if (remaining.length === 0 || nowMs < remaining[0]!) {
      return undefined;
    }

    remaining.shift();

    const eligibleForLuminance =
      serverMeanLuma !== null &&
      serverMeanLuma < SCORING_CONFIG_V1.luminanceCheckMaxServerMeanLuma;

    const livenessType: LivenessType = eligibleForLuminance
      ? 'SCREEN_LUMINANCE'
      : 'SILENT_KEYFRAME';

    const deadlineMs =
      livenessType === 'SCREEN_LUMINANCE'
        ? SCORING_CONFIG_V1.luminanceSpotCheckDeadlineMs
        : SCORING_CONFIG_V1.spotCheckDeadlineMs;

    const tintRgb =
      livenessType === 'SCREEN_LUMINANCE'
        ? LUMINANCE_TINT_PALETTE[Math.floor(this.rand() * LUMINANCE_TINT_PALETTE.length)]!
        : undefined;

    const nonce = crypto.randomBytes(16).toString('hex');

    this.db
      .insert(spotChecks)
      .values({
        id: crypto.randomUUID(),
        attemptId,
        nonce,
        livenessType,
        expectedParamsJson: JSON.stringify(tintRgb ? { tintRgb } : {}),
        issuedAt: nowMs,
        deadlineAt: nowMs + deadlineMs,
        status: 'PENDING',
      })
      .run();

    return {
      nonce,
      livenessType,
      deadlineMs,
      ...(tintRgb ? { tintRgb } : {}),
    };
  }
}
