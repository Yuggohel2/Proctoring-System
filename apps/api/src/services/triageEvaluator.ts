import { eq } from 'drizzle-orm';
import {
  AccommodationFlagsSchema,
  SCORING_CONFIG_V1,
  type AccommodationFlags,
  type TriageBucket,
} from '@proctor/shared';
import type { EvaluateAttemptSync } from '../contracts/mlAndTriage.js';
import type { AppDatabase } from '../db/index.js';
import { attempts, exams, spotChecks, violationEvents } from '../db/schema.js';

export interface TriageEvaluatorDeps {
  db: AppDatabase;
  nowFn?: () => number;
}

export interface TriageEvalOptions {
  ignoreExternalDisplayForDemo?: boolean;
}

export interface ViolationRowLike {
  eventType: string;
  severity: 'HARD' | 'SOFT' | 'INFO';
  durationMs: number;
  isCorrelatedArtifact: boolean;
}

export interface TriageEvaluationResult {
  triageBucket: TriageBucket;
  ruleVersion: string;
  riskSummary: {
    ruleVersion: string;
    hardCount: number;
    softCount: number;
    infoCount: number;
    exemptedCount: number;
    dampenedCount: number;
    tabBlurOrFullscreenCount: number;
    externalPasteCount: number;
    faceMissingCount: number;
    networkDropTotalMs: number;
    redReasons: string[];
    amberReasons: string[];
    eventTypeCounts: Record<string, number>;
  };
}

/**
 * Events whose RED vs AMBER escalation is governed by count/duration rules in Section 6.2
 * rather than unconditionally triggering RED on a single occurrence even if tagged HARD:
 * - external_code_paste: 1 -> AMBER, >= 2 -> RED
 * - tab_blur / fullscreen_exit: 1-2 -> AMBER, >= 3 -> RED (accidental <3s Esc fullscreen_exit stays INFO)
 * - face_missing: >= 8s (1-2x) -> SOFT, >= 20s or >= 3x -> RED
 */
const COUNT_OR_DURATION_GATED_EVENTS = new Set([
  'external_code_paste',
  'tab_blur',
  'fullscreen_exit',
  'face_missing',
]);

/** Events that are ALWAYS HARD per Section 6.2 regardless of client-claimed severity. */
const MANDATORY_HARD_EVENTS = new Set([
  'erp_enrollment_mismatch',
  'server_spot_check_fail',
  'identity_mismatch',
  'static_or_looped_video',
  'concurrent_session_detected',
  'worker_or_camera_tamper',
  'multi_face',
  'camera_device_switched',
  'automation_driver_detected',
  'dom_tamper_watermark_removed',
  'blur_then_external_paste',
]);

/** Events that are strictly SOFT per Section 6.2 (never INFO and never solo HARD/RED). */
const ALWAYS_SOFT_EVENTS = new Set([
  'head_away',
  'audio_visual_speech',
  'network_drop',
  'multi_monitor_detected',
  'virtual_camera_suspected',
  'erp_low_confidence_match',
  'liveness_luminance_low_delta',
]);

/** Events that are at least SOFT and must NEVER be bypassed by a client-supplied INFO severity. */
const NON_INFO_SCORED_EVENTS = new Set([
  'external_code_paste',
  'tab_blur',
  'face_missing',
  'head_away',
  'audio_visual_speech',
  'network_drop',
  'multi_monitor_detected',
  'virtual_camera_suspected',
  'erp_low_confidence_match',
  'liveness_luminance_low_delta',
]);

/**
 * Normalizes event severity strictly by Section 6.2 rules so a tampered client cannot
 * downgrade HARD or count-gated events to INFO. Preserves the documented accidental
 * <3s Esc fullscreen_exit INFO exception.
 */
function normalizeEffectiveSeverity(ev: ViolationRowLike): 'HARD' | 'SOFT' | 'INFO' {
  if (MANDATORY_HARD_EVENTS.has(ev.eventType)) {
    return 'HARD';
  }
  if (ALWAYS_SOFT_EVENTS.has(ev.eventType)) {
    return 'SOFT';
  }
  if (ev.eventType === 'fullscreen_exit') {
    if (ev.severity === 'INFO' && ev.durationMs < SCORING_CONFIG_V1.accidentalEscReenterMs) {
      return 'INFO';
    }
    return ev.severity === 'HARD' ? 'HARD' : 'SOFT';
  }
  if (NON_INFO_SCORED_EVENTS.has(ev.eventType)) {
    return ev.severity === 'INFO' ? 'SOFT' : ev.severity;
  }
  return ev.severity;
}

function parseAccommodations(rawJson: string | null | undefined): AccommodationFlags {
  if (!rawJson) {
    return AccommodationFlagsSchema.parse({});
  }
  try {
    const parsed: unknown = JSON.parse(rawJson);
    const result = AccommodationFlagsSchema.safeParse(parsed);
    return result.success ? result.data : AccommodationFlagsSchema.parse({});
  } catch {
    return AccommodationFlagsSchema.parse({});
  }
}

function isExemptedByAccommodation(
  event: ViolationRowLike,
  accommodations: AccommodationFlags,
): boolean {
  if (event.eventType === 'head_away' && accommodations.relaxGaze) {
    return true;
  }
  if (event.eventType === 'audio_visual_speech' && accommodations.relaxLipAudio) {
    return true;
  }
  if (
    event.eventType === 'tab_blur' &&
    accommodations.allowScreenReaderBlur &&
    event.durationMs < SCORING_CONFIG_V1.accidentalEscReenterMs
  ) {
    return true;
  }
  return false;
}

function parseIgnoreExternalDisplay(policyJson: string | null | undefined): boolean {
  if (!policyJson) return false;
  try {
    const parsed = JSON.parse(policyJson) as { ignoreExternalDisplayForDemo?: unknown };
    return parsed?.ignoreExternalDisplayForDemo === true;
  } catch {
    return false;
  }
}

/**
 * Pure deterministic triage classifier (`SCORING_CONFIG_V1`, `ruleVersion: "v1.0"`).
 * Implements Section 6.2 of part1_prototype_implementation_plan.md.
 */
export function evaluateEvents(
  events: readonly ViolationRowLike[],
  accommodations: AccommodationFlags,
  options?: TriageEvalOptions,
): TriageEvaluationResult {
  let hardCount = 0;
  let softCount = 0;
  let infoCount = 0;
  let exemptedCount = 0;
  let dampenedCount = 0;
  let tabBlurOrFullscreenCount = 0;
  let externalPasteCount = 0;
  let faceMissingCount = 0;
  let maxFaceMissingMs = 0;
  let networkDropTotalMs = 0;

  let hasErpLowConfidence = false;
  let hasMultiMonitor = false;
  let hasVirtualCam = false;
  let hasLuminanceLowDelta = false;
  let hasLuminanceCorroborator = false;

  // Prototype-free dictionary so event types like "constructor" or "__proto__" count cleanly
  const eventTypeCounts: Record<string, number> = Object.create(null) as Record<string, number>;
  const redReasons: string[] = [];
  const amberReasons: string[] = [];

  for (const ev of events) {
    if (ev.isCorrelatedArtifact) {
      dampenedCount++;
      continue;
    }
    if (
      options?.ignoreExternalDisplayForDemo === true &&
      ev.eventType === 'multi_monitor_detected'
    ) {
      exemptedCount++;
      continue;
    }
    if (isExemptedByAccommodation(ev, accommodations)) {
      exemptedCount++;
      continue;
    }

    const effectiveSeverity = normalizeEffectiveSeverity(ev);
    eventTypeCounts[ev.eventType] = (eventTypeCounts[ev.eventType] ?? 0) + 1;

    if (effectiveSeverity === 'INFO') {
      infoCount++;
      continue;
    }

    if (effectiveSeverity === 'HARD' && !COUNT_OR_DURATION_GATED_EVENTS.has(ev.eventType)) {
      hardCount++;
      if (!redReasons.includes(`hard:${ev.eventType}`)) {
        redReasons.push(`hard:${ev.eventType}`);
      }
    } else if (effectiveSeverity === 'SOFT') {
      softCount++;
    }

    switch (ev.eventType) {
      case 'tab_blur':
      case 'fullscreen_exit':
        tabBlurOrFullscreenCount++;
        break;
      case 'external_code_paste':
        externalPasteCount++;
        break;
      case 'face_missing':
        faceMissingCount++;
        if (ev.durationMs > maxFaceMissingMs) {
          maxFaceMissingMs = ev.durationMs;
        }
        break;
      case 'erp_low_confidence_match':
        hasErpLowConfidence = true;
        break;
      case 'multi_monitor_detected':
        hasMultiMonitor = true;
        break;
      case 'virtual_camera_suspected':
        hasVirtualCam = true;
        break;
      case 'liveness_luminance_low_delta':
        hasLuminanceLowDelta = true;
        break;
      case 'static_or_looped_video':
      case 'identity_mismatch':
      case 'server_spot_check_fail':
        hasLuminanceCorroborator = true;
        break;
      case 'network_drop':
        networkDropTotalMs += ev.durationMs;
        break;
    }
  }

  // Count & duration-gated RED rules (Section 6.2)
  if (tabBlurOrFullscreenCount >= SCORING_CONFIG_V1.tabBlurHardCount) {
    hardCount++;
    redReasons.push(`tab_blur_or_fullscreen_count:${tabBlurOrFullscreenCount}`);
  }
  if (externalPasteCount >= SCORING_CONFIG_V1.externalPasteHardCount) {
    hardCount++;
    redReasons.push(`external_code_paste_count:${externalPasteCount}`);
  }
  if (
    faceMissingCount >= SCORING_CONFIG_V1.faceMissingHardCount ||
    maxFaceMissingMs >= SCORING_CONFIG_V1.faceMissingHardMs
  ) {
    hardCount++;
    redReasons.push(`face_missing_hard:count=${faceMissingCount},maxMs=${maxFaceMissingMs}`);
  }
  if (hasLuminanceLowDelta && hasLuminanceCorroborator) {
    redReasons.push('liveness_luminance_corroborated');
  }

  // AMBER rules (Section 6.2)
  if (
    tabBlurOrFullscreenCount >= 1 &&
    tabBlurOrFullscreenCount < SCORING_CONFIG_V1.tabBlurHardCount
  ) {
    amberReasons.push(`tab_blur_or_fullscreen_count:${tabBlurOrFullscreenCount}`);
  }
  if (externalPasteCount === 1) {
    amberReasons.push('single_external_code_paste');
  }
  if (hasErpLowConfidence) {
    amberReasons.push('erp_low_confidence_match');
  }
  if (softCount >= 3) {
    amberReasons.push(`sustained_soft_events:${softCount}`);
  }
  if (hasMultiMonitor) {
    amberReasons.push('multi_monitor_detected');
  }
  if (hasVirtualCam) {
    amberReasons.push('virtual_camera_suspected');
  }
  if (hasLuminanceLowDelta && !hasLuminanceCorroborator) {
    amberReasons.push('liveness_luminance_low_delta');
  }
  if (networkDropTotalMs > 30_000) {
    amberReasons.push(`network_drop_gt_30s:${networkDropTotalMs}`);
  }

  let triageBucket: TriageBucket = 'GREEN';
  if (redReasons.length > 0) {
    triageBucket = 'RED';
  } else if (amberReasons.length > 0) {
    triageBucket = 'AMBER';
  }

  return {
    triageBucket,
    ruleVersion: SCORING_CONFIG_V1.ruleVersion,
    riskSummary: {
      ruleVersion: SCORING_CONFIG_V1.ruleVersion,
      hardCount,
      softCount,
      infoCount,
      exemptedCount,
      dampenedCount,
      tabBlurOrFullscreenCount,
      externalPasteCount,
      faceMissingCount,
      networkDropTotalMs,
      redReasons,
      amberReasons,
      eventTypeCounts,
    },
  };
}

/**
 * Synchronous SQLite-backed triage evaluator implementing frozen Seam 2 (`EvaluateAttemptSync`).
 */
export function createTriageEvaluator(deps: TriageEvaluatorDeps): EvaluateAttemptSync {
  const { db } = deps;
  const nowFn = deps.nowFn ?? (() => Date.now());

  return (attemptId: string) => {
    const attempt = db
      .select({
        examId: attempts.examId,
        accommodationJson: attempts.accommodationJson,
        submittedAt: attempts.submittedAt,
      })
      .from(attempts)
      .where(eq(attempts.id, attemptId))
      .get();

    if (!attempt) {
      throw new Error(`Attempt not found for triage evaluation: ${attemptId}`);
    }

    const exam = db
      .select({ policyJson: exams.policyJson })
      .from(exams)
      .where(eq(exams.id, attempt.examId))
      .get();

    const accommodations = parseAccommodations(attempt.accommodationJson);
    const ignoreExternalDisplayForDemo = parseIgnoreExternalDisplay(exam?.policyJson);
    const rows = db
      .select({
        eventType: violationEvents.eventType,
        severity: violationEvents.severity,
        durationMs: violationEvents.durationMs,
        isCorrelatedArtifact: violationEvents.isCorrelatedArtifact,
      })
      .from(violationEvents)
      .where(eq(violationEvents.attemptId, attemptId))
      .all();

    const cutoffMs = attempt.submittedAt ?? nowFn();
    const spotCheckRows = db
      .select({
        status: spotChecks.status,
        respondedAt: spotChecks.respondedAt,
        deadlineAt: spotChecks.deadlineAt,
      })
      .from(spotChecks)
      .where(eq(spotChecks.attemptId, attemptId))
      .all();

    const hasMissedOrOverdueSpotCheck = spotCheckRows.some(
      (sc) =>
        sc.status === 'MISSED' ||
        (sc.status === 'PENDING' && sc.respondedAt === null && sc.deadlineAt < cutoffMs),
    );
    const hasServerSpotCheckFail = rows.some(
      (r) => r.eventType === 'server_spot_check_fail' && !r.isCorrelatedArtifact,
    );

    const eventsForTriage: ViolationRowLike[] =
      hasMissedOrOverdueSpotCheck && !hasServerSpotCheckFail
        ? [
            ...rows,
            {
              eventType: 'server_spot_check_fail',
              severity: 'HARD',
              durationMs: 0,
              isCorrelatedArtifact: false,
            },
          ]
        : rows;

    return evaluateEvents(eventsForTriage, accommodations, { ignoreExternalDisplayForDemo });
  };
}
