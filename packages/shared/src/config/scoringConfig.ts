export const SCORING_CONFIG_V1 = {
  ruleVersion: 'v1.0',

  // Server & Client SFace Identity Thresholds (calibrate ERP bands empirically in Phase 0)
  erpMatchVerifiedMin: 0.36,
  erpMatchAmberMin: 0.25,
  erpEnrollmentMaxRetries: 2,
  spotCheckEnrollCosineMin: 0.4,
  clientIdentityMismatchCosine: 0.38,
  clientIdentityConsecutiveChecks: 3,

  // Server Luminance Liveness
  luminanceCheckMaxServerMeanLuma: 140,
  spotCheckDeadlineMs: 10_000,
  luminanceSpotCheckDeadlineMs: 4_000,
  luminanceTintPairGapMs: 300,
  lowLightingBoostThreshold: 55,

  // Head Pose (calibrated deltas in degrees; intrinsic R_y * R_x * R_z)
  headAwayStandard: {
    maxAbsYawDeg: 32,
    minPitchDeg: -25,
    maxPitchDeg: 28,
    minDurationMs: 4_000,
  },
  headAwayCodingMode: {
    maxAbsYawDeg: 35,
    minPitchDeg: -45,
    maxPitchDeg: 28,
    minDurationMs: 5_000,
  },

  // Audio-Visual Lip Fusion (Silero VAD + blendshape variance)
  sileroVadSpeechProbMin: 0.5,
  audioFallbackFloorOffsetDb: 10,
  lipVarianceMin: 0.012,
  audioVisualSpeechDurationMs: 3_000,

  // Video Freeze & Jitter-Tolerant Loop Detection
  staticVideoMadMax: 0.001,
  staticVideoMinDurationMs: 8_000,
  dHashLoopMinSequenceFrames: 5,
  dHashLoopMinPeriodSec: 4,
  dHashLoopMaxMeanHamming: 3,
  dHashRingBufferSec: 60,

  // Multi-Face, Missing Face & Software Anti-Cheat
  multiFaceMinDurationMs: 4_000,
  faceMissingSoftMs: 8_000,
  faceMissingHardMs: 20_000,
  faceMissingHardCount: 3,
  tabBlurHardCount: 3,
  externalPasteCharMin: 30,
  externalPasteHardCount: 2,
  blurBeforePasteMinMs: 8_000,
  blurBeforePasteWindowMs: 15_000,
  accidentalEscReenterMs: 3_000,
  cameraDisconnectGraceMs: 15_000,

  // Correlation Dampener (requires >= 10 active students)
  correlationMinCohortSize: 10,
  correlationAffectedRatio: 0.3,
  correlationWindowMs: 10_000,

  // Evidence Snapshot & Payload Caps
  maxEventSnapshotsPerAttempt: 8,
  maxWebpBytes: 51_200,
  snapshotCooldownMs: 5_000,
  maxEventsPerHeartbeat: 25,
  maxEventsPerAttempt: 500,
  maxHeartbeatPayloadBytes: 32_768,
  maxSourceCodeBytes: 65_536,
  maxStdoutBytes: 65_536,
  maxStderrStoredBytes: 2_048,
  maxAppealNoteChars: 2_000,

  // Timeouts & Retention
  sampleRunTimeoutMs: 2_000,
  sampleRunCooldownMs: 5_000,
  hiddenRunTimeoutMs: 3_000,
  autoSubmitGraceMs: 15_000,
  embeddingRetentionMs: 24 * 60 * 60 * 1000,
  evidenceRetentionMs: 30 * 24 * 60 * 60 * 1000,
  auditRetentionMinMs: 365 * 24 * 60 * 60 * 1000,
} as const;

export type ScoringConfigV1 = typeof SCORING_CONFIG_V1;
