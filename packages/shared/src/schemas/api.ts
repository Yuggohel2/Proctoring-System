import { z } from 'zod';
import { SCORING_CONFIG_V1 } from '../config/scoringConfig.js';

export const ERROR_CODES = {
  UNAUTHORIZED: 'UNAUTHORIZED',
  FORBIDDEN: 'FORBIDDEN',
  NOT_FOUND: 'NOT_FOUND',
  CONFLICT: 'CONFLICT',
  VALIDATION_ERROR: 'VALIDATION_ERROR',
  RATE_LIMITED: 'RATE_LIMITED',
  CSRF_FAILED: 'CSRF_FAILED',
  SEB_REQUIRED: 'SEB_REQUIRED',
  AGE_GATE_REQUIRED: 'AGE_GATE_REQUIRED',
  INVALID_IMAGE: 'INVALID_IMAGE',
  INVALID_STATE_TRANSITION: 'INVALID_STATE_TRANSITION',
  INVALID_NONCE: 'INVALID_NONCE',
  NOT_IMPLEMENTED: 'NOT_IMPLEMENTED',
} as const;

export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];

// Core enums (strictly 6 active attempts.status states)
export const UserRoleSchema = z.enum(['STUDENT', 'PROFESSOR', 'ADMIN']);
export type UserRole = z.infer<typeof UserRoleSchema>;

export const AttemptStatusSchema = z.enum([
  'CONSENTED',
  'IN_PROGRESS',
  'GRADING',
  'GRADED',
  'REVIEWED',
  'FINALIZED',
]);
export type AttemptStatus = z.infer<typeof AttemptStatusSchema>;

export const ExamStatusSchema = z.enum(['DRAFT', 'PUBLISHED', 'ACTIVE', 'CLOSED']);
export type ExamStatus = z.infer<typeof ExamStatusSchema>;

export const QuestionTypeSchema = z.enum(['MCQ', 'FILL_BLANK', 'ONE_WORD', 'CODING']);
export type QuestionType = z.infer<typeof QuestionTypeSchema>;

export const TriageBucketSchema = z.enum(['GREEN', 'AMBER', 'RED']);
export type TriageBucket = z.infer<typeof TriageBucketSchema>;

export const EventSeveritySchema = z.enum(['HARD', 'SOFT', 'INFO']);
export type EventSeverity = z.infer<typeof EventSeveritySchema>;

export const EventSourceSchema = z.enum(['CLIENT', 'SERVER']);
export type EventSource = z.infer<typeof EventSourceSchema>;

export const ComparisonModeSchema = z.enum(['EXACT_TRIM', 'LINE_TRIM', 'FLOAT_EPS_1E6']);
export type ComparisonMode = z.infer<typeof ComparisonModeSchema>;

export const VerdictSchema = z.enum(['AC', 'WA', 'TLE', 'RE', 'MLE', 'ERR']);
export type Verdict = z.infer<typeof VerdictSchema>;

export const LivenessTypeSchema = z.enum(['SILENT_KEYFRAME', 'SCREEN_LUMINANCE']);
export type LivenessType = z.infer<typeof LivenessTypeSchema>;

export const AccommodationFlagsSchema = z.object({
  allowScratchPaper: z.boolean().default(false),
  allowScreenReaderBlur: z.boolean().default(false),
  relaxGaze: z.boolean().default(false),
  relaxLipAudio: z.boolean().default(false),
});
export type AccommodationFlags = z.infer<typeof AccommodationFlagsSchema>;

export const BaselineMetricsSchema = z.object({
  baseYaw: z.number().finite(),
  basePitch: z.number().finite(),
  noiseFloorDb: z.number().finite(),
});
export type BaselineMetrics = z.infer<typeof BaselineMetricsSchema>;

export const TestCaseSchema = z.object({
  id: z.string().min(1).max(64),
  stdin: z.string().max(65_536),
  expectedStdout: z.string().max(65_536),
  comparisonMode: ComparisonModeSchema.default('EXACT_TRIM'),
  timeLimitMs: z.number().int().min(500).max(10_000).default(3_000),
  weight: z.number().positive().default(1),
});
export type TestCase = z.infer<typeof TestCaseSchema>;

export const SampleTestPublicSchema = TestCaseSchema.pick({
  id: true,
  stdin: true,
  expectedStdout: true,
  comparisonMode: true,
  timeLimitMs: true,
});
export type SampleTestPublic = z.infer<typeof SampleTestPublicSchema>;

// Base64 WebP string length upper bound (ceil(51200 / 3) * 4 = 68268)
export const WebpBase64Schema = z.string().min(16).max(72_000);

// 1-3: Auth
export const LoginRequestSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(1).max(256),
});
export type LoginRequest = z.infer<typeof LoginRequestSchema>;

export const AuthUserSchema = z.object({
  id: z.string(),
  role: UserRoleSchema,
  enrollmentNo: z.string(),
  name: z.string(),
  isAdultVerified: z.boolean(),
});
export type AuthUser = z.infer<typeof AuthUserSchema>;

// 4-5: ERP
export const CourseSummarySchema = z.object({
  id: z.string(),
  code: z.string(),
  title: z.string(),
});
export type CourseSummary = z.infer<typeof CourseSummarySchema>;

export const ExamSummarySchema = z.object({
  id: z.string(),
  courseId: z.string(),
  title: z.string(),
  status: ExamStatusSchema,
  startsAt: z.number().int(),
  endsAt: z.number().int(),
  durationMin: z.number().int().positive(),
  requireSeb: z.boolean(),
  requiresAccessCode: z.boolean(),
});
export type ExamSummary = z.infer<typeof ExamSummarySchema>;

// 6: Consent
export const ConsentRequestSchema = z.object({
  consentVersion: z.string().min(1).max(32),
  accepted: z.literal(true),
  accessCode: z.string().max(128).optional(),
});
export type ConsentRequest = z.infer<typeof ConsentRequestSchema>;

// 7: Enroll (JSON base64 WebP only)
export const EnrollRequestSchema = z.object({
  frameWebpBase64: WebpBase64Schema,
  baselineMetrics: BaselineMetricsSchema,
  enrolledDeviceId: z.string().min(1).max(256),
});
export type EnrollRequest = z.infer<typeof EnrollRequestSchema>;

export const EnrollResponseSchema = z.object({
  attemptId: z.string(),
  status: AttemptStatusSchema,
  erpBand: z.enum(['VERIFIED', 'LOW_CONFIDENCE_AMBER', 'MISMATCH_HARD']),
  retryRemaining: z.number().int().min(0).max(2).optional(),
  endsAt: z.number().int().optional(),
  beaconToken: z.string().optional(),
  challengeNonce: z.string().optional(),
  lastAcceptedSeq: z.number().int().nonnegative().optional(),
  enrollmentEmbedding: z.array(z.number()).length(128).optional(),
  accommodationFlags: AccommodationFlagsSchema.optional(),
});
export type EnrollResponse = z.infer<typeof EnrollResponseSchema>;

// 8: Questions (projection strictly excludes answerKeyJson & hiddenTestsJson)
export const PublicQuestionSchema = z.object({
  id: z.string(),
  type: QuestionTypeSchema,
  promptMarkdown: z.string(),
  options: z.array(z.object({ optionId: z.string(), text: z.string() })).optional(),
  starterCode: z.string().optional(),
  sampleTests: z.array(SampleTestPublicSchema).optional(),
  language: z.literal('python').optional(),
  maxMarks: z.number().positive(),
  timeLimitMs: z.number().int().positive(),
});
export type PublicQuestion = z.infer<typeof PublicQuestionSchema>;

// 9-10: Answers & Sync
const utf8Encoder = new TextEncoder();

const SourceCodeSchema = z
  .string()
  .max(SCORING_CONFIG_V1.maxSourceCodeBytes)
  .refine((val) => utf8Encoder.encode(val).byteLength <= SCORING_CONFIG_V1.maxSourceCodeBytes, {
    message: `sourceCode exceeds ${SCORING_CONFIG_V1.maxSourceCodeBytes} UTF-8 bytes`,
  });

export const AnswerUpsertSchema = z.object({
  questionId: z.string().min(1),
  response: z.union([
    z.object({ optionId: z.string() }),
    z.object({ text: z.string().max(4_096) }),
    z.object({ sourceCode: SourceCodeSchema }),
  ]),
  clientRevision: z.number().int().nonnegative(),
});
export type AnswerUpsert = z.infer<typeof AnswerUpsertSchema>;

export const SyncResponseSchema = z.object({
  attemptId: z.string(),
  status: AttemptStatusSchema,
  remainingMs: z.number().int().nonnegative(),
  savedAnswers: z.array(AnswerUpsertSchema),
  challengeNonce: z.string(),
  beaconToken: z.string(),
  lastAcceptedSeq: z.number().int().nonnegative(),
  enrollmentEmbedding: z.array(z.number()).length(128).nullable(),
  baselineMetrics: BaselineMetricsSchema.nullable(),
  accommodationFlags: AccommodationFlagsSchema,
  enrolledDeviceId: z.string().nullable(),
});
export type SyncResponse = z.infer<typeof SyncResponseSchema>;

// 11: Run Sample (DockerEphemeralRunner)
export const RunSampleRequestSchema = z.object({
  questionId: z.string().min(1),
  sourceCode: SourceCodeSchema,
});
export type RunSampleRequest = z.infer<typeof RunSampleRequestSchema>;

// 12-13: Heartbeat & Beacon Flush
export const ClientViolationEventSchema = z.object({
  seq: z.number().int().positive(),
  eventType: z.string().min(1).max(64),
  severity: EventSeveritySchema,
  clientStartTs: z.number().int(),
  clientEndTs: z.number().int(),
  durationMs: z.number().int().nonnegative(),
  peakConfidence: z.number().min(0).max(1),
  rawMetrics: z.record(z.unknown()).default({}),
});
export type ClientViolationEvent = z.infer<typeof ClientViolationEventSchema>;

export const HeartbeatRequestSchema = z.object({
  seq: z.number().int().positive(),
  challengeNonce: z.string().min(1).max(128),
  events: z.array(ClientViolationEventSchema).max(SCORING_CONFIG_V1.maxEventsPerHeartbeat),
});
export type HeartbeatRequest = z.infer<typeof HeartbeatRequestSchema>;

export const SpotCheckPromptSchema = z.object({
  nonce: z.string(),
  livenessType: LivenessTypeSchema,
  deadlineMs: z.number().int().positive(),
  tintRgb: z.tuple([z.number().int().min(0).max(255), z.number().int().min(0).max(255), z.number().int().min(0).max(255)]).optional(),
});
export type SpotCheckPrompt = z.infer<typeof SpotCheckPromptSchema>;

export const HeartbeatResponseSchema = z.object({
  nextChallengeNonce: z.string(),
  serverTime: z.number().int(),
  spotCheck: SpotCheckPromptSchema.optional(),
});
export type HeartbeatResponse = z.infer<typeof HeartbeatResponseSchema>;

export const BeaconFlushRequestSchema = z.object({
  beaconToken: z.string().min(1).max(256),
  answers: z.array(AnswerUpsertSchema).max(100).default([]),
  events: z.array(ClientViolationEventSchema).max(SCORING_CONFIG_V1.maxEventsPerHeartbeat).default([]),
});
export type BeaconFlushRequest = z.infer<typeof BeaconFlushRequestSchema>;

// 14-15: Spot-Check & Evidence (JSON base64 WebP only)
export const SpotCheckRequestSchema = z.object({
  nonce: z.string().min(1).max(128),
  primaryWebpBase64: WebpBase64Schema,
  tintWebpBase64: WebpBase64Schema.optional(),
});
export type SpotCheckRequest = z.infer<typeof SpotCheckRequestSchema>;

export const EvidenceUploadRequestSchema = z.object({
  eventId: z.string().optional(),
  reason: z.string().min(1).max(128),
  priorityRank: z.number().int().min(1).max(6),
  frameWebpBase64: WebpBase64Schema,
  capturedAt: z.number().int(),
});
export type EvidenceUploadRequest = z.infer<typeof EvidenceUploadRequestSchema>;

// 16-18: Submit, Result, Appeal
export const SubmitRequestSchema = z.object({
  finalAnswers: z.array(AnswerUpsertSchema).max(100).optional(),
});
export type SubmitRequest = z.infer<typeof SubmitRequestSchema>;

export const AppealRequestSchema = z.object({
  note: z.string().min(1).max(SCORING_CONFIG_V1.maxAppealNoteChars),
});
export type AppealRequest = z.infer<typeof AppealRequestSchema>;

// 19-28: Professor & Admin
export const CreateExamRequestSchema = z.object({
  courseId: z.string().min(1),
  title: z.string().min(1).max(200),
  startsAt: z.number().int(),
  endsAt: z.number().int(),
  durationMin: z.number().int().min(1).max(360),
  accessCode: z.string().max(128).optional(),
  requireSeb: z.boolean().default(false),
  sebConfigKeyHash: z.string().regex(/^[0-9a-f]{64}$/).nullable().default(null),
  policy: z.record(z.unknown()).default({}),
});
export type CreateExamRequest = z.infer<typeof CreateExamRequestSchema>;

export const QuestionAuthorSchema = z.object({
  id: z.string().optional(),
  orderIdx: z.number().int().nonnegative(),
  type: QuestionTypeSchema,
  promptMarkdown: z.string().min(1).max(20_000),
  options: z.array(z.object({ optionId: z.string(), text: z.string() })).optional(),
  answerKey: z.unknown().optional(),
  starterCode: z.string().optional(),
  sampleTests: z.array(TestCaseSchema).optional(),
  hiddenTests: z.array(TestCaseSchema).optional(),
  language: z.literal('python').default('python'),
  maxMarks: z.number().positive(),
  timeLimitMs: z.number().int().min(500).max(10_000).default(3_000),
});
export type QuestionAuthor = z.infer<typeof QuestionAuthorSchema>;

export const BulkQuestionsRequestSchema = z.object({
  questions: z.array(QuestionAuthorSchema).min(1).max(200),
});
export type BulkQuestionsRequest = z.infer<typeof BulkQuestionsRequestSchema>;

export const ProfessorDecisionActionSchema = z.enum([
  'APPROVE_MARKS',
  'HOLD_VIVA',
  'APPLY_POLICY_PENALTY',
  'ZERO_CONFIRM_MISCONDUCT',
  'RESOLVE_APPEAL',
]);
export type ProfessorDecisionAction = z.infer<typeof ProfessorDecisionActionSchema>;

export const ProfessorDecisionRequestSchema = z.object({
  action: ProfessorDecisionActionSchema,
  note: z.string().max(2_000).default(''),
  finalScore: z.number().nonnegative().optional(),
  legalHold: z.boolean().optional(),
});
export type ProfessorDecisionRequest = z.infer<typeof ProfessorDecisionRequestSchema>;
