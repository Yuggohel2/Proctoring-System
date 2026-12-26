import {
  index,
  integer,
  primaryKey,
  real,
  sqliteTable,
  text,
  uniqueIndex,
} from 'drizzle-orm/sqlite-core';

/**
 * FROZEN 13-TABLE SCHEMA (Rev 4).
 * Zero permanent biometric embeddings on `users`.
 * Strictly 6 active `attempts.status` states.
 * Do NOT modify on feature branches without a Lead PR approved by Yug.
 */

// 1. users (NO erpEmbeddingJson — ERP photo embedding is computed on-the-fly)
export const users = sqliteTable('users', {
  id: text('id').primaryKey(),
  role: text('role', { enum: ['STUDENT', 'PROFESSOR', 'ADMIN'] }).notNull(),
  enrollmentNo: text('enrollment_no').notNull().unique(),
  name: text('name').notNull(),
  email: text('email').notNull().unique(),
  passwordHash: text('password_hash').notNull(),
  dobSource: text('dob_source', { enum: ['ERP_VERIFIED', 'UNVERIFIED'] }).notNull(),
  isAdultVerified: integer('is_adult_verified', { mode: 'boolean' }).notNull(),
  erpPhotoPath: text('erp_photo_path'),
  erpPhotoSha256: text('erp_photo_sha256'),
  createdAt: integer('created_at').notNull(),
});

// 2. sessions
export const sessions = sqliteTable('sessions', {
  id: text('id').primaryKey(),
  userId: text('user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  tokenHash: text('token_hash').notNull().unique(),
  ipPrefix: text('ip_prefix').notNull(),
  userAgentHash: text('user_agent_hash').notNull(),
  createdAt: integer('created_at').notNull(),
  expiresAt: integer('expires_at').notNull(),
  revokedAt: integer('revoked_at'),
});

// 3. courses
export const courses = sqliteTable('courses', {
  id: text('id').primaryKey(),
  code: text('code').notNull().unique(),
  title: text('title').notNull(),
  professorId: text('professor_id')
    .notNull()
    .references(() => users.id),
});

// 4. enrollments
export const enrollments = sqliteTable(
  'enrollments',
  {
    courseId: text('course_id')
      .notNull()
      .references(() => courses.id, { onDelete: 'cascade' }),
    studentId: text('student_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
  },
  (table) => [primaryKey({ columns: [table.courseId, table.studentId] })],
);

// 5. exams
export const exams = sqliteTable('exams', {
  id: text('id').primaryKey(),
  courseId: text('course_id')
    .notNull()
    .references(() => courses.id, { onDelete: 'cascade' }),
  title: text('title').notNull(),
  status: text('status', { enum: ['DRAFT', 'PUBLISHED', 'ACTIVE', 'CLOSED'] }).notNull(),
  startsAt: integer('starts_at').notNull(),
  endsAt: integer('ends_at').notNull(),
  durationMin: integer('duration_min').notNull(),
  accessCodeHash: text('access_code_hash'),
  requireSeb: integer('require_seb', { mode: 'boolean' }).notNull().default(false),
  sebConfigKeyHash: text('seb_config_key_hash'),
  policyJson: text('policy_json').notNull().default('{}'),
  createdAt: integer('created_at').notNull(),
});

// 6. questions
export const questions = sqliteTable('questions', {
  id: text('id').primaryKey(),
  examId: text('exam_id')
    .notNull()
    .references(() => exams.id, { onDelete: 'cascade' }),
  orderIdx: integer('order_idx').notNull(),
  type: text('type', { enum: ['MCQ', 'FILL_BLANK', 'ONE_WORD', 'CODING'] }).notNull(),
  promptMarkdown: text('prompt_markdown').notNull(),
  optionsJson: text('options_json'),
  answerKeyJson: text('answer_key_json'), // strictly server-only
  starterCode: text('starter_code'),
  sampleTestsJson: text('sample_tests_json'), // visible to student
  hiddenTestsJson: text('hidden_tests_json'), // strictly server-only
  language: text('language', { enum: ['python'] }).notNull().default('python'),
  maxMarks: real('max_marks').notNull(),
  timeLimitMs: integer('time_limit_ms').notNull().default(3000),
});

// 7. attempts (strictly 6 active status states)
export const attempts = sqliteTable(
  'attempts',
  {
    id: text('id').primaryKey(),
    examId: text('exam_id')
      .notNull()
      .references(() => exams.id, { onDelete: 'cascade' }),
    studentId: text('student_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    status: text('status', {
      enum: ['CONSENTED', 'IN_PROGRESS', 'GRADING', 'GRADED', 'REVIEWED', 'FINALIZED'],
    }).notNull(),
    activeSessionId: text('active_session_id')
      .notNull()
      .references(() => sessions.id),
    beaconSecretHash: text('beacon_secret_hash'),
    questionOrderSeed: text('question_order_seed').notNull(),
    consentAcceptedAt: integer('consent_accepted_at').notNull(),
    consentVersion: text('consent_version').notNull(),
    consentIpHash: text('consent_ip_hash').notNull(),
    startedAt: integer('started_at'),
    endsAt: integer('ends_at'),
    submittedAt: integer('submitted_at'),
    enrollmentPhotoAssetId: text('enrollment_photo_asset_id'),
    enrollmentEmbeddingJson: text('enrollment_embedding_json'), // purged 24h after FINALIZED
    erpMatchCosine: real('erp_match_cosine'),
    serverMeanLuma: real('server_mean_luma'),
    enrolledDeviceId: text('enrolled_device_id'),
    baselineMetricsJson: text('baseline_metrics_json'),
    accommodationJson: text('accommodation_json').notNull().default('{}'),
    autoScore: real('auto_score'),
    finalScore: real('final_score'),
    triageBucket: text('triage_bucket', { enum: ['GREEN', 'AMBER', 'RED'] }),
    riskSummaryJson: text('risk_summary_json'),
    ruleVersion: text('rule_version').notNull().default('v1.0'),
    legalHold: integer('legal_hold', { mode: 'boolean' }).notNull().default(false),
    appealStatus: text('appeal_status', { enum: ['NONE', 'OPEN', 'RESOLVED'] })
      .notNull()
      .default('NONE'),
    appealNote: text('appeal_note'),
  },
  (table) => [uniqueIndex('attempts_exam_student_idx').on(table.examId, table.studentId)],
);

// 8. attempt_answers
export const attemptAnswers = sqliteTable(
  'attempt_answers',
  {
    id: text('id').primaryKey(),
    attemptId: text('attempt_id')
      .notNull()
      .references(() => attempts.id, { onDelete: 'cascade' }),
    questionId: text('question_id')
      .notNull()
      .references(() => questions.id, { onDelete: 'cascade' }),
    responseJson: text('response_json').notNull(),
    clientRevision: integer('client_revision').notNull().default(0),
    autoScore: real('auto_score'),
    updatedAt: integer('updated_at').notNull(),
  },
  (table) => [uniqueIndex('attempt_answers_attempt_question_idx').on(table.attemptId, table.questionId)],
);

// 9. coding_executions
export const codingExecutions = sqliteTable('coding_executions', {
  id: text('id').primaryKey(),
  attemptId: text('attempt_id')
    .notNull()
    .references(() => attempts.id, { onDelete: 'cascade' }),
  questionId: text('question_id')
    .notNull()
    .references(() => questions.id, { onDelete: 'cascade' }),
  kind: text('kind', { enum: ['SAMPLE', 'HIDDEN'] }).notNull(),
  sourceCode: text('source_code').notNull(),
  language: text('language').notNull().default('python'),
  status: text('status', { enum: ['QUEUED', 'RUNNING', 'DONE', 'ERROR'] }).notNull(),
  passedTests: integer('passed_tests').notNull().default(0),
  totalTests: integer('total_tests').notNull().default(0),
  weightedScore: real('weighted_score').notNull().default(0),
  verdict: text('verdict', { enum: ['AC', 'WA', 'TLE', 'RE', 'MLE', 'ERR'] }).notNull(),
  runtimeMs: integer('runtime_ms').notNull().default(0),
  stderrTruncated: text('stderr_truncated').notNull().default(''),
  executedAt: integer('executed_at').notNull(),
});

// 10. violation_events
export const violationEvents = sqliteTable(
  'violation_events',
  {
    id: text('id').primaryKey(),
    attemptId: text('attempt_id')
      .notNull()
      .references(() => attempts.id, { onDelete: 'cascade' }),
    seq: integer('seq').notNull(),
    source: text('source', { enum: ['CLIENT', 'SERVER'] }).notNull(),
    eventType: text('event_type').notNull(),
    severity: text('severity', { enum: ['HARD', 'SOFT', 'INFO'] }).notNull(),
    clientStartTs: integer('client_start_ts').notNull(),
    clientEndTs: integer('client_end_ts').notNull(),
    serverReceivedAt: integer('server_received_at').notNull(),
    durationMs: integer('duration_ms').notNull().default(0),
    peakConfidence: real('peak_confidence').notNull().default(0),
    rawMetricsJson: text('raw_metrics_json').notNull().default('{}'),
    isCorrelatedArtifact: integer('is_correlated_artifact', { mode: 'boolean' })
      .notNull()
      .default(false),
  },
  (table) => [
    uniqueIndex('violation_events_attempt_seq_idx').on(table.attemptId, table.seq),
    index('violation_events_attempt_severity_idx').on(table.attemptId, table.severity),
  ],
);

// 11. spot_checks
export const spotChecks = sqliteTable('spot_checks', {
  id: text('id').primaryKey(),
  attemptId: text('attempt_id')
    .notNull()
    .references(() => attempts.id, { onDelete: 'cascade' }),
  nonce: text('nonce').notNull().unique(),
  livenessType: text('liveness_type', { enum: ['SILENT_KEYFRAME', 'SCREEN_LUMINANCE'] }).notNull(),
  expectedParamsJson: text('expected_params_json').notNull().default('{}'),
  issuedAt: integer('issued_at').notNull(),
  deadlineAt: integer('deadline_at').notNull(),
  respondedAt: integer('responded_at'),
  serverFaceCount: integer('server_face_count'),
  serverCosineEnroll: real('server_cosine_enroll'),
  serverCosineErp: real('server_cosine_erp'),
  livenessDeltaFace: real('liveness_delta_face'),
  livenessDeltaBg: real('liveness_delta_bg'),
  status: text('status', { enum: ['PENDING', 'PASS', 'FAIL', 'MISSED'] }).notNull(),
  assetId: text('asset_id'),
});

// 12. evidence_assets
export const evidenceAssets = sqliteTable('evidence_assets', {
  id: text('id').primaryKey(),
  attemptId: text('attempt_id')
    .notNull()
    .references(() => attempts.id, { onDelete: 'cascade' }),
  eventId: text('event_id').references(() => violationEvents.id, { onDelete: 'set null' }),
  kind: text('kind', { enum: ['ENROLLMENT', 'EVENT', 'SPOT_CHECK'] }).notNull(),
  priorityRank: integer('priority_rank').notNull(),
  reason: text('reason').notNull(),
  storageKey: text('storage_key').notNull(),
  keyVersion: text('key_version').notNull().default('v1'),
  ivHex: text('iv_hex').notNull(),
  authTagHex: text('auth_tag_hex').notNull(),
  sha256: text('sha256').notNull(),
  sizeBytes: integer('size_bytes').notNull(),
  capturedAt: integer('captured_at').notNull(),
  expiresAt: integer('expires_at').notNull(),
  purgedAt: integer('purged_at'),
});

// 13. audit_actions (per-attempt SHA-256 hash chain; retained >= 1 year per DPDP Rule 8)
export const auditActions = sqliteTable('audit_actions', {
  id: text('id').primaryKey(),
  attemptId: text('attempt_id')
    .notNull()
    .references(() => attempts.id, { onDelete: 'cascade' }),
  actorId: text('actor_id')
    .notNull()
    .references(() => users.id),
  actionType: text('action_type').notNull(),
  note: text('note').notNull().default(''),
  marksBefore: real('marks_before'),
  marksAfter: real('marks_after'),
  evidenceSha256Json: text('evidence_sha256_json').notNull().default('[]'),
  prevHash: text('prev_hash').notNull(),
  entryHash: text('entry_hash').notNull(),
  createdAt: integer('created_at').notNull(),
});
