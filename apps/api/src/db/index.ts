import fs from 'node:fs';
import path from 'node:path';
import Database from 'better-sqlite3';
import { drizzle } from 'drizzle-orm/better-sqlite3';
import * as schema from './schema.js';

const INIT_SQL = `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK(role IN ('STUDENT', 'PROFESSOR', 'ADMIN')),
  enrollment_no TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  dob_source TEXT NOT NULL CHECK(dob_source IN ('ERP_VERIFIED', 'UNVERIFIED')),
  is_adult_verified INTEGER NOT NULL,
  erp_photo_path TEXT,
  erp_photo_sha256 TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  ip_prefix TEXT NOT NULL,
  user_agent_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS courses (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  professor_id TEXT NOT NULL REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS enrollments (
  course_id TEXT NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
  student_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (course_id, student_id)
);

CREATE TABLE IF NOT EXISTS exams (
  id TEXT PRIMARY KEY,
  course_id TEXT NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('DRAFT', 'PUBLISHED', 'ACTIVE', 'CLOSED')),
  starts_at INTEGER NOT NULL,
  ends_at INTEGER NOT NULL,
  duration_min INTEGER NOT NULL,
  access_code_hash TEXT,
  require_seb INTEGER NOT NULL DEFAULT 0,
  seb_config_key_hash TEXT,
  policy_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS questions (
  id TEXT PRIMARY KEY,
  exam_id TEXT NOT NULL REFERENCES exams(id) ON DELETE CASCADE,
  order_idx INTEGER NOT NULL,
  type TEXT NOT NULL CHECK(type IN ('MCQ', 'FILL_BLANK', 'ONE_WORD', 'CODING')),
  prompt_markdown TEXT NOT NULL,
  options_json TEXT,
  answer_key_json TEXT,
  starter_code TEXT,
  sample_tests_json TEXT,
  hidden_tests_json TEXT,
  language TEXT NOT NULL DEFAULT 'python' CHECK(language IN ('python')),
  max_marks REAL NOT NULL,
  time_limit_ms INTEGER NOT NULL DEFAULT 3000
);

CREATE TABLE IF NOT EXISTS attempts (
  id TEXT PRIMARY KEY,
  exam_id TEXT NOT NULL REFERENCES exams(id) ON DELETE CASCADE,
  student_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK(status IN ('CONSENTED', 'IN_PROGRESS', 'GRADING', 'GRADED', 'REVIEWED', 'FINALIZED')),
  active_session_id TEXT NOT NULL REFERENCES sessions(id),
  beacon_secret_hash TEXT,
  question_order_seed TEXT NOT NULL,
  consent_accepted_at INTEGER NOT NULL,
  consent_version TEXT NOT NULL,
  consent_ip_hash TEXT NOT NULL,
  started_at INTEGER,
  ends_at INTEGER,
  submitted_at INTEGER,
  enrollment_photo_asset_id TEXT,
  enrollment_embedding_json TEXT,
  erp_match_cosine REAL,
  server_mean_luma REAL,
  enrolled_device_id TEXT,
  baseline_metrics_json TEXT,
  accommodation_json TEXT NOT NULL DEFAULT '{}',
  auto_score REAL,
  final_score REAL,
  triage_bucket TEXT CHECK(triage_bucket IN ('GREEN', 'AMBER', 'RED')),
  risk_summary_json TEXT,
  rule_version TEXT NOT NULL DEFAULT 'v1.0',
  legal_hold INTEGER NOT NULL DEFAULT 0,
  appeal_status TEXT NOT NULL DEFAULT 'NONE' CHECK(appeal_status IN ('NONE', 'OPEN', 'RESOLVED')),
  appeal_note TEXT,
  UNIQUE(exam_id, student_id)
);

CREATE TABLE IF NOT EXISTS attempt_answers (
  id TEXT PRIMARY KEY,
  attempt_id TEXT NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
  question_id TEXT NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
  response_json TEXT NOT NULL,
  client_revision INTEGER NOT NULL DEFAULT 0,
  auto_score REAL,
  updated_at INTEGER NOT NULL,
  UNIQUE(attempt_id, question_id)
);

CREATE TABLE IF NOT EXISTS coding_executions (
  id TEXT PRIMARY KEY,
  attempt_id TEXT NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
  question_id TEXT NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('SAMPLE', 'HIDDEN')),
  source_code TEXT NOT NULL,
  language TEXT NOT NULL DEFAULT 'python',
  status TEXT NOT NULL CHECK(status IN ('QUEUED', 'RUNNING', 'DONE', 'ERROR')),
  passed_tests INTEGER NOT NULL DEFAULT 0,
  total_tests INTEGER NOT NULL DEFAULT 0,
  weighted_score REAL NOT NULL DEFAULT 0,
  verdict TEXT NOT NULL CHECK(verdict IN ('AC', 'WA', 'TLE', 'RE', 'MLE', 'ERR')),
  runtime_ms INTEGER NOT NULL DEFAULT 0,
  stderr_truncated TEXT NOT NULL DEFAULT '',
  executed_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS violation_events (
  id TEXT PRIMARY KEY,
  attempt_id TEXT NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  source TEXT NOT NULL CHECK(source IN ('CLIENT', 'SERVER')),
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('HARD', 'SOFT', 'INFO')),
  client_start_ts INTEGER NOT NULL,
  client_end_ts INTEGER NOT NULL,
  server_received_at INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  peak_confidence REAL NOT NULL DEFAULT 0,
  raw_metrics_json TEXT NOT NULL DEFAULT '{}',
  is_correlated_artifact INTEGER NOT NULL DEFAULT 0,
  UNIQUE(attempt_id, seq)
);

CREATE INDEX IF NOT EXISTS violation_events_attempt_severity_idx
  ON violation_events(attempt_id, severity);

CREATE TABLE IF NOT EXISTS spot_checks (
  id TEXT PRIMARY KEY,
  attempt_id TEXT NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
  nonce TEXT NOT NULL UNIQUE,
  liveness_type TEXT NOT NULL CHECK(liveness_type IN ('SILENT_KEYFRAME', 'SCREEN_LUMINANCE')),
  expected_params_json TEXT NOT NULL DEFAULT '{}',
  issued_at INTEGER NOT NULL,
  deadline_at INTEGER NOT NULL,
  responded_at INTEGER,
  server_face_count INTEGER,
  server_cosine_enroll REAL,
  server_cosine_erp REAL,
  liveness_delta_face REAL,
  liveness_delta_bg REAL,
  status TEXT NOT NULL CHECK(status IN ('PENDING', 'PASS', 'FAIL', 'MISSED')),
  asset_id TEXT
);

CREATE TABLE IF NOT EXISTS evidence_assets (
  id TEXT PRIMARY KEY,
  attempt_id TEXT NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
  event_id TEXT REFERENCES violation_events(id) ON DELETE SET NULL,
  kind TEXT NOT NULL CHECK(kind IN ('ENROLLMENT', 'EVENT', 'SPOT_CHECK')),
  priority_rank INTEGER NOT NULL,
  reason TEXT NOT NULL,
  storage_key TEXT NOT NULL,
  key_version TEXT NOT NULL DEFAULT 'v1',
  iv_hex TEXT NOT NULL,
  auth_tag_hex TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  captured_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  purged_at INTEGER
);

CREATE TABLE IF NOT EXISTS audit_actions (
  id TEXT PRIMARY KEY,
  attempt_id TEXT NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
  actor_id TEXT NOT NULL REFERENCES users(id),
  action_type TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  marks_before REAL,
  marks_after REAL,
  evidence_sha256_json TEXT NOT NULL DEFAULT '[]',
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
`;

export function openDatabase(dbPath: string) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const sqlite = new Database(dbPath);
  sqlite.pragma('journal_mode = WAL');
  sqlite.pragma('synchronous = NORMAL');
  sqlite.pragma('busy_timeout = 5000');
  sqlite.pragma('foreign_keys = ON');
  sqlite.exec(INIT_SQL);

  const db = drizzle(sqlite, { schema });
  return { sqlite, db };
}

export type AppDatabase = ReturnType<typeof openDatabase>['db'];
export type SqliteConnection = ReturnType<typeof openDatabase>['sqlite'];
