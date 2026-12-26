import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { openDatabase } from '../index.js';

const EXPECTED_TABLES = [
  'attempt_answers',
  'attempts',
  'audit_actions',
  'coding_executions',
  'courses',
  'enrollments',
  'evidence_assets',
  'exams',
  'questions',
  'sessions',
  'spot_checks',
  'users',
  'violation_events',
];

describe('SQLite WAL schema (real better-sqlite3)', () => {
  it('enables WAL + foreign_keys, creates all 13 tables, and keeps zero biometric embeddings in users', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proctor-schema-'));
    const dbPath = path.join(tmpDir, 'test.db');
    const { sqlite } = openDatabase(dbPath);

    try {
      expect(sqlite.pragma('journal_mode', { simple: true })).toBe('wal');
      expect(sqlite.pragma('foreign_keys', { simple: true })).toBe(1);

      const rows = sqlite
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .all() as Array<{ name: string }>;
      expect(rows.map((r) => r.name)).toEqual(EXPECTED_TABLES);

      const userCols = sqlite.pragma('table_info(users)') as Array<{ name: string }>;
      expect(userCols.map((c) => c.name)).not.toContain('erp_embedding_json');
      expect(userCols.map((c) => c.name)).not.toContain('erpEmbeddingJson');

      // Verify FK enforcement rejects orphaned session
      expect(() =>
        sqlite
          .prepare(
            "INSERT INTO sessions (id, user_id, token_hash, ip_prefix, user_agent_hash, created_at, expires_at) VALUES ('s1', 'missing-user', 'h1', '127.0', 'ua', 1, 2)",
          )
          .run(),
      ).toThrow(/FOREIGN KEY/);
    } finally {
      sqlite.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
