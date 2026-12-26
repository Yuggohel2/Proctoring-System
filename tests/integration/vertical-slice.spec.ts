import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { buildServer } from '../../apps/api/src/server.js';
import { loadEnv } from '../../apps/api/src/env.js';

/**
 * Owned by Yug — Un-mocked cross-boundary E2E vertical slice gate.
 * M0 checks server boot + real SQLite WAL + /api/health.
 * M1+ expands to full Login -> Consent -> Enroll -> MCQ+Coding -> Docker -> Submit -> Evidence Card -> Finalize.
 */
describe('Integration: Vertical Slice Gate (Un-Mocked)', () => {
  it('M0 smoke: boots Fastify with real SQLite WAL and returns 200 on /api/health', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proctor-int-'));
    const env = loadEnv({
      NODE_ENV: 'test',
      SQLITE_DB_PATH: path.join(tmpDir, 'int.db'),
      EVIDENCE_DIR: path.join(tmpDir, 'evidence'),
    });

    const ctx = await buildServer({ env });
    try {
      const res = await ctx.app.inject({ method: 'GET', url: '/api/health' });
      expect(res.statusCode).toBe(200);
      const body = res.json() as { ok: boolean; service: string };
      expect(body.ok).toBe(true);
      expect(body.service).toBe('proctoring-api');
    } finally {
      await ctx.app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
