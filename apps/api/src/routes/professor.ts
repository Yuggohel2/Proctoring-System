
import type { FastifyPluginAsync } from 'fastify';

import type { AppDatabase, SqliteConnection } from '../db/index.js';
import type { SecurityHelpers } from '../plugins/security.js';
import type { EvidenceStorageService } from '../contracts/mlAndTriage.js';
import type { AppendAuditActionSync } from '../contracts/codingAndAudit.js';

import { rateLimitKeyBySessionOrIp } from '../plugins/security.js';

export interface ProfessorRouteOptions {
  db?: AppDatabase;
  sqlite?: SqliteConnection;
  security?: SecurityHelpers;
  evidenceStorage?: EvidenceStorageService;
  appendAuditActionSync?: AppendAuditActionSync;
  nowFn?: () => number;
}

/**
 * CSV formula-injection protection.
 * Prefixes dangerous cells before RFC 4180 quoting.
 */
export function sanitizeCsvCell(value: unknown): string {
  const cell = value == null ? '' : String(value);

  const safeCell = /^[=+\-@\t\r]/.test(cell)
    ? `'${cell}`
    : cell;

  if (/[",\r\n]/.test(safeCell)) {
    return `"${safeCell.replace(/"/g, '""')}"`;
  }

  return safeCell;
}

/** Owned by Mitansh — M1/M2: Professor routes */
export const professorRoutes: FastifyPluginAsync<ProfessorRouteOptions> =
  async (app, opts) => {
    // Preserve compatibility with existing server registration.
    if (!opts.db || !opts.sqlite || !opts.security) {
      const notReady = async (
        _request: unknown,
        reply: {
          code: (status: number) => {
            send: (body: unknown) => unknown;
          };
        },
      ) =>
        reply.code(501).send({
          error: 'NOT_IMPLEMENTED',
          owner: 'Mitansh',
        });

      app.post('/api/professor/exams', notReady);
      app.put('/api/professor/exams/:id/questions', notReady);
      app.put(
        '/api/professor/exams/:id/accommodations/:studentId',
        notReady,
      );
      app.get('/api/professor/exams/:id/triage', notReady);
      app.post('/api/professor/exams/:id/finalize', notReady);
      app.get('/api/professor/attempts/:id/evidence-card', notReady);
      app.get('/api/professor/evidence/:assetId', notReady);
      app.post('/api/professor/attempts/:id/decision', notReady);

      app.get('/api/professor/exams/:id/export.csv', notReady);

      return;
    }

    const sqlite = opts.sqlite;
    const security = opts.security;

    // GET /api/professor/exams/:id/export.csv
    app.get<{ Params: { id: string } }>(
      '/api/professor/exams/:id/export.csv',
      {
        preHandler: [
          security.requireAuth,
          security.requireRole('PROFESSOR', 'ADMIN'),
        ],
        config: {
          rateLimit: {
            max: 10,
            timeWindow: '1 minute',
            keyGenerator: rateLimitKeyBySessionOrIp,
          },
        },
      },
      async (request, reply) => {
        const examId = request.params.id;

        // Verify that the exam exists and retrieve its course owner.
        const exam = sqlite
          .prepare(`
            SELECT
              exams.id,
              courses.professor_id AS professorId
            FROM exams
            INNER JOIN courses
              ON courses.id = exams.course_id
            WHERE exams.id = ?
          `)
          .get(examId) as
          | {
              id: string;
              professorId: string;
            }
          | undefined;

        if (!exam) {
          return reply.code(404).send({
            error: 'EXAM_NOT_FOUND',
          });
        }

        // Professors can export only exams belonging to their courses.
        // Administrators can export any exam.
        if (
          request.authUser!.role !== 'ADMIN' &&
          exam.professorId !== request.authUser!.id
        ) {
          return reply.code(403).send({
            error: 'FORBIDDEN',
          });
        }

        // Retrieve student results without exposing private answer data.
        const rows = sqlite
          .prepare(`
            SELECT
              users.enrollment_no AS enrollmentNo,
              users.name AS studentName,
              attempts.status AS status,
              attempts.auto_score AS autoScore,
              attempts.final_score AS finalScore,
              attempts.triage_bucket AS triageBucket,
              attempts.appeal_status AS appealStatus
            FROM attempts
            INNER JOIN users
              ON users.id = attempts.student_id
            WHERE attempts.exam_id = ?
            ORDER BY users.enrollment_no ASC
          `)
          .all(examId) as Array<{
            enrollmentNo: string;
            studentName: string;
            status: string;
            autoScore: number | null;
            finalScore: number | null;
            triageBucket: string | null;
            appealStatus: string | null;
          }>;

        const headers = [
          'Enrollment No',
          'Student Name',
          'Status',
          'Auto Score',
          'Final Score',
          'Triage',
          'Appeal Status',
        ];

        const csvRows = rows.map((row) => [
          row.enrollmentNo,
          row.studentName,
          row.status,
          row.autoScore,
          row.finalScore,
          row.triageBucket,
          row.appealStatus,
        ]);

        const csv = [
          headers.map(sanitizeCsvCell).join(','),
          ...csvRows.map((row) =>
            row.map(sanitizeCsvCell).join(','),
          ),
        ].join('\r\n');

        const safeExamId = examId.replace(/[^a-zA-Z0-9_-]/g, '_');

        return reply
          .header('Content-Type', 'text/csv; charset=utf-8')
          .header(
            'Content-Disposition',
            `attachment; filename="exam-${safeExamId}-results.csv"`,
          )
          .send(csv);
      },
    );
  };
