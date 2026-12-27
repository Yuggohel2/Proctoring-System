import { CourseSummarySchema, ERROR_CODES, ExamSummarySchema } from '@proctor/shared';
import { and, eq, inArray } from 'drizzle-orm';
import type { FastifyPluginAsync } from 'fastify';
import type { AppDatabase } from '../db/index.js';
import { courses, enrollments, exams } from '../db/schema.js';
import { type SecurityHelpers, rateLimitKeyBySessionOrIp } from '../plugins/security.js';

export interface ErpRoutesOptions {
  db?: AppDatabase;
  security?: SecurityHelpers;
}

/** Owned by Yug — M1: /api/erp/courses, /api/erp/courses/:courseId/exams */
export const erpRoutes: FastifyPluginAsync<ErpRoutesOptions> = async (app, opts) => {
  if (!opts.db || !opts.security) {
    const notImpl = async (
      _req: unknown,
      reply: { code: (n: number) => { send: (b: unknown) => unknown } },
    ) => reply.code(501).send({ error: ERROR_CODES.NOT_IMPLEMENTED, owner: 'Yug' });

    app.get('/api/erp/courses', notImpl);
    app.get('/api/erp/courses/:courseId/exams', notImpl);
    return;
  }

  const db = opts.db;
  const security = opts.security;

  app.get(
    '/api/erp/courses',
    {
      preHandler: [security.requireAuth, security.requireRole('STUDENT')],
      config: { rateLimit: { max: 60, timeWindow: '1 minute', keyGenerator: rateLimitKeyBySessionOrIp } },
    },
    async (req) => {
      const rows = db
        .select({
          id: courses.id,
          code: courses.code,
          title: courses.title,
        })
        .from(enrollments)
        .innerJoin(courses, eq(enrollments.courseId, courses.id))
        .where(eq(enrollments.studentId, req.authUser!.id))
        .all();

      return rows.map((row) => CourseSummarySchema.parse(row));
    },
  );

  app.get<{ Params: { courseId: string } }>(
    '/api/erp/courses/:courseId/exams',
    {
      preHandler: [security.requireAuth, security.requireRole('STUDENT')],
      config: { rateLimit: { max: 60, timeWindow: '1 minute', keyGenerator: rateLimitKeyBySessionOrIp } },
    },
    async (req, reply) => {
      const enrolled = db
        .select({ courseId: enrollments.courseId })
        .from(enrollments)
        .where(
          and(
            eq(enrollments.courseId, req.params.courseId),
            eq(enrollments.studentId, req.authUser!.id),
          ),
        )
        .get();

      if (!enrolled) {
        return reply.code(403).send({
          error: ERROR_CODES.FORBIDDEN,
          message: 'Student is not enrolled in this course',
        });
      }

      const rows = db
        .select({
          id: exams.id,
          courseId: exams.courseId,
          title: exams.title,
          status: exams.status,
          startsAt: exams.startsAt,
          endsAt: exams.endsAt,
          durationMin: exams.durationMin,
          requireSeb: exams.requireSeb,
          accessCodeHash: exams.accessCodeHash,
        })
        .from(exams)
        .where(
          and(
            eq(exams.courseId, req.params.courseId),
            inArray(exams.status, ['PUBLISHED', 'ACTIVE']),
          ),
        )
        .all();

      return rows.map((row) =>
        ExamSummarySchema.parse({
          id: row.id,
          courseId: row.courseId,
          title: row.title,
          status: row.status,
          startsAt: row.startsAt,
          endsAt: row.endsAt,
          durationMin: row.durationMin,
          requireSeb: Boolean(row.requireSeb),
          requiresAccessCode: Boolean(row.accessCodeHash),
        }),
      );
    },
  );
};
