
import type { FastifyPluginAsync } from 'fastify';
import type { AppDatabase, SqliteConnection } from '../db/index.js';
import type { SecurityHelpers } from '../plugins/security.js';
import type { EvidenceStorageService } from '../contracts/mlAndTriage.js';
import { createAuditChainService } from '../services/auditChain.js';
import { rateLimitKeyBySessionOrIp } from '../plugins/security.js';

export interface AdminRouteOptions {
  db?: AppDatabase;
  sqlite?: SqliteConnection;
  security?: SecurityHelpers;
  evidenceStorage?: EvidenceStorageService;
}

/** Owned by Mitansh — M2: /api/admin/audit-verify/:attemptId */
export const adminRoutes: FastifyPluginAsync<AdminRouteOptions> = async (
  app,
  opts,
) => {
  // Preserve M0 compatibility when dependencies are not injected.
  if (!opts.sqlite || !opts.security) {
    app.get('/api/admin/audit-verify/:attemptId', async (_req, reply) =>
      reply.code(501).send({
        error: 'NOT_IMPLEMENTED',
        owner: 'Mitansh',
      }),
    );
    return;
  }

  const auditService = createAuditChainService(opts.sqlite);

  app.get<{ Params: { attemptId: string } }>(
    '/api/admin/audit-verify/:attemptId',
    {
      preHandler: [
        opts.security.requireAuth,
        opts.security.requireRole('PROFESSOR', 'ADMIN'),
      ],
      config: {
        rateLimit: {
          max: 30,
          timeWindow: '1 minute',
          keyGenerator: rateLimitKeyBySessionOrIp,
        },
      },
    },
    async (request, reply) => {
      const { attemptId } = request.params;

      if (!attemptId.trim()) {
        return reply.code(400).send({
          error: 'INVALID_ATTEMPT_ID',
        });
      }

      const attempt = opts.sqlite!.prepare(`
        SELECT
          attempts.id,
          courses.professor_id AS professorId
        FROM attempts
        INNER JOIN exams ON exams.id = attempts.exam_id
        INNER JOIN courses ON courses.id = exams.course_id
        WHERE attempts.id = ?
      `).get(attemptId) as
        | { id: string; professorId: string }
        | undefined;

      if (!attempt) {
        return reply.code(404).send({
          error: 'ATTEMPT_NOT_FOUND',
        });
      }

      // Professors may verify only attempts belonging to their courses.
      if (
        request.authUser!.role !== 'ADMIN' &&
        attempt.professorId !== request.authUser!.id
      ) {
        return reply.code(403).send({
          error: 'FORBIDDEN',
        });
      }

      const result = auditService.verifyAuditChain(attemptId);

      return reply.code(200).send(result);
    },
  );
};
