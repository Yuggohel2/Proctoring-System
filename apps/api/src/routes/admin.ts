import type { FastifyPluginAsync } from 'fastify';

/** Owned by Mitansh — M2: /api/admin/audit-verify/:attemptId */
export const adminRoutes: FastifyPluginAsync = async (app) => {
  const notImpl = async (_req: unknown, reply: { code: (n: number) => { send: (b: unknown) => unknown } }) =>
    reply.code(501).send({ error: 'NOT_IMPLEMENTED', owner: 'Mitansh' });

  app.get('/api/admin/audit-verify/:attemptId', notImpl);
};
