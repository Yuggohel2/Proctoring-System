import type { FastifyPluginAsync } from 'fastify';

/** Owned by Yug — M1: /api/erp/courses, /api/erp/courses/:courseId/exams */
export const erpRoutes: FastifyPluginAsync = async (app) => {
  const notImpl = async (_req: unknown, reply: { code: (n: number) => { send: (b: unknown) => unknown } }) =>
    reply.code(501).send({ error: 'NOT_IMPLEMENTED', owner: 'Yug' });

  app.get('/api/erp/courses', notImpl);
  app.get('/api/erp/courses/:courseId/exams', notImpl);
};
