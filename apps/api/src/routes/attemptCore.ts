import type { FastifyPluginAsync } from 'fastify';

/** Owned by Yug — M1: consent, questions, sync, answers, beacon-flush, submit, result, appeal */
export const attemptCoreRoutes: FastifyPluginAsync = async (app) => {
  const notImpl = async (_req: unknown, reply: { code: (n: number) => { send: (b: unknown) => unknown } }) =>
    reply.code(501).send({ error: 'NOT_IMPLEMENTED', owner: 'Yug' });

  app.post('/api/exams/:examId/attempts/consent', notImpl);
  app.get('/api/attempts/:id/questions', notImpl);
  app.get('/api/attempts/:id/sync', notImpl);
  app.put('/api/attempts/:id/answers', notImpl);
  app.post('/api/attempts/:id/beacon-flush', notImpl);
  app.post('/api/attempts/:id/submit', notImpl);
  app.get('/api/attempts/:id/result', notImpl);
  app.post('/api/attempts/:id/appeal', notImpl);
};
