import type { FastifyPluginAsync } from 'fastify';

/** Owned by Nisharg — M1/M2: enroll, heartbeat, spot-check, evidence */
export const proctoringRoutes: FastifyPluginAsync = async (app) => {
  const notImpl = async (_req: unknown, reply: { code: (n: number) => { send: (b: unknown) => unknown } }) =>
    reply.code(501).send({ error: 'NOT_IMPLEMENTED', owner: 'Nisharg' });

  app.post('/api/attempts/:id/enroll', notImpl);
  app.post('/api/attempts/:id/heartbeat', notImpl);
  app.post('/api/attempts/:id/spot-check', notImpl);
  app.put('/api/attempts/:id/evidence', notImpl);
};
