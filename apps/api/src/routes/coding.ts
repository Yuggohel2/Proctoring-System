import type { FastifyPluginAsync } from 'fastify';

/** Owned by Mitansh — M1: /api/attempts/:id/run-sample via DockerEphemeralRunner */
export const codingRoutes: FastifyPluginAsync = async (app) => {
  const notImpl = async (_req: unknown, reply: { code: (n: number) => { send: (b: unknown) => unknown } }) =>
    reply.code(501).send({ error: 'NOT_IMPLEMENTED', owner: 'Mitansh' });

  app.post('/api/attempts/:id/run-sample', notImpl);
};
