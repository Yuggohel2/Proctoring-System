import type { FastifyPluginAsync } from 'fastify';

/** Owned by Yug — M1: /api/auth/login, /api/auth/logout, /api/auth/me */
export const authRoutes: FastifyPluginAsync = async (app) => {
  const notImpl = async (_req: unknown, reply: { code: (n: number) => { send: (b: unknown) => unknown } }) =>
    reply.code(501).send({ error: 'NOT_IMPLEMENTED', owner: 'Yug' });

  app.post('/api/auth/login', notImpl);
  app.post('/api/auth/logout', notImpl);
  app.get('/api/auth/me', notImpl);
};
