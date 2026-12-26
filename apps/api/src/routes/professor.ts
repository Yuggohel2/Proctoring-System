import type { FastifyPluginAsync } from 'fastify';

/** Owned by Mitansh — M1/M2: Professor exam authoring, triage, finalize, evidence card & CSV */
export const professorRoutes: FastifyPluginAsync = async (app) => {
  const notImpl = async (_req: unknown, reply: { code: (n: number) => { send: (b: unknown) => unknown } }) =>
    reply.code(501).send({ error: 'NOT_IMPLEMENTED', owner: 'Mitansh' });

  app.post('/api/professor/exams', notImpl);
  app.put('/api/professor/exams/:id/questions', notImpl);
  app.put('/api/professor/exams/:id/accommodations/:studentId', notImpl);
  app.get('/api/professor/exams/:id/triage', notImpl);
  app.post('/api/professor/exams/:id/finalize', notImpl);
  app.get('/api/professor/attempts/:id/evidence-card', notImpl);
  app.get('/api/professor/evidence/:assetId', notImpl);
  app.post('/api/professor/attempts/:id/decision', notImpl);
  app.get('/api/professor/exams/:id/export.csv', notImpl);
};
