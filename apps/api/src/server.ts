import Fastify, { type FastifyInstance } from 'fastify';
import {
  type AppendAuditActionSync,
  type CodeExecutionAdapter,
  createDevCodingAndAuditStubs,
} from './contracts/codingAndAudit.js';
import {
  type EvaluateAttemptSync,
  type EvidenceStorageService,
  type HeartbeatNonceStore,
  type ServerFaceVerifier,
  createDevMlAndTriageStubs,
} from './contracts/mlAndTriage.js';
import { type AppDatabase, type SqliteConnection, openDatabase } from './db/index.js';
import { type AppEnv, loadEnv } from './env.js';
import { registerSecurityPlugins } from './plugins/security.js';
import { adminRoutes } from './routes/admin.js';
import { attemptCoreRoutes } from './routes/attemptCore.js';
import { authRoutes } from './routes/auth.js';
import { codingRoutes } from './routes/coding.js';
import { erpRoutes } from './routes/erp.js';
import { proctoringRoutes } from './routes/proctoring.js';
import { professorRoutes } from './routes/professor.js';

export interface ServerDeps {
  env?: AppEnv;
  codeRunner?: CodeExecutionAdapter;
  appendAuditActionSync?: AppendAuditActionSync;
  faceVerifier?: ServerFaceVerifier;
  evaluateAttemptSync?: EvaluateAttemptSync;
  evidenceStorage?: EvidenceStorageService;
  nonceStore?: HeartbeatNonceStore;
}

export interface ServerContext {
  app: FastifyInstance;
  db: AppDatabase;
  sqlite: SqliteConnection;
  env: AppEnv;
  deps: {
    codeRunner: CodeExecutionAdapter;
    appendAuditActionSync: AppendAuditActionSync;
    faceVerifier: ServerFaceVerifier;
    evaluateAttemptSync: EvaluateAttemptSync;
    evidenceStorage: EvidenceStorageService;
    nonceStore: HeartbeatNonceStore;
  };
}

export async function buildServer(overrides: ServerDeps = {}): Promise<ServerContext> {
  const env = overrides.env ?? loadEnv();
  const { db, sqlite } = openDatabase(env.SQLITE_DB_PATH);

  const codingStubs = createDevCodingAndAuditStubs();
  const mlStubs = createDevMlAndTriageStubs();

  const deps = {
    codeRunner: overrides.codeRunner ?? codingStubs.codeRunner,
    appendAuditActionSync: overrides.appendAuditActionSync ?? codingStubs.appendAuditActionSync,
    faceVerifier: overrides.faceVerifier ?? mlStubs.faceVerifier,
    evaluateAttemptSync: overrides.evaluateAttemptSync ?? mlStubs.evaluateAttemptSync,
    evidenceStorage: overrides.evidenceStorage ?? mlStubs.evidenceStorage,
    nonceStore: overrides.nonceStore ?? mlStubs.nonceStore,
  };

  const app = Fastify({
    logger: env.NODE_ENV !== 'test',
    trustProxy: env.TRUST_PROXY,
    bodyLimit: 256 * 1024, // accommodates base64 WebP tint pairs + JSON overhead
  });

  await registerSecurityPlugins(app, env);

  app.get('/api/health', async () => ({
    ok: true,
    service: 'proctoring-api',
    timestamp: Date.now(),
  }));

  await app.register(authRoutes);
  await app.register(erpRoutes);
  await app.register(attemptCoreRoutes);
  await app.register(proctoringRoutes);
  await app.register(codingRoutes);
  await app.register(professorRoutes);
  await app.register(adminRoutes);

  app.addHook('onClose', async () => {
    sqlite.close();
  });

  return { app, db, sqlite, env, deps };
}
