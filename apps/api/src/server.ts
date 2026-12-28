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
} from './contracts/mlAndTriage.js';
import { type AppDatabase, type SqliteConnection, openDatabase } from './db/index.js';
import { type AppEnv, loadEnv } from './env.js';
import { type SecurityHelpers, createSecurityHelpers, registerSecurityPlugins } from './plugins/security.js';
import { adminRoutes } from './routes/admin.js';
import { attemptCoreRoutes } from './routes/attemptCore.js';
import { authRoutes } from './routes/auth.js';
import { codingRoutes } from './routes/coding.js';
import { erpRoutes } from './routes/erp.js';
import { proctoringRoutes } from './routes/proctoring.js';
import { professorRoutes } from './routes/professor.js';
import { startAutoSubmitSweeper } from './services/autoSubmitSweeper.js';
import { createDpdpPurgeCron } from './services/dpdpPurgeCron.js';
import { createServerFaceVerifier } from './services/serverFaceVerifier.js';
import { createHeartbeatNonceStore } from './services/spotCheckScheduler.js';
import { createEvidenceStorageService } from './services/storage.js';
import { createTriageEvaluator } from './services/triageEvaluator.js';

export interface BuildServerOptions {
  db?: AppDatabase;
  sqlite?: SqliteConnection;
  env?: AppEnv;
  nowFn?: () => number;
  faceVerifier?: ServerFaceVerifier;
  evidenceStorage?: EvidenceStorageService;
  nonceStore?: HeartbeatNonceStore;
  heartbeatSeqStore?: Map<string, number>;
  codeRunner?: CodeExecutionAdapter;
  appendAuditActionSync?: AppendAuditActionSync;
  evaluateAttemptSync?: EvaluateAttemptSync;
  enableSweeper?: boolean;
}

export type ServerDeps = BuildServerOptions;

export interface ServerContext {
  app: FastifyInstance;
  db: AppDatabase;
  sqlite: SqliteConnection;
  env: AppEnv;
  security: SecurityHelpers;
  heartbeatSeqStore: Map<string, number>;
  deps: {
    codeRunner: CodeExecutionAdapter;
    appendAuditActionSync: AppendAuditActionSync;
    faceVerifier: ServerFaceVerifier;
    evaluateAttemptSync: EvaluateAttemptSync;
    evidenceStorage: EvidenceStorageService;
    nonceStore: HeartbeatNonceStore;
  };
}

export async function buildServer(overrides: BuildServerOptions = {}): Promise<ServerContext> {
  const env = overrides.env ?? loadEnv();
  const nowFn = overrides.nowFn ?? (() => Date.now());
  const ownsSqlite = !overrides.db || !overrides.sqlite;
  const opened = ownsSqlite ? openDatabase(env.SQLITE_DB_PATH) : null;
  const db = overrides.db ?? opened!.db;
  const sqlite = overrides.sqlite ?? opened!.sqlite;

  const codingStubs =
    !overrides.codeRunner || !overrides.appendAuditActionSync
      ? createDevCodingAndAuditStubs()
      : null;

  const deps = {
    codeRunner: overrides.codeRunner ?? codingStubs!.codeRunner,
    appendAuditActionSync: overrides.appendAuditActionSync ?? codingStubs!.appendAuditActionSync,
    faceVerifier:
      overrides.faceVerifier ??
      createServerFaceVerifier({ maxConcurrentJobs: env.MAX_CONCURRENT_ML_JOBS }),
    evaluateAttemptSync: overrides.evaluateAttemptSync ?? createTriageEvaluator({ db, nowFn }),
    evidenceStorage:
      overrides.evidenceStorage ??
      createEvidenceStorageService({
        db,
        sqlite,
        evidenceDir: env.EVIDENCE_DIR,
        encKeyV1Hex: env.EVIDENCE_ENC_KEY_V1,
        nowFn,
      }),
    nonceStore:
      overrides.nonceStore ??
      createHeartbeatNonceStore({ hmacSecret: env.BEACON_HMAC_SECRET, nowFn }),
  };

  const heartbeatSeqStore = overrides.heartbeatSeqStore ?? new Map<string, number>();
  const security = createSecurityHelpers({ db, sqlite, env, nowFn });

  const app = Fastify({
    logger: env.NODE_ENV !== 'test',
    trustProxy: env.TRUST_PROXY,
    bodyLimit: 256 * 1024, // accommodates base64 WebP tint pairs + JSON overhead
  });

  await registerSecurityPlugins(app, env);

  app.get('/api/health', async () => ({
    ok: true,
    service: 'proctoring-api',
    timestamp: nowFn(),
  }));

  await app.register(authRoutes, { db, sqlite, env, security, nowFn });
  await app.register(erpRoutes, { db, security });
  await app.register(attemptCoreRoutes, {
    db,
    sqlite,
    env,
    security,
    nonceStore: deps.nonceStore,
    heartbeatSeqStore,
    codeRunner: deps.codeRunner,
    evaluateAttemptSync: deps.evaluateAttemptSync,
    nowFn,
  });
  await app.register(proctoringRoutes, {
    db,
    sqlite,
    env,
    faceVerifier: deps.faceVerifier,
    evidenceStorage: deps.evidenceStorage,
    nonceStore: deps.nonceStore,
    heartbeatSeqStore,
    studentAttemptPreHandlers: [
      security.requireCsrf,
      security.requireAuth,
      security.requireRole('STUDENT'),
      security.requireAttemptOwnership,
    ],
    enrollPreHandlers: [
      security.requireCsrf,
      security.requireAuth,
      security.requireRole('STUDENT'),
      security.requireAttemptOwnership,
      security.requireSebIfEnabled,
    ],
    nowFn,
  });
  await app.register(codingRoutes);
  await app.register(professorRoutes);
  await app.register(adminRoutes);

  const enableSweeper = overrides.enableSweeper ?? env.NODE_ENV !== 'test';
  const sweeper = enableSweeper
    ? startAutoSubmitSweeper(15_000, {
        db,
        sqlite,
        codeRunner: deps.codeRunner,
        evaluateAttemptSync: deps.evaluateAttemptSync,
        nowFn,
        onError: (err, ctx) =>
          app.log.error({ err, attemptId: ctx?.attemptId }, 'Auto-submit sweeper error'),
      })
    : { stop() {} };
  const dpdpCron = enableSweeper
    ? createDpdpPurgeCron({
        evidenceStorage: deps.evidenceStorage,
        nowFn,
        onError: (err) => app.log.error({ err }, 'DPDP purge cron error'),
      })
    : null;
  dpdpCron?.start();

  app.addHook('onClose', async () => {
    sweeper.stop();
    dpdpCron?.stop();
    if (ownsSqlite) {
      sqlite.close();
    }
  });

  return { app, db, sqlite, env, security, heartbeatSeqStore, deps };
}
