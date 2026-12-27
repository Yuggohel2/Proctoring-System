import crypto from 'node:crypto';
import { verify } from '@node-rs/argon2';
import { AuthUserSchema, ERROR_CODES, LoginRequestSchema } from '@proctor/shared';
import { eq } from 'drizzle-orm';
import type { FastifyPluginAsync } from 'fastify';
import type { AppDatabase, SqliteConnection } from '../db/index.js';
import { sessions, users } from '../db/schema.js';
import type { AppEnv } from '../env.js';
import {
  SESSION_COOKIE_NAME,
  type SecurityHelpers,
  rateLimitKeyBySessionOrIp,
} from '../plugins/security.js';

class ConcurrentLoginBlockedError extends Error {}

export interface AuthRoutesOptions {
  db?: AppDatabase;
  sqlite?: SqliteConnection;
  env?: AppEnv;
  security?: SecurityHelpers;
  nowFn?: () => number;
}

const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const BRUTE_FORCE_WINDOW_MS = 60_000;
const BRUTE_FORCE_MAX_FAILURES = 5;
const MAX_TRACKED_FAILURE_KEYS = 10_000;

/** Owned by Yug — M1: /api/auth/login, /api/auth/logout, /api/auth/me */
export const authRoutes: FastifyPluginAsync<AuthRoutesOptions> = async (app, opts) => {
  if (!opts.db || !opts.sqlite || !opts.env || !opts.security) {
    const notImpl = async (
      _req: unknown,
      reply: { code: (n: number) => { send: (b: unknown) => unknown } },
    ) => reply.code(501).send({ error: ERROR_CODES.NOT_IMPLEMENTED, owner: 'Yug' });

    app.post('/api/auth/login', notImpl);
    app.post('/api/auth/logout', notImpl);
    app.get('/api/auth/me', notImpl);
    return;
  }

  const db = opts.db;
  const sqlite = opts.sqlite;
  const security = opts.security;
  const nowFn = opts.nowFn ?? (() => Date.now());
  const failedLogins = new Map<string, number[]>();

  function getRecentFailures(key: string, now: number): number[] {
    const cutoff = now - BRUTE_FORCE_WINDOW_MS;
    const recent = (failedLogins.get(key) ?? []).filter((ts) => ts > cutoff);
    if (recent.length === 0) {
      failedLogins.delete(key);
    } else {
      failedLogins.set(key, recent);
    }
    return recent;
  }

  function recordFailure(key: string, now: number): void {
    const recent = getRecentFailures(key, now);
    if (!failedLogins.has(key) && failedLogins.size >= MAX_TRACKED_FAILURE_KEYS) {
      // Opportunistically evict oldest entry to keep map bounded
      const firstKey = failedLogins.keys().next().value;
      if (firstKey !== undefined) failedLogins.delete(firstKey);
    }
    recent.push(now);
    failedLogins.set(key, recent);
  }

  app.post(
    '/api/auth/login',
    {
      preHandler: [security.requireCsrf],
      config: {
        rateLimit: {
          max: 200,
          timeWindow: '1 minute',
          keyGenerator: (req) => security.extractIpPrefix(req.ip),
        },
      },
    },
    async (req, reply) => {
      const parsed = LoginRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        return reply.code(400).send({
          error: ERROR_CODES.VALIDATION_ERROR,
          details: parsed.error.flatten(),
        });
      }

      const now = nowFn();
      const email = parsed.data.email.trim().toLowerCase();
      const ipPrefix = security.extractIpPrefix(req.ip);
      const failKey = `${ipPrefix}:${email}`;

      if (getRecentFailures(failKey, now).length >= BRUTE_FORCE_MAX_FAILURES) {
        return reply.code(429).send({
          error: ERROR_CODES.RATE_LIMITED,
          message: 'Too many failed login attempts; retry after 60 seconds',
        });
      }

      const user = db.select().from(users).where(eq(users.email, email)).get();
      if (!user) {
        recordFailure(failKey, now);
        return reply.code(401).send({
          error: ERROR_CODES.UNAUTHORIZED,
          message: 'Invalid email or password',
        });
      }

      let passwordValid = false;
      try {
        passwordValid = await verify(user.passwordHash, parsed.data.password);
      } catch {
        passwordValid = false;
      }

      if (!passwordValid) {
        recordFailure(failKey, now);
        return reply.code(401).send({
          error: ERROR_CODES.UNAUTHORIZED,
          message: 'Invalid email or password',
        });
      }

      failedLogins.delete(failKey);

      const rawToken = crypto.randomBytes(32).toString('hex');
      const tokenHash = security.sha256Hex(rawToken);
      const sessionId = crypto.randomUUID();
      const uaHash = security.hashUserAgent(req.headers['user-agent']);
      const expiresAt = now + SESSION_TTL_MS;

      try {
        sqlite
          .transaction(() => {
            db.insert(sessions)
              .values({
                id: sessionId,
                userId: user.id,
                tokenHash,
                ipPrefix,
                userAgentHash: uaHash,
                createdAt: now,
                expiresAt,
                revokedAt: null,
              })
              .run();

            const takeover = security.takeoverActiveAttemptsForUserTx(user.id, sessionId, now);
            if (takeover.blocked) {
              throw new ConcurrentLoginBlockedError();
            }
          })
          .immediate();
      } catch (err) {
        if (err instanceof ConcurrentLoginBlockedError) {
          return reply.code(409).send({
            error: ERROR_CODES.CONFLICT,
            message: 'Concurrent session blocked by exam policy',
          });
        }
        throw err;
      }

      reply.setCookie(SESSION_COOKIE_NAME, rawToken, {
        ...security.cookieOptions(),
        maxAge: SESSION_TTL_MS / 1000,
      });

      return AuthUserSchema.parse({
        id: user.id,
        role: user.role,
        enrollmentNo: user.enrollmentNo,
        name: user.name,
        isAdultVerified: user.isAdultVerified,
      });
    },
  );

  app.post(
    '/api/auth/logout',
    {
      preHandler: [security.requireCsrf, security.requireAuth],
      config: { rateLimit: { max: 30, timeWindow: '1 minute', keyGenerator: rateLimitKeyBySessionOrIp } },
    },
    async (req, reply) => {
      if (req.authSession) {
        db.update(sessions)
          .set({ revokedAt: nowFn() })
          .where(eq(sessions.id, req.authSession.id))
          .run();
      }
      reply.clearCookie(SESSION_COOKIE_NAME, security.cookieOptions());
      return { ok: true };
    },
  );

  app.get(
    '/api/auth/me',
    {
      preHandler: [security.requireAuth],
      config: { rateLimit: { max: 60, timeWindow: '1 minute', keyGenerator: rateLimitKeyBySessionOrIp } },
    },
    async (req) => AuthUserSchema.parse(req.authUser),
  );
};
