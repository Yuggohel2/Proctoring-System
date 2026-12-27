import crypto from 'node:crypto';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import { ERROR_CODES, type AuthUser } from '@proctor/shared';
import { and, eq, gt, isNull, ne } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest, preHandlerHookHandler } from 'fastify';
import type { AppDatabase, SqliteConnection } from '../db/index.js';
import { attempts, exams, sessions, users, violationEvents } from '../db/schema.js';
import type { AppEnv } from '../env.js';

export const SESSION_COOKIE_NAME = 'proctor_sid';

export interface AuthSessionContext {
  id: string;
  userId: string;
  ipPrefix: string;
  userAgentHash: string;
  expiresAt: number;
}

declare module 'fastify' {
  interface FastifyRequest {
    authUser?: AuthUser;
    authSession?: AuthSessionContext;
    attempt?: typeof attempts.$inferSelect;
  }
}

export async function registerSecurityPlugins(app: FastifyInstance, env: AppEnv): Promise<void> {
  await app.register(helmet, {
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        connectSrc: ["'self'"],
        frameSrc: ["'none'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
    crossOriginResourcePolicy: { policy: 'same-origin' },
  });

  await app.register(cookie, {
    secret: env.SESSION_SECRET,
  });

  await app.register(cors, {
    origin: env.ALLOWED_WEB_ORIGIN,
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    allowedHeaders: ['Content-Type', 'X-Requested-With', 'X-SafeExamBrowser-ConfigKeyHash'],
  });

  await app.register(rateLimit, {
    global: false,
    errorResponseBuilder: (_req, context) => ({
      statusCode: 429,
      error: ERROR_CODES.RATE_LIMITED,
      message: `Rate limit exceeded, retry in ${context.after}`,
    }),
  });
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function expandIpv6Hextets(raw: string): string[] | null {
  const parts = raw.split('::');
  if (parts.length > 2) return null;
  if (parts.length === 1) {
    const segs = raw.split(':');
    if (segs.length !== 8) return null;
    return segs.map((s) => s.padStart(4, '0').toLowerCase());
  }
  const left = parts[0] ? parts[0].split(':') : [];
  const right = parts[1] ? parts[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0) return null;
  return [
    ...left.map((s) => s.padStart(4, '0').toLowerCase()),
    ...Array<string>(missing).fill('0000'),
    ...right.map((s) => s.padStart(4, '0').toLowerCase()),
  ];
}

export function extractIpPrefix(rawIp: string): string {
  let ip = (rawIp || '').trim();
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);
  if (ip.toLowerCase().startsWith('::ffff:')) {
    ip = ip.slice(7);
  }
  if (ip.includes('.')) {
    const octets = ip.split('.');
    if (octets.length === 4) {
      return `${octets[0]}.${octets[1]}.${octets[2]}`;
    }
  }
  if (ip.includes(':')) {
    const hextets = expandIpv6Hextets(ip);
    if (hextets) {
      return hextets.slice(0, 4).join(':');
    }
  }
  return ip;
}

export function hashUserAgent(ua: string | string[] | undefined): string {
  const normalized = Array.isArray(ua) ? (ua[0] ?? '') : (ua ?? '');
  return sha256Hex(normalized);
}

export function rateLimitKeyBySessionOrIp(req: FastifyRequest): string {
  const token = req.cookies?.[SESSION_COOKIE_NAME];
  if (token) {
    return `sid:${sha256Hex(token)}`;
  }
  return `ip:${extractIpPrefix(req.ip)}`;
}

function isConcurrentLoginBlocked(policyJson: string | null | undefined): boolean {
  if (!policyJson) return false;
  try {
    const parsed = JSON.parse(policyJson) as { blockConcurrentLogin?: unknown };
    return parsed?.blockConcurrentLogin === true;
  } catch {
    return false;
  }
}

export function createSecurityHelpers(deps: {
  db: AppDatabase;
  sqlite: SqliteConnection;
  env: AppEnv;
  nowFn?: () => number;
}) {
  const { db, env } = deps;
  const nowFn = deps.nowFn ?? (() => Date.now());
  const isSecureCookie =
    env.NODE_ENV === 'production' || env.ALLOWED_WEB_ORIGIN.startsWith('https://');

  function cookieOptions() {
    return {
      httpOnly: true,
      sameSite: 'lax' as const,
      path: '/',
      secure: isSecureCookie,
    };
  }

  function computeBeaconToken(attemptId: string, sessionId: string): string {
    return crypto
      .createHmac('sha256', env.BEACON_HMAC_SECRET)
      .update(`${attemptId}:${sessionId}`)
      .digest('hex');
  }

  function takeoverActiveAttemptSessionTx(params: {
    attemptId: string;
    oldSessionId: string;
    newSessionId: string;
    nowMs: number;
  }): { beaconToken: string } {
    const { attemptId, oldSessionId, newSessionId, nowMs } = params;

    db.update(sessions)
      .set({ revokedAt: nowMs })
      .where(and(eq(sessions.id, oldSessionId), isNull(sessions.revokedAt)))
      .run();

    const minRow = db
      .select({ seq: violationEvents.seq })
      .from(violationEvents)
      .where(eq(violationEvents.attemptId, attemptId))
      .orderBy(violationEvents.seq)
      .limit(1)
      .get();
    const seq = minRow && minRow.seq < 0 ? minRow.seq - 1 : -1;

    db.insert(violationEvents)
      .values({
        id: crypto.randomUUID(),
        attemptId,
        seq,
        source: 'SERVER',
        eventType: 'concurrent_session_detected',
        severity: 'HARD',
        clientStartTs: nowMs,
        clientEndTs: nowMs,
        serverReceivedAt: nowMs,
        durationMs: 0,
        peakConfidence: 1,
        rawMetricsJson: JSON.stringify({ previousSessionId: oldSessionId, newSessionId }),
        isCorrelatedArtifact: false,
      })
      .run();

    const beaconToken = computeBeaconToken(attemptId, newSessionId);
    db.update(attempts)
      .set({
        activeSessionId: newSessionId,
        beaconSecretHash: sha256Hex(beaconToken),
      })
      .where(eq(attempts.id, attemptId))
      .run();

    return { beaconToken };
  }

  function takeoverActiveAttemptsForUserTx(
    userId: string,
    newSessionId: string,
    nowMs: number,
  ): { takenOver: number; blocked: boolean } {
    const activeAttempts = db
      .select({
        id: attempts.id,
        activeSessionId: attempts.activeSessionId,
        policyJson: exams.policyJson,
      })
      .from(attempts)
      .innerJoin(exams, eq(attempts.examId, exams.id))
      .where(
        and(
          eq(attempts.studentId, userId),
          eq(attempts.status, 'IN_PROGRESS'),
          ne(attempts.activeSessionId, newSessionId),
        ),
      )
      .all();

    if (activeAttempts.some((att) => isConcurrentLoginBlocked(att.policyJson))) {
      return { takenOver: 0, blocked: true };
    }

    for (const att of activeAttempts) {
      takeoverActiveAttemptSessionTx({
        attemptId: att.id,
        oldSessionId: att.activeSessionId,
        newSessionId,
        nowMs,
      });
    }
    return { takenOver: activeAttempts.length, blocked: false };
  }

  const requireCsrf: preHandlerHookHandler = async (req: FastifyRequest, reply: FastifyReply) => {
    const originHeader = req.headers.origin;
    if (originHeader !== undefined) {
      const origin = Array.isArray(originHeader) ? originHeader[0] : originHeader;
      if (!origin || !timingSafeEqualStrings(origin, env.ALLOWED_WEB_ORIGIN)) {
        return reply.code(403).send({
          error: ERROR_CODES.CSRF_FAILED,
          message: 'Origin mismatch',
        });
      }
    }

    const xrwHeader = req.headers['x-requested-with'];
    const xrw = Array.isArray(xrwHeader) ? xrwHeader[0] : xrwHeader;
    if (xrw !== 'ProctoringClient') {
      return reply.code(403).send({
        error: ERROR_CODES.CSRF_FAILED,
        message: 'Missing or invalid X-Requested-With header',
      });
    }
  };

  const requireAuth: preHandlerHookHandler = async (req: FastifyRequest, reply: FastifyReply) => {
    const token = req.cookies?.[SESSION_COOKIE_NAME];
    if (!token) {
      return reply.code(401).send({
        error: ERROR_CODES.UNAUTHORIZED,
        message: 'Authentication required',
      });
    }

    const now = nowFn();
    const tokenHash = sha256Hex(token);
    const session = db
      .select()
      .from(sessions)
      .where(
        and(
          eq(sessions.tokenHash, tokenHash),
          isNull(sessions.revokedAt),
          gt(sessions.expiresAt, now),
        ),
      )
      .get();

    if (!session) {
      return reply.code(401).send({
        error: ERROR_CODES.UNAUTHORIZED,
        message: 'Session invalid or expired',
      });
    }

    const reqIpPrefix = extractIpPrefix(req.ip);
    const reqUaHash = hashUserAgent(req.headers['user-agent']);
    if (
      !timingSafeEqualStrings(session.ipPrefix, reqIpPrefix) ||
      !timingSafeEqualStrings(session.userAgentHash, reqUaHash)
    ) {
      return reply.code(401).send({
        error: ERROR_CODES.UNAUTHORIZED,
        message: 'Session binding mismatch',
      });
    }

    const user = db.select().from(users).where(eq(users.id, session.userId)).get();
    if (!user) {
      return reply.code(401).send({
        error: ERROR_CODES.UNAUTHORIZED,
        message: 'User not found',
      });
    }

    req.authUser = {
      id: user.id,
      role: user.role,
      enrollmentNo: user.enrollmentNo,
      name: user.name,
      isAdultVerified: user.isAdultVerified,
    };
    req.authSession = {
      id: session.id,
      userId: session.userId,
      ipPrefix: session.ipPrefix,
      userAgentHash: session.userAgentHash,
      expiresAt: session.expiresAt,
    };
  };

  function requireRole(...roles: Array<AuthUser['role']>): preHandlerHookHandler {
    return async (req: FastifyRequest, reply: FastifyReply) => {
      if (!req.authUser || !roles.includes(req.authUser.role)) {
        return reply.code(403).send({
          error: ERROR_CODES.FORBIDDEN,
          message: 'Insufficient role permissions',
        });
      }
    };
  }

  const requireAttemptOwnership: preHandlerHookHandler = async (
    req: FastifyRequest,
    reply: FastifyReply,
  ) => {
    const attemptId = (req.params as { id?: string } | undefined)?.id;
    if (!attemptId) {
      return reply.code(404).send({
        error: ERROR_CODES.NOT_FOUND,
        message: 'Attempt not found',
      });
    }

    const attempt = db.select().from(attempts).where(eq(attempts.id, attemptId)).get();
    if (!attempt) {
      return reply.code(404).send({
        error: ERROR_CODES.NOT_FOUND,
        message: 'Attempt not found',
      });
    }

    const isActiveExamState =
      attempt.status === 'CONSENTED' || attempt.status === 'IN_PROGRESS';
    if (
      !req.authUser ||
      !req.authSession ||
      attempt.studentId !== req.authUser.id ||
      (isActiveExamState && attempt.activeSessionId !== req.authSession.id)
    ) {
      return reply.code(403).send({
        error: ERROR_CODES.FORBIDDEN,
        message: 'Attempt ownership or active session mismatch',
      });
    }

    req.attempt = attempt;
  };

  const requireSebIfEnabled: preHandlerHookHandler = async (
    req: FastifyRequest,
    reply: FastifyReply,
  ) => {
    const params = (req.params as { examId?: string; id?: string } | undefined) ?? {};
    let examId = req.attempt?.examId ?? params.examId;
    if (!examId && params.id) {
      const attemptRow = db
        .select({ examId: attempts.examId })
        .from(attempts)
        .where(eq(attempts.id, params.id))
        .get();
      examId = attemptRow?.examId;
    }

    if (!examId) {
      return reply.code(404).send({
        error: ERROR_CODES.NOT_FOUND,
        message: 'Exam not found',
      });
    }

    const exam = db.select().from(exams).where(eq(exams.id, examId)).get();
    if (!exam) {
      return reply.code(404).send({
        error: ERROR_CODES.NOT_FOUND,
        message: 'Exam not found',
      });
    }

    if (!exam.requireSeb) {
      return;
    }

    const providedRaw = req.headers['x-safeexambrowser-configkeyhash'];
    const provided = Array.isArray(providedRaw) ? providedRaw[0] : providedRaw;
    if (!provided || !/^[0-9a-f]{64}$/.test(provided)) {
      return reply.code(403).send({
        error: ERROR_CODES.SEB_REQUIRED,
        message: 'Valid Safe Exam Browser config key hash required',
      });
    }

    if (!exam.sebConfigKeyHash || !/^[0-9a-f]{64}$/i.test(exam.sebConfigKeyHash)) {
      return reply.code(403).send({
        error: ERROR_CODES.SEB_REQUIRED,
        message: 'Exam SEB config key hash is not configured',
      });
    }

    const rawProto = env.TRUST_PROXY ? req.headers['x-forwarded-proto'] : undefined;
    const protoHeader = Array.isArray(rawProto) ? rawProto[0] : rawProto;
    const proto = (protoHeader?.split(',')[0]?.trim() || req.protocol || 'http').toLowerCase();

    const rawHost = env.TRUST_PROXY ? req.headers['x-forwarded-host'] : undefined;
    const hostHeader = Array.isArray(rawHost) ? rawHost[0] : rawHost;
    const fallbackHost = Array.isArray(req.headers.host) ? req.headers.host[0] : req.headers.host;
    const host = (hostHeader?.split(',')[0]?.trim() || fallbackHost || '').trim();
    if (!host) {
      return reply.code(403).send({
        error: ERROR_CODES.SEB_REQUIRED,
        message: 'Host header required for SEB verification',
      });
    }

    const urlWithoutFragment = (req.url || '/').split('#')[0] ?? '/';
    const cleanAbsoluteUrl =
      urlWithoutFragment.startsWith('http://') || urlWithoutFragment.startsWith('https://')
        ? urlWithoutFragment
        : `${proto}://${host}${urlWithoutFragment}`;

    const expected = sha256Hex(`${cleanAbsoluteUrl}${exam.sebConfigKeyHash.toLowerCase()}`);
    if (!timingSafeEqualStrings(provided, expected)) {
      return reply.code(403).send({
        error: ERROR_CODES.SEB_REQUIRED,
        message: 'Safe Exam Browser config key hash mismatch',
      });
    }
  };

  return {
    cookieOptions,
    computeBeaconToken,
    extractIpPrefix,
    hashUserAgent,
    rateLimitKeyBySessionOrIp,
    sha256Hex,
    timingSafeEqualStrings,
    takeoverActiveAttemptSessionTx,
    takeoverActiveAttemptsForUserTx,
    requireCsrf,
    requireAuth,
    requireRole,
    requireAttemptOwnership,
    requireSebIfEnabled,
  };
}

export type SecurityHelpers = ReturnType<typeof createSecurityHelpers>;
