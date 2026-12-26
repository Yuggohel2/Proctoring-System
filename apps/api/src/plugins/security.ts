import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import type { FastifyInstance } from 'fastify';
import type { AppEnv } from '../env.js';

/**
 * M0 security plugin shell (owned by Yug).
 * M1 will add full Argon2id session lookup, CSRF Origin + X-Requested-With guards,
 * RBAC ownership preHandlers, and optional canonical SEB header middleware.
 */
export async function registerSecurityPlugins(app: FastifyInstance, env: AppEnv): Promise<void> {
  await app.register(helmet, {
    contentSecurityPolicy: false, // Frontend HTML CSP is served by Vite (dev) / Caddy (prod)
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
  });
}
