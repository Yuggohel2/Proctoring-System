import { z } from 'zod';

export const DEV_EVIDENCE_ENC_KEY_V1 =
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
export const DEV_SESSION_SECRET = 'dev-session-secret-change-me-minimum-32-chars';
export const DEV_BEACON_HMAC_SECRET = 'dev-beacon-hmac-secret-change-me-minimum-32-chars';

const EnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  HOST: z.string().default('127.0.0.1'),
  TRUST_PROXY: z
    .string()
    .optional()
    .transform((v) => v === 'true'),
  ALLOWED_WEB_ORIGIN: z.string().url().default('http://localhost:5173'),
  SQLITE_DB_PATH: z.string().min(1).default('./data/proctor.db'),
  EVIDENCE_DIR: z.string().min(1).default('./data/evidence'),
  EVIDENCE_ENC_KEY_V1: z
    .string()
    .regex(/^[0-9a-fA-F]{64}$/, 'EVIDENCE_ENC_KEY_V1 must be 64 hex chars (32 bytes)')
    .default(DEV_EVIDENCE_ENC_KEY_V1),
  SESSION_SECRET: z.string().min(16).default(DEV_SESSION_SECRET),
  BEACON_HMAC_SECRET: z.string().min(16).default(DEV_BEACON_HMAC_SECRET),
  MAX_CONCURRENT_GRADERS: z.coerce.number().int().min(1).max(16).default(2),
  MAX_CONCURRENT_ML_JOBS: z.coerce.number().int().min(1).max(16).default(2),
});

export type AppEnv = z.infer<typeof EnvSchema>;

export function loadEnv(overrides?: Partial<Record<string, string | undefined>>): AppEnv {
  const merged = { ...process.env, ...overrides };
  const parsed = EnvSchema.safeParse(merged);
  if (!parsed.success) {
    throw new Error(`Invalid environment configuration: ${parsed.error.message}`);
  }
  if (parsed.data.NODE_ENV === 'production') {
    const badSecrets: string[] = [];
    if (
      !merged.EVIDENCE_ENC_KEY_V1 ||
      merged.EVIDENCE_ENC_KEY_V1.trim().length === 0 ||
      parsed.data.EVIDENCE_ENC_KEY_V1.toLowerCase() === DEV_EVIDENCE_ENC_KEY_V1
    ) {
      badSecrets.push('EVIDENCE_ENC_KEY_V1');
    }
    if (
      !merged.SESSION_SECRET ||
      merged.SESSION_SECRET.trim().length === 0 ||
      parsed.data.SESSION_SECRET === DEV_SESSION_SECRET
    ) {
      badSecrets.push('SESSION_SECRET');
    }
    if (
      !merged.BEACON_HMAC_SECRET ||
      merged.BEACON_HMAC_SECRET.trim().length === 0 ||
      parsed.data.BEACON_HMAC_SECRET === DEV_BEACON_HMAC_SECRET
    ) {
      badSecrets.push('BEACON_HMAC_SECRET');
    }
    if (badSecrets.length > 0) {
      throw new Error(
        `Production environment requires non-default secrets for: ${badSecrets.join(', ')}`,
      );
    }
  }
  return parsed.data;
}
