import crypto from 'node:crypto';
import type { LivenessType, TriageBucket } from '@proctor/shared';

/**
 * FROZEN SEAM 2 (Yug <-> Nisharg, plus EvidenceStorageService shared with Mitansh).
 * Do NOT modify on feature branches without a Lead PR approved by Yug.
 */

export interface EnrollmentVerifyResult {
  serverFaceCount: number;
  serverMeanLuma: number;
  erpMatchCosine: number | null;
  enrollmentEmbedding: number[] | null;
  band: 'VERIFIED' | 'LOW_CONFIDENCE_AMBER' | 'MISMATCH_HARD' | 'INVALID_FACE_COUNT';
}

export interface SpotCheckVerifyResult {
  serverFaceCount: number;
  serverCosineEnroll: number | null;
  serverCosineErp: number | null;
  livenessDeltaFace: number | null;
  livenessDeltaBg: number | null;
  status: 'PASS' | 'FAIL';
  reasons: string[];
}

export interface ServerFaceVerifier {
  verifyEnrollment(params: {
    enrollmentWebp: Buffer;
    erpPhotoPath: string;
  }): Promise<EnrollmentVerifyResult>;

  verifySpotCheck(params: {
    primaryWebp: Buffer;
    tintWebp?: Buffer;
    enrollmentEmbedding: number[];
    erpPhotoPath: string;
    livenessType: LivenessType;
  }): Promise<SpotCheckVerifyResult>;
}

/** Reads committed SQLite violation_events for attemptId and returns triage decision. */
export type EvaluateAttemptSync = (attemptId: string) => {
  triageBucket: TriageBucket;
  ruleVersion: string;
  riskSummary: Record<string, unknown>;
};

/** Shared between Nisharg (storage.ts) and Mitansh (professor.ts / admin.ts). */
export interface EvidenceStorageService {
  saveEncryptedEvidence(params: {
    attemptId: string;
    eventId?: string | null;
    kind: 'ENROLLMENT' | 'EVENT' | 'SPOT_CHECK';
    priorityRank: number;
    reason: string;
    webpBuffer: Buffer;
    capturedAt: number;
  }): Promise<{ assetId: string; sha256: string; sizeBytes: number }>;

  readDecryptedEvidence(assetId: string): Promise<{ webpBuffer: Buffer; sha256: string; attemptId: string }>;
  verifyEvidenceChecksum(assetId: string): Promise<{ ok: boolean; expectedSha256: string; actualSha256: string | null }>;
  purgeExpiredEvidence(nowMs: number): Promise<{ purgedAssets: number; purgedEmbeddings: number }>;
}

/** Shared between Yug (GET /sync) and Nisharg (POST /heartbeat). */
export interface HeartbeatNonceStore {
  issueNonce(attemptId: string): string;
  getCurrentNonce(attemptId: string): string | null;
  validateAndRotateNonce(attemptId: string, providedNonce: string): { valid: boolean; nextNonce: string | null };
}

/**
 * Local-dev ONLY stub implementations for independent pre-M1 work.
 * NEVER import or use these inside tests/security/** or tests/integration/**.
 */
export function createDevMlAndTriageStubs(): {
  faceVerifier: ServerFaceVerifier;
  evaluateAttemptSync: EvaluateAttemptSync;
  evidenceStorage: EvidenceStorageService;
  nonceStore: HeartbeatNonceStore;
} {
  const nonces = new Map<string, string[]>();

  return {
    faceVerifier: {
      async verifyEnrollment() {
        return {
          serverFaceCount: 1,
          serverMeanLuma: 150,
          erpMatchCosine: 0.72,
          enrollmentEmbedding: Array(128).fill(0),
          band: 'VERIFIED',
        };
      },
      async verifySpotCheck() {
        return {
          serverFaceCount: 1,
          serverCosineEnroll: 0.75,
          serverCosineErp: 0.65,
          livenessDeltaFace: null,
          livenessDeltaBg: null,
          status: 'PASS',
          reasons: [],
        };
      },
    },
    evaluateAttemptSync() {
      return {
        triageBucket: 'GREEN',
        ruleVersion: 'v1.0',
        riskSummary: { stub: true },
      };
    },
    evidenceStorage: {
      async saveEncryptedEvidence({ webpBuffer }) {
        return {
          assetId: crypto.randomUUID(),
          sha256: crypto.createHash('sha256').update(webpBuffer).digest('hex'),
          sizeBytes: webpBuffer.byteLength,
        };
      },
      async readDecryptedEvidence() {
        throw new Error('[dev-stub] EvidenceStorageService not wired yet (Nisharg M1).');
      },
      async verifyEvidenceChecksum() {
        return { ok: false, expectedSha256: '', actualSha256: null };
      },
      async purgeExpiredEvidence() {
        return { purgedAssets: 0, purgedEmbeddings: 0 };
      },
    },
    nonceStore: {
      issueNonce(attemptId) {
        const next = crypto.randomBytes(16).toString('hex');
        const list = nonces.get(attemptId) ?? [];
        nonces.set(attemptId, [next, ...list].slice(0, 2));
        return next;
      },
      getCurrentNonce(attemptId) {
        return nonces.get(attemptId)?.[0] ?? null;
      },
      validateAndRotateNonce(attemptId, providedNonce) {
        const list = nonces.get(attemptId) ?? [];
        if (!list.includes(providedNonce)) {
          return { valid: false, nextNonce: null };
        }
        const next = crypto.randomBytes(16).toString('hex');
        nonces.set(attemptId, [next, providedNonce]);
        return { valid: true, nextNonce: next };
      },
    },
  };
}
