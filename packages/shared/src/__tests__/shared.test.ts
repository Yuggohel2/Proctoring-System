import { describe, expect, it } from 'vitest';
import {
  AnswerUpsertSchema,
  AttemptStatusSchema,
  CANONICAL_SFACE_5PTS,
  RunSampleRequestSchema,
  SCORING_CONFIG_V1,
  applySimilarityTransform,
  canonicalJson,
  decodeAndValidateWebpBase64,
  estimateUmeyama2D,
  extractEulerFromColumnMajor4x4,
} from '../index.js';

function makeColMajorRyRxRz(yawDeg: number, pitchDeg: number, rollDeg: number): Float32Array {
  const y = (yawDeg * Math.PI) / 180;
  const p = (pitchDeg * Math.PI) / 180;
  const r = (rollDeg * Math.PI) / 180;
  const cy = Math.cos(y), sy = Math.sin(y);
  const cp = Math.cos(p), sp = Math.sin(p);
  const cr = Math.cos(r), sr = Math.sin(r);

  // R = R_y(y) * R_x(p) * R_z(r)
  const r00 = cy * cr + sy * sp * sr;
  const r01 = -cy * sr + sy * sp * cr;
  const r02 = sy * cp;
  const r10 = cp * sr;
  const r11 = cp * cr;
  const r12 = -sp;
  const r20 = -sy * cr + cy * sp * sr;
  const r21 = sy * sr + cy * sp * cr;
  const r22 = cy * cp;

  // Column-major 4x4
  return new Float32Array([
    r00, r10, r20, 0,
    r01, r11, r21, 0,
    r02, r12, r22, 0,
    0, 0, 0, 1,
  ]);
}

describe('extractEulerFromColumnMajor4x4', () => {
  it('recovers +30 deg yaw, -35 deg pitch, +15 deg roll accurately', () => {
    const mat = makeColMajorRyRxRz(30, -35, 15);
    const angles = extractEulerFromColumnMajor4x4(mat);
    expect(angles.yawDeg).toBeCloseTo(30, 4);
    expect(angles.pitchDeg).toBeCloseTo(-35, 4);
    expect(angles.rollDeg).toBeCloseTo(15, 4);
  });

  it('normalizes scaled columns without distorting angles', () => {
    const mat = makeColMajorRyRxRz(-20, 25, -10);
    for (let i = 0; i < 12; i++) mat[i] = mat[i]! * 2.5;
    const angles = extractEulerFromColumnMajor4x4(mat);
    expect(angles.yawDeg).toBeCloseTo(-20, 4);
    expect(angles.pitchDeg).toBeCloseTo(25, 4);
    expect(angles.rollDeg).toBeCloseTo(-10, 4);
  });
});

describe('estimateUmeyama2D', () => {
  it('recovers exact similarity transform for known scale/rotation/translation', () => {
    const scale = 1.8;
    const theta = (12 * Math.PI) / 180;
    const tx = 40;
    const ty = -25;
    const c = Math.cos(theta);
    const s = Math.sin(theta);

    const src = CANONICAL_SFACE_5PTS.map((pt) => ({
      x: scale * (c * pt.x - s * pt.y) + tx,
      y: scale * (s * pt.x + c * pt.y) + ty,
    })) as unknown as typeof CANONICAL_SFACE_5PTS;

    const est = estimateUmeyama2D(src, CANONICAL_SFACE_5PTS);
    for (let i = 0; i < 5; i++) {
      const mapped = applySimilarityTransform(est, src[i]!);
      expect(mapped.x).toBeCloseTo(CANONICAL_SFACE_5PTS[i]!.x, 4);
      expect(mapped.y).toBeCloseTo(CANONICAL_SFACE_5PTS[i]!.y, 4);
    }
  });

  it('rejects mirrored eye ordering invariant violation', () => {
    const swapped = [
      CANONICAL_SFACE_5PTS[1],
      CANONICAL_SFACE_5PTS[0],
      CANONICAL_SFACE_5PTS[2],
      CANONICAL_SFACE_5PTS[3],
      CANONICAL_SFACE_5PTS[4],
    ] as const;
    expect(() => estimateUmeyama2D(swapped)).toThrow(/invariant violated/);
  });
});

describe('canonicalJson & WebP validation', () => {
  it('produces identical output regardless of object key order', () => {
    const a = canonicalJson({ b: 2, a: { z: true, m: [3, 2, 1] }, u: undefined });
    const b = canonicalJson({ a: { m: [3, 2, 1], z: true }, b: 2 });
    expect(a).toBe(b);
    expect(a).toBe('{"a":{"m":[3,2,1],"z":true},"b":2}');
  });

  it('accepts valid RIFF....WEBP and rejects non-WebP or oversized payloads', () => {
    const validWebp = 'UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=';
    const ok = decodeAndValidateWebpBase64(validWebp);
    expect(ok.ok).toBe(true);

    const pngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]).toString('base64');
    expect(decodeAndValidateWebpBase64(pngHeader).ok).toBe(false);

    const tinyMax = decodeAndValidateWebpBase64(validWebp, 10);
    expect(tinyMax.ok).toBe(false);
  });

  it('enforces strictly 6 active attempts.status states', () => {
    expect(AttemptStatusSchema.options).toEqual([
      'CONSENTED',
      'IN_PROGRESS',
      'GRADING',
      'GRADED',
      'REVIEWED',
      'FINALIZED',
    ]);
    expect(SCORING_CONFIG_V1.maxWebpBytes).toBe(51_200);
  });
});

describe('SourceCodeSchema UTF-8 byte cap (Fix #9)', () => {
  const maxBytes = SCORING_CONFIG_V1.maxSourceCodeBytes;
  const twoByteExact = 'é'.repeat(maxBytes / 2); // 65_536 UTF-8 bytes, length 32_768
  const twoByteOver = 'é'.repeat(maxBytes / 2 + 1); // 65_538 UTF-8 bytes, length 32_769 (<= maxBytes)
  const fourByteExact = '😀'.repeat(maxBytes / 4); // 65_536 UTF-8 bytes, length 32_768
  const fourByteOver = '😀'.repeat(maxBytes / 4 + 1); // 65_540 UTF-8 bytes, length 32_770 (<= maxBytes)

  it('rejects multi-byte UTF-8 sourceCode > maxSourceCodeBytes even when JS .length <= maxSourceCodeBytes and accepts exact maxSourceCodeBytes', () => {
    expect(twoByteOver.length).toBeLessThanOrEqual(maxBytes);
    expect(fourByteOver.length).toBeLessThanOrEqual(maxBytes);

    for (const badCode of [twoByteOver, fourByteOver]) {
      expect(
        AnswerUpsertSchema.safeParse({
          questionId: 'q-code-1',
          response: { sourceCode: badCode },
          clientRevision: 1,
        }).success,
      ).toBe(false);

      expect(
        RunSampleRequestSchema.safeParse({
          questionId: 'q-code-1',
          sourceCode: badCode,
        }).success,
      ).toBe(false);
    }

    for (const exactCode of [twoByteExact, fourByteExact]) {
      expect(
        AnswerUpsertSchema.safeParse({
          questionId: 'q-code-1',
          response: { sourceCode: exactCode },
          clientRevision: 1,
        }).success,
      ).toBe(true);

      expect(
        RunSampleRequestSchema.safeParse({
          questionId: 'q-code-1',
          sourceCode: exactCode,
        }).success,
      ).toBe(true);
    }
  });
});
