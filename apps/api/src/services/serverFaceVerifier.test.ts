import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { CANONICAL_SFACE_5PTS } from '@proctor/shared';
import sharp from 'sharp';
import { describe, expect, it } from 'vitest';
import {
  OnnxServerFaceVerifier,
  computeMeanLuma,
  cosineSimilarity,
  decodeImageToRgb,
  hasValidKeypointGeometry,
  hasWebpMagicBytes,
  normalizeKeypointOrder,
  warpFaceToSfaceTensor,
} from './serverFaceVerifier.js';

const ROOT_DIR = path.resolve(process.cwd());
const MODELS_DIR = path.join(ROOT_DIR, 'apps/api/models');
const FIXTURES_DIR = path.join(ROOT_DIR, 'data/fixtures');

const hasPortraitFixtures =
  fs.existsSync(path.join(MODELS_DIR, 'face_detection_yunet_2023mar.onnx')) &&
  fs.existsSync(path.join(MODELS_DIR, 'face_recognition_sface_2021dec_int8.onnx')) &&
  fs.existsSync(path.join(FIXTURES_DIR, 'personA_1.webp')) &&
  fs.existsSync(path.join(FIXTURES_DIR, 'personA_2.webp')) &&
  fs.existsSync(path.join(FIXTURES_DIR, 'personB_1.webp'));

async function buildInMemoryTwoFaceWebp(imgAPath: string, imgBPath: string): Promise<Buffer> {
  const aBuf = await sharp(imgAPath).resize(320, 320, { fit: 'cover' }).toBuffer();
  const bBuf = await sharp(imgBPath).resize(320, 320, { fit: 'cover' }).toBuffer();
  return sharp({
    create: {
      width: 640,
      height: 320,
      channels: 3,
      background: { r: 240, g: 240, b: 240 },
    },
  })
    .composite([
      { input: aBuf, left: 0, top: 0 },
      { input: bBuf, left: 320, top: 0 },
    ])
    .webp({ quality: 75 })
    .toBuffer();
}

describe('serverFaceVerifier pure helpers', () => {
  it('enforces eye0.x < eye1.x and mouth0.x < mouth1.x deterministically', () => {
    const mirrored = [
      { x: 80, y: 50 },
      { x: 40, y: 50 },
      { x: 60, y: 70 },
      { x: 75, y: 90 },
      { x: 45, y: 90 },
    ];
    const { points, swapped } = normalizeKeypointOrder(mirrored);
    expect(swapped).toBe(true);
    expect(points[0].x).toBeLessThan(points[1].x);
    expect(points[3].x).toBeLessThan(points[4].x);
    expect(hasValidKeypointGeometry(points)).toBe(true);
  });

  it('rejects degenerate collinear eye or mouth keypoints cleanly before Umeyama alignment', () => {
    const collinearEyes = [
      { x: 50, y: 40 },
      { x: 50, y: 80 },
      { x: 60, y: 60 },
      { x: 40, y: 90 },
      { x: 70, y: 90 },
    ] as const;
    const { points: eyePts } = normalizeKeypointOrder(collinearEyes);
    expect(hasValidKeypointGeometry(eyePts)).toBe(false);

    const collinearMouth = [
      { x: 40, y: 50 },
      { x: 80, y: 50 },
      { x: 60, y: 70 },
      { x: 60, y: 90 },
      { x: 60, y: 95 },
    ] as const;
    const { points: mouthPts } = normalizeKeypointOrder(collinearMouth);
    expect(hasValidKeypointGeometry(mouthPts)).toBe(false);

    const dummyImg = { data: new Uint8Array(16 * 16 * 3), width: 16, height: 16, channels: 3 as const };
    expect(() => warpFaceToSfaceTensor(dummyImg, eyePts)).toThrow(/Degenerate facial keypoints/);
  });

  it('rejects non-WebP buffers via RIFF....WEBP magic byte check', () => {
    expect(hasWebpMagicBytes(Buffer.from('<html>not a webp</html>'))).toBe(false);
    expect(hasWebpMagicBytes(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))).toBe(
      false,
    );
    const fakeWebpHeader = Buffer.from('RIFF\x00\x00\x00\x00WEBP', 'binary');
    expect(hasWebpMagicBytes(fakeWebpHeader)).toBe(true);
  });

  it('writes SFace NCHW tensor planes in RGB order (matching OpenCV swapRB=true)', () => {
    const width = 128;
    const height = 128;
    const data = new Uint8Array(width * height * 3);
    for (let i = 0; i < width * height; i++) {
      data[i * 3] = 200; // R
      data[i * 3 + 1] = 100; // G
      data[i * 3 + 2] = 50; // B
    }
    const tensor = warpFaceToSfaceTensor(
      { data, width, height, channels: 3 },
      CANONICAL_SFACE_5PTS,
    );
    expect(tensor.dims).toEqual([1, 3, 112, 112]);
    const planeSize = 112 * 112;
    const center = 56 * 112 + 56;
    const arr = tensor.data as Float32Array;
    expect(arr[center]).toBeCloseTo(200, 1); // R plane
    expect(arr[planeSize + center]).toBeCloseTo(100, 1); // G plane
    expect(arr[2 * planeSize + center]).toBeCloseTo(50, 1); // B plane
  });
});

describe.skipIf(!hasPortraitFixtures)(
  'OnnxServerFaceVerifier (real onnxruntime-node YuNet + SFace)',
  () => {
    // Exercise default import.meta.url-based model path resolution (works under pnpm dev:api too)
    const verifier = new OnnxServerFaceVerifier();

    it('detects 1 face on single portrait and verifies same-person ERP enrollment', async () => {
      const enrollBuf = await fsPromises.readFile(path.join(FIXTURES_DIR, 'personA_1.webp'));
      const erpPath = path.join(FIXTURES_DIR, 'personA_2.webp');

      const res = await verifier.verifyEnrollment({
        enrollmentWebp: enrollBuf,
        erpPhotoPath: erpPath,
      });

      expect(res.serverFaceCount).toBe(1);
      expect(res.band).toBe('VERIFIED');
      expect(res.erpMatchCosine).not.toBeNull();
      expect(res.erpMatchCosine!).toBeGreaterThan(0.6);
      expect(res.enrollmentEmbedding).toHaveLength(128);
      expect(res.serverMeanLuma).toBeGreaterThan(0);
      expect(res.serverMeanLuma).toBeLessThanOrEqual(255);
    });

    it('returns INVALID_FACE_COUNT with serverFaceCount=0 on blank WebP enrollment', async () => {
      const blankWebp = await sharp({
        create: {
          width: 320,
          height: 240,
          channels: 3,
          background: { r: 120, g: 120, b: 120 },
        },
      })
        .webp({ quality: 75 })
        .toBuffer();

      const res = await verifier.verifyEnrollment({
        enrollmentWebp: blankWebp,
        erpPhotoPath: path.join(FIXTURES_DIR, 'personA_1.webp'),
      });

      expect(res.serverFaceCount).toBe(0);
      expect(res.band).toBe('INVALID_FACE_COUNT');
      expect(res.enrollmentEmbedding).toBeNull();
      expect(res.erpMatchCosine).toBeNull();
    });

    it('returns INVALID_FACE_COUNT with serverFaceCount=2 on 2-face WebP enrollment', async () => {
      const twoFaceBuf = await buildInMemoryTwoFaceWebp(
        path.join(FIXTURES_DIR, 'personA_1.webp'),
        path.join(FIXTURES_DIR, 'personB_1.webp'),
      );

      const res = await verifier.verifyEnrollment({
        enrollmentWebp: twoFaceBuf,
        erpPhotoPath: path.join(FIXTURES_DIR, 'personA_1.webp'),
      });

      expect(res.serverFaceCount).toBe(2);
      expect(res.band).toBe('INVALID_FACE_COUNT');
      expect(res.enrollmentEmbedding).toBeNull();
    });

    it('flags proxy enrollment with MISMATCH_HARD', async () => {
      const proxyBuf = await fsPromises.readFile(path.join(FIXTURES_DIR, 'personB_1.webp'));
      const erpPath = path.join(FIXTURES_DIR, 'personA_1.webp');

      const res = await verifier.verifyEnrollment({
        enrollmentWebp: proxyBuf,
        erpPhotoPath: erpPath,
      });

      expect(res.serverFaceCount).toBe(1);
      expect(res.band).toBe('MISMATCH_HARD');
      expect(res.erpMatchCosine!).toBeLessThan(0.25);
    });

    it('handles SILENT_KEYFRAME spot-check: PASS same person, FAIL different person, FAIL 2 faces', async () => {
      const personA1Path = path.join(FIXTURES_DIR, 'personA_1.webp');
      const personA2Path = path.join(FIXTURES_DIR, 'personA_2.webp');
      const personB1Path = path.join(FIXTURES_DIR, 'personB_1.webp');

      const [bufA1, bufA2, bufB1, twoFaceBuf] = await Promise.all([
        fsPromises.readFile(personA1Path),
        fsPromises.readFile(personA2Path),
        fsPromises.readFile(personB1Path),
        buildInMemoryTwoFaceWebp(personA1Path, personB1Path),
      ]);

      const enroll = await verifier.verifyEnrollment({
        enrollmentWebp: bufA1,
        erpPhotoPath: personA2Path,
      });
      expect(enroll.enrollmentEmbedding).not.toBeNull();

      // 1) Same person -> PASS
      const passSpot = await verifier.verifySpotCheck({
        primaryWebp: bufA2,
        enrollmentEmbedding: enroll.enrollmentEmbedding!,
        erpPhotoPath: personA1Path,
        livenessType: 'SILENT_KEYFRAME',
      });
      expect(passSpot.status).toBe('PASS');
      expect(passSpot.serverFaceCount).toBe(1);
      expect(passSpot.serverCosineEnroll!).toBeGreaterThanOrEqual(0.4);
      expect(passSpot.reasons).toEqual([]);

      // 2) Different person -> FAIL (enroll_cosine_low)
      const diffSpot = await verifier.verifySpotCheck({
        primaryWebp: bufB1,
        enrollmentEmbedding: enroll.enrollmentEmbedding!,
        erpPhotoPath: personA1Path,
        livenessType: 'SILENT_KEYFRAME',
      });
      expect(diffSpot.status).toBe('FAIL');
      expect(diffSpot.serverCosineEnroll!).toBeLessThan(0.4);
      expect(diffSpot.reasons.some((r) => r.startsWith('enroll_cosine_low:'))).toBe(true);

      // 3) 2-face image -> FAIL (invalid_face_count:2)
      const multiSpot = await verifier.verifySpotCheck({
        primaryWebp: twoFaceBuf,
        enrollmentEmbedding: enroll.enrollmentEmbedding!,
        erpPhotoPath: personA1Path,
        livenessType: 'SILENT_KEYFRAME',
      });
      expect(multiSpot.status).toBe('FAIL');
      expect(multiSpot.serverFaceCount).toBe(2);
      expect(multiSpot.reasons).toContain('invalid_face_count:2');
    });

    it('handles SCREEN_LUMINANCE spot-check: missing tint frame and unchanged static photo', async () => {
      const personA1Path = path.join(FIXTURES_DIR, 'personA_1.webp');
      const primaryBuf = await fsPromises.readFile(personA1Path);
      const primaryImg = await decodeImageToRgb(primaryBuf);
      const faces = await verifier.detectFaces(primaryImg);
      const enrollEmb = await verifier.extractEmbedding(primaryImg, faces[0]!.keypoints);

      // Missing tintWebp -> FAIL with missing_tint_frame
      const missingTint = await verifier.verifySpotCheck({
        primaryWebp: primaryBuf,
        enrollmentEmbedding: enrollEmb,
        erpPhotoPath: personA1Path,
        livenessType: 'SCREEN_LUMINANCE',
      });
      expect(missingTint.status).toBe('FAIL');
      expect(missingTint.reasons).toContain('missing_tint_frame');

      // Identical/unchanged tintWebp (static photo spoof) -> liveness_luminance_low_delta
      const staticSpot = await verifier.verifySpotCheck({
        primaryWebp: primaryBuf,
        tintWebp: primaryBuf,
        enrollmentEmbedding: enrollEmb,
        erpPhotoPath: personA1Path,
        livenessType: 'SCREEN_LUMINANCE',
      });
      expect(staticSpot.reasons).toContain('liveness_luminance_low_delta');
    });

    it('computes serverMeanLuma from actual pixels and detects luminance tint delta', async () => {
      const personA1Path = path.join(FIXTURES_DIR, 'personA_1.webp');
      const darkBuf = await sharp(personA1Path)
        .modulate({ brightness: 0.45 })
        .webp({ quality: 80 })
        .toBuffer();

      const darkImg = await decodeImageToRgb(darkBuf);
      expect(computeMeanLuma(darkImg)).toBeLessThan(140);

      const faces = await verifier.detectFaces(darkImg);
      expect(faces.length).toBe(1);
      const enrollEmb = await verifier.extractEmbedding(darkImg, faces[0]!.keypoints);

      const face = faces[0]!.bbox;
      const tintData = Uint8Array.from(darkImg.data);
      for (let y = 0; y < darkImg.height; y++) {
        for (let x = 0; x < darkImg.width; x++) {
          const inFace =
            x >= face.x && x < face.x + face.width && y >= face.y && y < face.y + face.height;
          const boost = inFace ? 35 : 3;
          const idx = (y * darkImg.width + x) * 3;
          tintData[idx] = Math.min(255, tintData[idx]! + boost);
          tintData[idx + 1] = Math.min(255, tintData[idx + 1]! + boost);
          tintData[idx + 2] = Math.min(255, tintData[idx + 2]! + boost);
        }
      }

      const tintBuf = await sharp(Buffer.from(tintData), {
        raw: { width: darkImg.width, height: darkImg.height, channels: 3 },
      })
        .webp({ quality: 85 })
        .toBuffer();

      const spot = await verifier.verifySpotCheck({
        primaryWebp: darkBuf,
        tintWebp: tintBuf,
        enrollmentEmbedding: enrollEmb,
        erpPhotoPath: personA1Path,
        livenessType: 'SCREEN_LUMINANCE',
      });

      expect(spot.status).toBe('PASS');
      expect(spot.livenessDeltaFace!).toBeGreaterThan(spot.livenessDeltaBg!);
      expect(spot.reasons).toEqual([]);
    });

    it('rejects non-WebP polyglot buffer on enrollment', async () => {
      const smallPngBuf = await sharp(path.join(FIXTURES_DIR, 'personA_1.webp'))
        .resize(32, 32)
        .png()
        .toBuffer();
      await expect(
        verifier.verifyEnrollment({
          enrollmentWebp: smallPngBuf,
          erpPhotoPath: path.join(FIXTURES_DIR, 'personA_1.webp'),
        }),
      ).rejects.toThrow(/RIFF\.\.\.\.WEBP/);
    });

    it('rejects oversized (> 51_200 bytes) WebP upload on enrollment', async () => {
      const oversizedWebp = Buffer.concat([
        Buffer.from('RIFF\x00\x00\x00\x00WEBP', 'binary'),
        Buffer.alloc(52_000, 0xaa),
      ]);
      await expect(
        verifier.verifyEnrollment({
          enrollmentWebp: oversizedWebp,
          erpPhotoPath: path.join(FIXTURES_DIR, 'personA_1.webp'),
        }),
      ).rejects.toThrow(/image size/);
    });

    it('fails spot-check when SCREEN_LUMINANCE tint frame has mismatched dimensions', async () => {
      const personA1Path = path.join(FIXTURES_DIR, 'personA_1.webp');
      const primaryBuf = await fsPromises.readFile(personA1Path);
      const primaryImg = await decodeImageToRgb(primaryBuf);
      const faces = await verifier.detectFaces(primaryImg);
      const enrollEmb = await verifier.extractEmbedding(primaryImg, faces[0]!.keypoints);

      const resizedTintBuf = await sharp(primaryBuf)
        .resize(160, 160, { fit: 'fill' })
        .webp({ quality: 75 })
        .toBuffer();

      const spot = await verifier.verifySpotCheck({
        primaryWebp: primaryBuf,
        tintWebp: resizedTintBuf,
        enrollmentEmbedding: enrollEmb,
        erpPhotoPath: personA1Path,
        livenessType: 'SCREEN_LUMINANCE',
      });

      expect(spot.status).toBe('FAIL');
      expect(spot.reasons).toContain('tint_dimension_mismatch');
    });

    it('produces deterministic identical cosine (> 0.999) for same face', async () => {
      const buf = await fsPromises.readFile(path.join(FIXTURES_DIR, 'personA_1.webp'));
      const img = await decodeImageToRgb(buf);
      const faces = await verifier.detectFaces(img);
      const e1 = await verifier.extractEmbedding(img, faces[0]!.keypoints);
      const e2 = await verifier.extractEmbedding(img, faces[0]!.keypoints);
      expect(cosineSimilarity(e1, e2)).toBeGreaterThan(0.999);
    });
  },
);
