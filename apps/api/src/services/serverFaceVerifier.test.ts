import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import sharp from 'sharp';
import { describe, expect, it } from 'vitest';
import {
  OnnxServerFaceVerifier,
  computeMeanLuma,
  cosineSimilarity,
  decodeImageToRgb,
  hasWebpMagicBytes,
  normalizeKeypointOrder,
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
  });

  it('rejects non-WebP buffers via RIFF....WEBP magic byte check', () => {
    expect(hasWebpMagicBytes(Buffer.from('<html>not a webp</html>'))).toBe(false);
    expect(hasWebpMagicBytes(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))).toBe(
      false,
    );
    const fakeWebpHeader = Buffer.from('RIFF\x00\x00\x00\x00WEBP', 'binary');
    expect(hasWebpMagicBytes(fakeWebpHeader)).toBe(true);
  });
});

describe.skipIf(!hasPortraitFixtures)(
  'OnnxServerFaceVerifier (real onnxruntime-node YuNet + SFace)',
  () => {
    const verifier = new OnnxServerFaceVerifier({
      yunetModelPath: path.join(MODELS_DIR, 'face_detection_yunet_2023mar.onnx'),
      sfaceModelPath: path.join(MODELS_DIR, 'face_recognition_sface_2021dec_int8.onnx'),
    });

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
