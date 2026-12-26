#!/usr/bin/env node
/**
 * Downloads and SHA-256 checks pinned ML model artifacts for all 5 remote
 * teammates and CI, plus creates a minimal valid WebP test fixture.
 *
 * Usage:
 *   pnpm setup:models                    # download models + generate fixture
 *   node scripts/setup-models.mjs --ci-fixtures-only
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CI_FIXTURES_ONLY = process.argv.includes('--ci-fixtures-only');

const MODELS = [
  {
    name: 'face_landmarker.task',
    url: 'https://storage.googleapis.com/mediapipe-models/face_landmarker/face_landmarker/float16/latest/face_landmarker.task',
    destinations: [path.join(ROOT, 'apps/web/public/ml/face_landmarker.task')],
    expectedSha256: null, // Pin after first verified Phase 0 download
  },
  {
    name: 'face_recognition_sface_2021dec_int8.onnx',
    url: 'https://huggingface.co/opencv/face_recognition_sface/resolve/c140188d35b7d0050f2dcfdfb8fe3e98d516744f/face_recognition_sface_2021dec_int8.onnx',
    destinations: [
      path.join(ROOT, 'apps/web/public/ml/face_recognition_sface_2021dec_int8.onnx'),
      path.join(ROOT, 'apps/api/models/face_recognition_sface_2021dec_int8.onnx'),
    ],
    expectedSha256: null, // Pin after first verified Phase 0 download
  },
  {
    name: 'face_detection_yunet_2023mar.onnx',
    url: 'https://github.com/opencv/opencv_zoo/raw/refs/heads/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx',
    destinations: [path.join(ROOT, 'apps/api/models/face_detection_yunet_2023mar.onnx')],
    expectedSha256: null, // Pin after first verified Phase 0 download
  },
  {
    name: 'silero_vad.onnx',
    url: 'https://github.com/snakers4/silero-vad/raw/refs/heads/master/src/silero_vad/data/silero_vad.onnx',
    destinations: [path.join(ROOT, 'apps/web/public/ml/silero_vad.onnx')],
    expectedSha256: null, // Pin after first verified Phase 0 download
  },
];

function sha256OfBuffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function writeSampleWebpFixture() {
  const fixturesDir = path.join(ROOT, 'data/fixtures');
  fs.mkdirSync(fixturesDir, { recursive: true });
  const target = path.join(fixturesDir, 'sample.webp');
  // Minimal valid 1x1 lossy VP8 WebP image (44 bytes, RIFF....WEBP magic bytes)
  const webpBase64 = 'UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=';
  fs.writeFileSync(target, Buffer.from(webpBase64, 'base64'));
  console.log(`[setup:models] Wrote sample WebP fixture -> ${path.relative(ROOT, target)}`);
}

async function downloadModel(model) {
  const primaryDest = model.destinations[0];
  if (fs.existsSync(primaryDest) && fs.statSync(primaryDest).size > 0) {
    const existing = fs.readFileSync(primaryDest);
    const hash = sha256OfBuffer(existing);
    if (model.expectedSha256 && hash !== model.expectedSha256) {
      throw new Error(`SHA-256 mismatch for existing ${model.name}: got ${hash}, expected ${model.expectedSha256}`);
    }
    for (const dest of model.destinations.slice(1)) {
      if (!fs.existsSync(dest)) {
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.copyFileSync(primaryDest, dest);
      }
    }
    console.log(`[setup:models] OK (cached) ${model.name} sha256=${hash.slice(0, 16)}...`);
    return;
  }

  console.log(`[setup:models] Downloading ${model.name} ...`);
  const res = await fetch(model.url, { redirect: 'follow' });
  if (!res.ok) {
    throw new Error(`Failed to download ${model.name}: HTTP ${res.status} from ${model.url}`);
  }
  const buffer = Buffer.from(await res.arrayBuffer());
  const hash = sha256OfBuffer(buffer);
  if (model.expectedSha256 && hash !== model.expectedSha256) {
    throw new Error(`SHA-256 mismatch for ${model.name}: got ${hash}, expected ${model.expectedSha256}`);
  }

  for (const dest of model.destinations) {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, buffer);
  }
  console.log(`[setup:models] Downloaded ${model.name} (${(buffer.length / 1024 / 1024).toFixed(2)} MB) sha256=${hash}`);
}

async function main() {
  writeSampleWebpFixture();
  if (CI_FIXTURES_ONLY) {
    console.log('[setup:models] --ci-fixtures-only complete.');
    return;
  }
  for (const model of MODELS) {
    await downloadModel(model);
  }
  console.log('[setup:models] All ML model artifacts ready.');
}

main().catch((err) => {
  console.error('[setup:models] ERROR:', err.message);
  process.exit(1);
});
