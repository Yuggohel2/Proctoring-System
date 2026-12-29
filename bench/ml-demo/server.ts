import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type SharpType from 'sharp';
import { SCORING_CONFIG_V1 } from '../../packages/shared/src/index.js';
import {
  OnnxServerFaceVerifier,
  computeMeanLuma,
  cosineSimilarity,
  decodeImageToRgb,
  type DetectedFace,
} from '../../apps/api/src/services/serverFaceVerifier.js';

const DEMO_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_DIR = path.resolve(DEMO_DIR, '../..');
const FIXTURES_DIR = path.join(REPO_DIR, 'data/fixtures');
const MODELS_DIR = path.join(REPO_DIR, 'apps/api/models');
const YUNET_PATH = path.join(MODELS_DIR, 'face_detection_yunet_2023mar.onnx');
const SFACE_PATH = path.join(MODELS_DIR, 'face_recognition_sface_2021dec_int8.onnx');

const apiRequire = createRequire(new URL('../../apps/api/package.json', import.meta.url));
const sharp = apiRequire('sharp') as typeof SharpType;

const rawPort = Number(process.env.DEMO_PORT ?? 4173);
const PORT = Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535 ? rawPort : 4173;
const HOST = '127.0.0.1';
const AUTO_OPEN = !process.argv.includes('--no-open') && process.env.NO_OPEN !== '1';
const MAX_BODY_BYTES = 8 * 1024 * 1024;

const ALLOWED_FIXTURES = new Set([
  'personA_1.webp',
  'personA_2.webp',
  'personB_1.webp',
  'multi_face.webp',
]);

const verifier = new OnnxServerFaceVerifier({
  yunetModelPath: YUNET_PATH,
  sfaceModelPath: SFACE_PATH,
  requireWebpMagic: true,
});

async function fileExists(filePath: string): Promise<boolean> {
  try {
    await fs.access(filePath);
    return true;
  } catch {
    return false;
  }
}

async function sha256File(filePath: string): Promise<string> {
  const buf = await fs.readFile(filePath);
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function decodeBase64Image(input: string): Buffer {
  const stripped = input.includes(',') ? input.slice(input.indexOf(',') + 1) : input;
  const cleaned = stripped.trim();
  if (cleaned.length === 0) {
    throw new Error('Empty image payload');
  }
  return Buffer.from(cleaned, 'base64');
}

function isImageDecodeError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false;
  const msg = err instanceof Error ? err.message : String(err);
  return /input buffer|corrupt|invalid|vips|webp|unsupported image|empty image|premature|pixel limit/i.test(
    msg,
  );
}

/**
 * Normalizes uploaded or webcam JPG/PNG/WebP images into <= 51_200 byte RIFF....WEBP
 * with EXIF auto-rotation so portrait photos stay upright.
 */
async function normalizeToWebpBuffer(raw: Buffer): Promise<Buffer> {
  const meta = await sharp(raw).rotate().metadata();
  const maxDim = Math.max(meta.width ?? 640, meta.height ?? 480);
  const pipeline =
    maxDim > 640
      ? sharp(raw).rotate().resize({ width: 640, height: 640, fit: 'inside', withoutEnlargement: true })
      : sharp(raw).rotate();

  for (const quality of [78, 65, 50, 35]) {
    const out = await pipeline.clone().webp({ quality }).toBuffer();
    if (out.byteLength <= SCORING_CONFIG_V1.maxWebpBytes) {
      return out;
    }
  }
  return sharp(raw)
    .rotate()
    .resize({ width: 480, height: 480, fit: 'inside', withoutEnlargement: true })
    .webp({ quality: 55 })
    .toBuffer();
}

let cachedMultiFaceWebp: Buffer | null = null;

async function getFixtureBuffer(name: string): Promise<Buffer | null> {
  if (!ALLOWED_FIXTURES.has(name)) return null;
  const diskPath = path.join(FIXTURES_DIR, name);
  if (await fileExists(diskPath)) {
    return fs.readFile(diskPath);
  }
  if (name === 'multi_face.webp') {
    if (cachedMultiFaceWebp) return cachedMultiFaceWebp;
    const pA = path.join(FIXTURES_DIR, 'personA_1.webp');
    const pB = path.join(FIXTURES_DIR, 'personB_1.webp');
    if (!(await fileExists(pA)) || !(await fileExists(pB))) {
      return null;
    }
    const aBuf = await sharp(pA).resize(320, 320, { fit: 'cover' }).toBuffer();
    const bBuf = await sharp(pB).resize(320, 320, { fit: 'cover' }).toBuffer();
    cachedMultiFaceWebp = await sharp({
      create: { width: 640, height: 320, channels: 3, background: { r: 240, g: 240, b: 240 } },
    })
      .composite([
        { input: aBuf, left: 0, top: 0 },
        { input: bBuf, left: 320, top: 0 },
      ])
      .webp({ quality: 75 })
      .toBuffer();
    return cachedMultiFaceWebp;
  }
  return null;
}

async function listAvailableFixtures(): Promise<string[]> {
  const available: string[] = [];
  for (const name of ['personA_1.webp', 'personA_2.webp', 'personB_1.webp']) {
    if (await fileExists(path.join(FIXTURES_DIR, name))) {
      available.push(name);
    }
  }
  if (
    (await fileExists(path.join(FIXTURES_DIR, 'multi_face.webp'))) ||
    (available.includes('personA_1.webp') && available.includes('personB_1.webp'))
  ) {
    available.push('multi_face.webp');
  }
  return available;
}

class HttpPayloadError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string,
  ) {
    super(message);
  }
}

function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    req.on('data', (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        settled = true;
        reject(new HttpPayloadError(413, 'Request body exceeds 8 MB limit'));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        const parsed = text ? JSON.parse(text) : {};
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new HttpPayloadError(400, 'Request body must be a JSON object'));
          return;
        }
        resolve(parsed as Record<string, unknown>);
      } catch {
        reject(new HttpPayloadError(400, 'Invalid JSON body'));
      }
    });
    req.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function setBaseSecurityHeaders(res: http.ServerResponse): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  setBaseSecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function formatFaceForUi(face: DetectedFace) {
  return {
    bbox: face.bbox,
    score: Number(face.score.toFixed(4)),
    keypoints: face.keypoints.map((p) => ({
      x: Number(p.x.toFixed(1)),
      y: Number(p.y.toFixed(1)),
    })),
  };
}

let cachedModelStatus:
  | { ready: true; yunetSha256: string; sfaceSha256: string }
  | { ready: false; missing: string[] }
  | null = null;

async function getModelStatus() {
  if (cachedModelStatus?.ready) return cachedModelStatus;
  const missing: string[] = [];
  if (!(await fileExists(YUNET_PATH))) missing.push('apps/api/models/face_detection_yunet_2023mar.onnx');
  if (!(await fileExists(SFACE_PATH))) missing.push('apps/api/models/face_recognition_sface_2021dec_int8.onnx');
  if (missing.length > 0) {
    cachedModelStatus = { ready: false, missing };
    return cachedModelStatus;
  }
  const [yunetSha256, sfaceSha256] = await Promise.all([
    sha256File(YUNET_PATH),
    sha256File(SFACE_PATH),
  ]);
  cachedModelStatus = { ready: true, yunetSha256, sfaceSha256 };
  return cachedModelStatus;
}

function openBrowserBestEffort(url: string): void {
  if (process.platform === 'win32') {
    execFile('cmd.exe', ['/c', 'start', '', url], () => {});
  } else if (process.platform === 'darwin') {
    execFile('open', [url], () => {});
  } else {
    execFile('xdg-open', [url], () => {});
  }
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', `http://${HOST}:${PORT}`);

    if (req.method === 'GET' && url.pathname === '/') {
      const html = await fs.readFile(path.join(DEMO_DIR, 'index.html'), 'utf8');
      setBaseSecurityHeaders(res);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/info') {
      const [modelStatus, fixtures] = await Promise.all([getModelStatus(), listAvailableFixtures()]);
      sendJson(res, 200, {
        ok: true,
        modelsReady: modelStatus.ready,
        missingModels: modelStatus.ready ? [] : modelStatus.missing,
        models: modelStatus.ready
          ? {
              yunet: { file: 'face_detection_yunet_2023mar.onnx', sha256: modelStatus.yunetSha256 },
              sface: {
                file: 'face_recognition_sface_2021dec_int8.onnx',
                sha256: modelStatus.sfaceSha256,
              },
            }
          : null,
        thresholds: {
          erpMatchVerifiedMin: SCORING_CONFIG_V1.erpMatchVerifiedMin,
          erpMatchAmberMin: SCORING_CONFIG_V1.erpMatchAmberMin,
          spotCheckEnrollCosineMin: SCORING_CONFIG_V1.spotCheckEnrollCosineMin,
          luminanceCheckMaxServerMeanLuma: SCORING_CONFIG_V1.luminanceCheckMaxServerMeanLuma,
        },
        fixtures,
      });
      return;
    }

    if (req.method === 'GET' && url.pathname.startsWith('/api/fixtures/')) {
      const name = url.pathname.slice('/api/fixtures/'.length);
      const buf = await getFixtureBuffer(name);
      if (!buf) {
        sendJson(res, 404, { error: `Fixture not available: ${name}` });
        return;
      }
      setBaseSecurityHeaders(res);
      res.writeHead(200, { 'Content-Type': 'image/webp' });
      res.end(buf);
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/verify') {
      const modelStatus = await getModelStatus();
      if (!modelStatus.ready) {
        sendJson(res, 503, {
          ok: false,
          error: `ONNX models missing (${modelStatus.missing.join(', ')}). Run "pnpm setup:models" first.`,
        });
        return;
      }

      const body = await readJsonBody(req);
      const refB64 = typeof body.referenceImageBase64 === 'string' ? body.referenceImageBase64 : '';
      const liveB64 = typeof body.liveImageBase64 === 'string' ? body.liveImageBase64 : '';
      const tintB64 = typeof body.tintImageBase64 === 'string' ? body.tintImageBase64 : '';

      if (!refB64 || !liveB64) {
        sendJson(res, 400, {
          ok: false,
          error: 'Both referenceImageBase64 and liveImageBase64 are required',
        });
        return;
      }

      const t0 = performance.now();
      let refWebp: Buffer;
      let liveWebp: Buffer;
      let tintWebp: Buffer | null;
      try {
        refWebp = await normalizeToWebpBuffer(decodeBase64Image(refB64));
        liveWebp = await normalizeToWebpBuffer(decodeBase64Image(liveB64));
        tintWebp = tintB64 ? await normalizeToWebpBuffer(decodeBase64Image(tintB64)) : null;
      } catch (err) {
        if (isImageDecodeError(err)) {
          sendJson(res, 400, {
            ok: false,
            error: err instanceof Error ? err.message : 'Invalid or unreadable image upload',
          });
          return;
        }
        throw err;
      }

      const refImg = await decodeImageToRgb(refWebp);
      const liveImg = await decodeImageToRgb(liveWebp);
      const serverMeanLuma = Number(computeMeanLuma(liveImg).toFixed(2));

      const [refFaces, liveFaces] = await Promise.all([
        verifier.detectFaces(refImg),
        verifier.detectFaces(liveImg),
      ]);

      let cosine: number | null = null;
      let band: 'VERIFIED' | 'LOW_CONFIDENCE_AMBER' | 'MISMATCH_HARD' | 'INVALID_FACE_COUNT' =
        'INVALID_FACE_COUNT';
      let triageBucket: 'GREEN' | 'AMBER' | 'RED' = 'RED';
      let liveEmbeddingPreview: number[] = [];
      let refEmbedding: number[] | null = null;
      let liveEmbedding: number[] | null = null;
      let explanation = '';

      if (refFaces.length !== 1) {
        band = 'INVALID_FACE_COUNT';
        triageBucket = 'RED';
        explanation = `Reference ERP photo must contain exactly 1 face (detected ${refFaces.length}).`;
      } else if (liveFaces.length !== 1) {
        band = 'INVALID_FACE_COUNT';
        triageBucket = 'RED';
        explanation =
          liveFaces.length === 0
            ? 'No face detected in the live candidate frame (face_missing).'
            : `Detected ${liveFaces.length} faces in the live frame (multi_face HARD violation).`;
      } else {
        [refEmbedding, liveEmbedding] = await Promise.all([
          verifier.extractEmbedding(refImg, refFaces[0]!.keypoints),
          verifier.extractEmbedding(liveImg, liveFaces[0]!.keypoints),
        ]);
        cosine = Number(cosineSimilarity(refEmbedding, liveEmbedding).toFixed(4));
        liveEmbeddingPreview = liveEmbedding.slice(0, 12).map((v) => Number(v.toFixed(4)));

        if (cosine >= SCORING_CONFIG_V1.erpMatchVerifiedMin) {
          band = 'VERIFIED';
          triageBucket = 'GREEN';
          explanation = `Identity confirmed on-the-fly: SFace cosine ${cosine.toFixed(4)} >= ${SCORING_CONFIG_V1.erpMatchVerifiedMin}.`;
        } else if (cosine >= SCORING_CONFIG_V1.erpMatchAmberMin) {
          band = 'LOW_CONFIDENCE_AMBER';
          triageBucket = 'AMBER';
          explanation = `Borderline match (${cosine.toFixed(4)} in [${SCORING_CONFIG_V1.erpMatchAmberMin}, ${SCORING_CONFIG_V1.erpMatchVerifiedMin})): queued for quick professor visual check (AMBER).`;
        } else {
          band = 'MISMATCH_HARD';
          triageBucket = 'RED';
          explanation = `Proxy / imposter detected: SFace cosine ${cosine.toFixed(4)} < ${SCORING_CONFIG_V1.erpMatchAmberMin} (erp_enrollment_mismatch HARD -> RED).`;
        }
      }

      let liveness: {
        livenessType: 'SCREEN_LUMINANCE';
        status: 'PASS' | 'FAIL';
        livenessDeltaFace: number | null;
        livenessDeltaBg: number | null;
        reasons: string[];
        spoofFlagged: boolean;
      } | null = null;

      if (tintWebp && refEmbedding && liveFaces.length === 1) {
        const tmpRefPath = path.join(os.tmpdir(), `proctor-ml-demo-ref-${crypto.randomUUID()}.webp`);
        await fs.writeFile(tmpRefPath, refWebp);
        try {
          const spotRes = await verifier.verifySpotCheck({
            primaryWebp: liveWebp,
            tintWebp,
            enrollmentEmbedding: refEmbedding,
            erpPhotoPath: tmpRefPath,
            livenessType: 'SCREEN_LUMINANCE',
          });
          const spoofFlagged = spotRes.reasons.includes('liveness_luminance_low_delta');
          liveness = {
            livenessType: 'SCREEN_LUMINANCE',
            status: spotRes.status,
            livenessDeltaFace:
              spotRes.livenessDeltaFace !== null ? Number(spotRes.livenessDeltaFace.toFixed(2)) : null,
            livenessDeltaBg:
              spotRes.livenessDeltaBg !== null ? Number(spotRes.livenessDeltaBg.toFixed(2)) : null,
            reasons: spotRes.reasons,
            spoofFlagged,
          };
          if (spoofFlagged && triageBucket === 'GREEN') {
            triageBucket = 'AMBER';
            explanation +=
              ' Screen-luminance check flagged low face reflection delta (possible static photo spoof -> AMBER).';
          }
        } finally {
          await fs.unlink(tmpRefPath).catch(() => {});
        }
      }

      const inferenceMs = Math.round(performance.now() - t0);

      sendJson(res, 200, {
        ok: true,
        inferenceMs,
        band,
        triageBucket,
        explanation,
        cosineSimilarity: cosine,
        serverFaceCount: liveFaces.length,
        serverMeanLuma,
        luminanceCheckEligible: serverMeanLuma < SCORING_CONFIG_V1.luminanceCheckMaxServerMeanLuma,
        reference: {
          width: refImg.width,
          height: refImg.height,
          faceCount: refFaces.length,
          faces: refFaces.map(formatFaceForUi),
          normalizedWebpDataUrl: `data:image/webp;base64,${refWebp.toString('base64')}`,
          sizeBytes: refWebp.byteLength,
        },
        live: {
          width: liveImg.width,
          height: liveImg.height,
          faceCount: liveFaces.length,
          faces: liveFaces.map(formatFaceForUi),
          normalizedWebpDataUrl: `data:image/webp;base64,${liveWebp.toString('base64')}`,
          sizeBytes: liveWebp.byteLength,
        },
        embeddingPreview: liveEmbeddingPreview,
        liveness,
      });
      return;
    }

    sendJson(res, 404, { ok: false, error: 'Not found' });
  } catch (err) {
    if (err instanceof HttpPayloadError) {
      sendJson(res, err.statusCode, { ok: false, error: err.message });
      return;
    }
    const message = err instanceof Error ? err.message : String(err);
    sendJson(res, 500, { ok: false, error: message });
  }
});

server.on('error', (err: NodeJS.ErrnoException) => {
  if (err.code === 'EADDRINUSE') {
    console.error(
      `[ml-demo] Port ${PORT} is already in use. Open http://${HOST}:${PORT} or run with DEMO_PORT=${PORT + 1}.`,
    );
    process.exit(1);
  }
  console.error('[ml-demo] Server error:', err.message);
  process.exit(1);
});

server.listen(PORT, HOST, async () => {
  const url = `http://${HOST}:${PORT}`;
  const status = await getModelStatus();
  console.log(`[ml-demo] ML Output Checker running at ${url}`);
  if (status.ready) {
    console.log(`[ml-demo] Real YuNet + SFace ONNX models loaded from ${MODELS_DIR}`);
  } else {
    console.warn(`[ml-demo] Missing models (${status.missing.join(', ')}) — run "pnpm setup:models"`);
  }
  if (AUTO_OPEN) {
    openBrowserBestEffort(url);
  }
});
