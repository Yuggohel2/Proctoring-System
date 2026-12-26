import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import sharp from 'sharp';
import * as ort from 'onnxruntime-node';
import {
  CANONICAL_SFACE_5PTS,
  SCORING_CONFIG_V1,
  estimateUmeyama2D,
  type LivenessType,
  type Point2D,
  type SimilarityTransform2D,
} from '@proctor/shared';
import type {
  EnrollmentVerifyResult,
  ServerFaceVerifier,
  SpotCheckVerifyResult,
} from '../contracts/mlAndTriage.js';

export interface DecodedRgbImage {
  data: Uint8Array;
  width: number;
  height: number;
  channels: 3;
}

export interface DetectedFace {
  bbox: { x: number; y: number; width: number; height: number };
  score: number;
  /** Ordered: [viewerLeftEye, viewerRightEye, nose, viewerLeftMouth, viewerRightMouth] */
  keypoints: [Point2D, Point2D, Point2D, Point2D, Point2D];
  landmarksSwapped: boolean;
}

export interface ServerFaceVerifierOptions {
  yunetModelPath?: string;
  sfaceModelPath?: string;
  maxConcurrentJobs?: number;
  intraOpNumThreads?: number;
  scoreThreshold?: number;
  nmsThreshold?: number;
  /** Set false only for non-WebP test fixtures. Default true. */
  requireWebpMagic?: boolean;
}

const SERVICE_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_MODELS_DIR = path.resolve(SERVICE_DIR, '../../models');
const YUNET_INPUT_SIZE = 640;
const SFACE_INPUT_SIZE = 112;
const SFACE_EMBEDDING_DIM = 128;
const MAX_DECODE_INPUT_PIXELS = 4096 * 4096;
const MIN_LIVENESS_FACE_LUMA_DELTA = 2.0;
const YUNET_STRIDES = [8, 16, 32] as const;
const DEFAULT_SCORE_THRESHOLD = 0.6;
const DEFAULT_NMS_THRESHOLD = 0.3;
const TOP_K_PRE_NMS = 5000;
const TOP_K_POST_NMS = 750;

/**
 * Verifies RIFF....WEBP magic bytes (Section 4 & AGENTS.md Section 4).
 */
export function hasWebpMagicBytes(buf: Buffer): boolean {
  if (buf.length < 12) return false;
  return (
    buf[0] === 0x52 && // R
    buf[1] === 0x49 && // I
    buf[2] === 0x46 && // F
    buf[3] === 0x46 && // F
    buf[8] === 0x57 && // W
    buf[9] === 0x45 && // E
    buf[10] === 0x42 && // B
    buf[11] === 0x50 // P
  );
}

/**
 * Validates client-uploaded WebP frame size (<= 51_200 bytes) and RIFF....WEBP magic bytes.
 */
function validateClientWebpBuffer(buf: Buffer, label: string, requireMagic: boolean): void {
  if (buf.byteLength === 0 || buf.byteLength > SCORING_CONFIG_V1.maxWebpBytes) {
    throw new Error(
      `Invalid ${label} image size: ${buf.byteLength} bytes (must be 1..${SCORING_CONFIG_V1.maxWebpBytes})`,
    );
  }
  if (requireMagic && !hasWebpMagicBytes(buf)) {
    throw new Error(`Invalid ${label} image: expected RIFF....WEBP magic bytes`);
  }
}

/**
 * Enforces viewer-left -> viewer-right landmark ordering invariant:
 *   eye0.x < eye1.x and mouth0.x < mouth1.x.
 */
export function normalizeKeypointOrder(
  points: readonly Point2D[],
): { points: [Point2D, Point2D, Point2D, Point2D, Point2D]; swapped: boolean } {
  if (points.length !== 5) {
    throw new Error(`Expected exactly 5 facial keypoints, received ${points.length}`);
  }
  let swapped = false;
  let eye0 = points[0]!;
  let eye1 = points[1]!;
  const nose = points[2]!;
  let mouth0 = points[3]!;
  let mouth1 = points[4]!;

  if (eye0.x > eye1.x) {
    [eye0, eye1] = [eye1, eye0];
    swapped = true;
  }
  if (mouth0.x > mouth1.x) {
    [mouth0, mouth1] = [mouth1, mouth0];
    swapped = true;
  }

  return { points: [eye0, eye1, nose, mouth0, mouth1], swapped };
}

/**
 * Returns true iff normalized keypoints satisfy strict Umeyama ordering
 * (non-collinear eyes and mouth corners: eye0.x < eye1.x and mouth0.x < mouth1.x).
 */
export function hasValidKeypointGeometry(
  points: readonly [Point2D, Point2D, Point2D, Point2D, Point2D],
): boolean {
  return points[0].x < points[1].x && points[3].x < points[4].x;
}

export function cosineSimilarity(a: ArrayLike<number>, b: ArrayLike<number>): number {
  if (a.length !== b.length || a.length === 0) {
    throw new Error(`Embedding length mismatch: ${a.length} vs ${b.length}`);
  }
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i++) {
    const va = a[i]!;
    const vb = b[i]!;
    dot += va * vb;
    normA += va * va;
    normB += vb * vb;
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom < 1e-12 ? 0 : dot / denom;
}

export function l2Normalize(vec: ArrayLike<number>): number[] {
  let normSq = 0;
  for (let i = 0; i < vec.length; i++) {
    const v = vec[i]!;
    normSq += v * v;
  }
  const norm = Math.sqrt(normSq);
  const out = new Array<number>(vec.length);
  if (norm < 1e-12) {
    out.fill(0);
    return out;
  }
  for (let i = 0; i < vec.length; i++) {
    out[i] = vec[i]! / norm;
  }
  return out;
}

/**
 * Simple FIFO async semaphore bounding concurrent ONNX inference jobs.
 */
class AsyncSemaphore {
  private active = 0;
  private readonly queue: Array<() => void> = [];

  constructor(private readonly maxConcurrent: number) {
    if (maxConcurrent < 1) {
      throw new Error(`maxConcurrent must be >= 1, got ${maxConcurrent}`);
    }
  }

  async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.active >= this.maxConcurrent) {
      await new Promise<void>((resolve) => this.queue.push(resolve));
    } else {
      this.active++;
    }
    try {
      return await fn();
    } finally {
      const next = this.queue.shift();
      if (next) {
        next();
      } else {
        this.active--;
      }
    }
  }
}

function clamp01(v: number): number {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function invertSimilarityTransform(t: SimilarityTransform2D): {
  a: number;
  b: number;
  tx: number;
  ty: number;
} {
  if (t.scale < 1e-12) {
    throw new Error('Cannot invert degenerate similarity transform');
  }
  const invA = t.cosTheta / t.scale;
  const invB = -t.sinTheta / t.scale;
  const invTx = -(invA * t.tx - invB * t.ty);
  const invTy = -(invB * t.tx + invA * t.ty);
  return { a: invA, b: invB, tx: invTx, ty: invTy };
}

/**
 * Decodes an image buffer (WebP/JPEG/PNG) via sharp into raw RGB uint8 pixels,
 * auto-orienting EXIF metadata so rotated phone/ERP photos align properly.
 */
export async function decodeImageToRgb(buffer: Buffer): Promise<DecodedRgbImage> {
  const { data, info } = await sharp(buffer, { limitInputPixels: MAX_DECODE_INPUT_PIXELS })
    .rotate()
    .removeAlpha()
    .toColorspace('srgb')
    .raw()
    .toBuffer({ resolveWithObject: true });

  if (info.channels !== 3) {
    throw new Error(`Expected 3 RGB channels after decode, got ${info.channels}`);
  }

  return {
    data: new Uint8Array(data.buffer, data.byteOffset, data.byteLength),
    width: info.width,
    height: info.height,
    channels: 3,
  };
}

/**
 * Computes mean BT.601 luminance [0..255] strictly server-side from decoded RGB pixels.
 */
export function computeMeanLuma(img: DecodedRgbImage): number {
  const { data, width, height } = img;
  const totalPixels = width * height;
  if (totalPixels === 0) return 0;

  let sum = 0;
  for (let i = 0; i < data.length; i += 3) {
    sum += 0.299 * data[i]! + 0.587 * data[i + 1]! + 0.114 * data[i + 2]!;
  }
  return sum / totalPixels;
}

function computeFaceAndBgLuma(
  img: DecodedRgbImage,
  bbox: { x: number; y: number; width: number; height: number },
): { faceLuma: number; bgLuma: number } {
  const { data, width, height } = img;
  const x0 = Math.max(0, Math.floor(bbox.x));
  const y0 = Math.max(0, Math.floor(bbox.y));
  const x1 = Math.min(width, Math.ceil(bbox.x + bbox.width));
  const y1 = Math.min(height, Math.ceil(bbox.y + bbox.height));

  let faceSum = 0;
  let faceCount = 0;
  let bgSum = 0;
  let bgCount = 0;

  for (let y = 0; y < height; y++) {
    const inY = y >= y0 && y < y1;
    for (let x = 0; x < width; x++) {
      const idx = (y * width + x) * 3;
      const luma = 0.299 * data[idx]! + 0.587 * data[idx + 1]! + 0.114 * data[idx + 2]!;
      if (inY && x >= x0 && x < x1) {
        faceSum += luma;
        faceCount++;
      } else {
        bgSum += luma;
        bgCount++;
      }
    }
  }

  return {
    faceLuma: faceCount > 0 ? faceSum / faceCount : 0,
    bgLuma: bgCount > 0 ? bgSum / bgCount : 0,
  };
}

/**
 * Aspect-preserving letterbox resize to 640x640 NCHW BGR float32 [0..255] for YuNet.
 */
export async function letterboxForYuNet(img: DecodedRgbImage): Promise<{
  tensor: ort.Tensor;
  scale: number;
  padX: number;
  padY: number;
}> {
  const scale = Math.min(YUNET_INPUT_SIZE / img.width, YUNET_INPUT_SIZE / img.height);
  const resizedW = Math.max(1, Math.round(img.width * scale));
  const resizedH = Math.max(1, Math.round(img.height * scale));
  const padX = Math.floor((YUNET_INPUT_SIZE - resizedW) / 2);
  const padY = Math.floor((YUNET_INPUT_SIZE - resizedH) / 2);

  const resized = await sharp(
    Buffer.from(img.data.buffer, img.data.byteOffset, img.data.byteLength),
    { raw: { width: img.width, height: img.height, channels: 3 } },
  )
    .resize(resizedW, resizedH, { fit: 'fill' })
    .raw()
    .toBuffer();

  const planeSize = YUNET_INPUT_SIZE * YUNET_INPUT_SIZE;
  const nchw = new Float32Array(3 * planeSize);

  for (let y = 0; y < resizedH; y++) {
    const dstRow = (y + padY) * YUNET_INPUT_SIZE;
    const srcRow = y * resizedW * 3;
    for (let x = 0; x < resizedW; x++) {
      const srcIdx = srcRow + x * 3;
      const dstIdx = dstRow + (x + padX);
      // OpenCV Zoo YuNet expects BGR [0..255]
      nchw[dstIdx] = resized[srcIdx + 2]!;
      nchw[planeSize + dstIdx] = resized[srcIdx + 1]!;
      nchw[2 * planeSize + dstIdx] = resized[srcIdx]!;
    }
  }

  return {
    tensor: new ort.Tensor('float32', nchw, [1, 3, YUNET_INPUT_SIZE, YUNET_INPUT_SIZE]),
    scale,
    padX,
    padY,
  };
}

function computeIoU(
  a: { x: number; y: number; width: number; height: number },
  b: { x: number; y: number; width: number; height: number },
): number {
  const x1 = Math.max(a.x, b.x);
  const y1 = Math.max(a.y, b.y);
  const x2 = Math.min(a.x + a.width, b.x + b.width);
  const y2 = Math.min(a.y + a.height, b.y + b.height);
  const inter = Math.max(0, x2 - x1) * Math.max(0, y2 - y1);
  const areaA = Math.max(0, a.width) * Math.max(0, a.height);
  const areaB = Math.max(0, b.width) * Math.max(0, b.height);
  const union = areaA + areaB - inter;
  return union > 0 ? inter / union : 0;
}

/**
 * Decodes all 12 raw multi-scale YuNet output tensors (cls/obj/bbox/kps across strides 8, 16, 32),
 * runs greedy NMS (IoU <= 0.30, top-K 5000 pre-NMS / 750 post-NMS), and maps coordinates back
 * to original image pixel space via inverse letterbox.
 */
export function decodeYuNetOutputs(
  outputs: ort.InferenceSession.OnnxValueMapType,
  meta: { scale: number; padX: number; padY: number; origWidth: number; origHeight: number },
  scoreThreshold = DEFAULT_SCORE_THRESHOLD,
  nmsThreshold = DEFAULT_NMS_THRESHOLD,
): DetectedFace[] {
  const candidates: DetectedFace[] = [];

  for (const stride of YUNET_STRIDES) {
    const clsTensor = outputs[`cls_${stride}`];
    const objTensor = outputs[`obj_${stride}`];
    const bboxTensor = outputs[`bbox_${stride}`];
    const kpsTensor = outputs[`kps_${stride}`];

    if (!clsTensor || !objTensor || !bboxTensor || !kpsTensor) {
      throw new Error(
        `Missing YuNet output tensors for stride ${stride}. Available: ${Object.keys(outputs).join(', ')}`,
      );
    }

    const clsData = clsTensor.data as Float32Array;
    const objData = objTensor.data as Float32Array;
    const bboxData = bboxTensor.data as Float32Array;
    const kpsData = kpsTensor.data as Float32Array;

    const cols = Math.floor(YUNET_INPUT_SIZE / stride);
    const rows = Math.floor(YUNET_INPUT_SIZE / stride);

    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        const idx = r * cols + c;
        const score = Math.sqrt(clamp01(clsData[idx]!) * clamp01(objData[idx]!));
        if (score < scoreThreshold) continue;

        const bOff = idx * 4;
        const cx = (c + bboxData[bOff]!) * stride;
        const cy = (r + bboxData[bOff + 1]!) * stride;
        const bw = Math.exp(bboxData[bOff + 2]!) * stride;
        const bh = Math.exp(bboxData[bOff + 3]!) * stride;

        const rawX1 = (cx - bw / 2 - meta.padX) / meta.scale;
        const rawY1 = (cy - bh / 2 - meta.padY) / meta.scale;
        const rawX2 = (cx + bw / 2 - meta.padX) / meta.scale;
        const rawY2 = (cy + bh / 2 - meta.padY) / meta.scale;
        const x = Math.max(0, Math.min(meta.origWidth, rawX1));
        const y = Math.max(0, Math.min(meta.origHeight, rawY1));
        const x2 = Math.max(x, Math.min(meta.origWidth, rawX2));
        const y2 = Math.max(y, Math.min(meta.origHeight, rawY2));
        const width = x2 - x;
        const height = y2 - y;

        const kOff = idx * 10;
        const rawKps: Point2D[] = [];
        for (let k = 0; k < 5; k++) {
          const kxLb = (c + kpsData[kOff + k * 2]!) * stride;
          const kyLb = (r + kpsData[kOff + k * 2 + 1]!) * stride;
          rawKps.push({
            x: (kxLb - meta.padX) / meta.scale,
            y: (kyLb - meta.padY) / meta.scale,
          });
        }

        const { points, swapped } = normalizeKeypointOrder(rawKps);
        if (!hasValidKeypointGeometry(points)) {
          continue; // Discard degenerate/collinear detections that cannot be Umeyama-aligned
        }
        candidates.push({
          bbox: { x, y, width, height },
          score,
          keypoints: points,
          landmarksSwapped: swapped,
        });
      }
    }
  }

  candidates.sort((a, b) => b.score - a.score);
  const topCandidates =
    candidates.length > TOP_K_PRE_NMS ? candidates.slice(0, TOP_K_PRE_NMS) : candidates;

  const kept: DetectedFace[] = [];
  const suppressed = new Uint8Array(topCandidates.length);

  for (let i = 0; i < topCandidates.length && kept.length < TOP_K_POST_NMS; i++) {
    if (suppressed[i]) continue;
    const current = topCandidates[i]!;
    kept.push(current);

    for (let j = i + 1; j < topCandidates.length; j++) {
      if (suppressed[j]) continue;
      if (computeIoU(current.bbox, topCandidates[j]!.bbox) > nmsThreshold) {
        suppressed[j] = 1;
      }
    }
  }

  return kept;
}

/**
 * Warps a raw RGB image onto a 112x112 NCHW RGB float32 [0..255] tensor for SFace
 * using frozen @proctor/shared estimateUmeyama2D + bilinear resampling.
 */
export function warpFaceToSfaceTensor(
  img: DecodedRgbImage,
  keypoints: readonly Point2D[],
): ort.Tensor {
  const { points } = normalizeKeypointOrder(keypoints);
  if (!hasValidKeypointGeometry(points)) {
    throw new Error('Degenerate facial keypoints: eye or mouth x-coordinates are equal');
  }
  const forward = estimateUmeyama2D(points, CANONICAL_SFACE_5PTS);
  const inv = invertSimilarityTransform(forward);

  const planeSize = SFACE_INPUT_SIZE * SFACE_INPUT_SIZE;
  const nchw = new Float32Array(3 * planeSize);
  const { data, width, height } = img;

  for (let dy = 0; dy < SFACE_INPUT_SIZE; dy++) {
    for (let dx = 0; dx < SFACE_INPUT_SIZE; dx++) {
      const sx = inv.a * dx - inv.b * dy + inv.tx;
      const sy = inv.b * dx + inv.a * dy + inv.ty;

      const x0 = Math.floor(sx);
      const y0 = Math.floor(sy);
      const fx = sx - x0;
      const fy = sy - y0;

      const dstIdx = dy * SFACE_INPUT_SIZE + dx;

      if (x0 < -1 || y0 < -1 || x0 >= width || y0 >= height) {
        continue;
      }

      const sample = (px: number, py: number, c: number): number => {
        if (px < 0 || py < 0 || px >= width || py >= height) return 0;
        return data[(py * width + px) * 3 + c]!;
      };

      const w00 = (1 - fx) * (1 - fy);
      const w10 = fx * (1 - fy);
      const w01 = (1 - fx) * fy;
      const w11 = fx * fy;

      const r =
        w00 * sample(x0, y0, 0) +
        w10 * sample(x0 + 1, y0, 0) +
        w01 * sample(x0, y0 + 1, 0) +
        w11 * sample(x0 + 1, y0 + 1, 0);
      const g =
        w00 * sample(x0, y0, 1) +
        w10 * sample(x0 + 1, y0, 1) +
        w01 * sample(x0, y0 + 1, 1) +
        w11 * sample(x0 + 1, y0 + 1, 1);
      const b =
        w00 * sample(x0, y0, 2) +
        w10 * sample(x0 + 1, y0, 2) +
        w01 * sample(x0, y0 + 1, 2) +
        w11 * sample(x0 + 1, y0 + 1, 2);

      // OpenCV FaceRecognizerSF::feature calls blobFromImage(..., swapRB=true) -> NCHW RGB [0, 255]
      nchw[dstIdx] = r;
      nchw[planeSize + dstIdx] = g;
      nchw[2 * planeSize + dstIdx] = b;
    }
  }

  return new ort.Tensor('float32', nchw, [1, 3, SFACE_INPUT_SIZE, SFACE_INPUT_SIZE]);
}

export class OnnxServerFaceVerifier implements ServerFaceVerifier {
  private readonly yunetModelPath: string;
  private readonly sfaceModelPath: string;
  private readonly intraOpNumThreads: number;
  private readonly scoreThreshold: number;
  private readonly nmsThreshold: number;
  private readonly requireWebpMagic: boolean;
  private readonly semaphore: AsyncSemaphore;

  private yunetSessionPromise: Promise<ort.InferenceSession> | null = null;
  private sfaceSessionPromise: Promise<ort.InferenceSession> | null = null;

  constructor(options: ServerFaceVerifierOptions = {}) {
    this.yunetModelPath =
      options.yunetModelPath ?? path.join(DEFAULT_MODELS_DIR, 'face_detection_yunet_2023mar.onnx');
    this.sfaceModelPath =
      options.sfaceModelPath ??
      path.join(DEFAULT_MODELS_DIR, 'face_recognition_sface_2021dec_int8.onnx');

    const envConcurrency = Number(process.env.MAX_CONCURRENT_ML_JOBS ?? 2);
    const maxConcurrent =
      options.maxConcurrentJobs ??
      (Number.isFinite(envConcurrency) && envConcurrency >= 1 ? envConcurrency : 2);
    this.semaphore = new AsyncSemaphore(maxConcurrent);
    this.intraOpNumThreads = options.intraOpNumThreads ?? 2;
    this.scoreThreshold = options.scoreThreshold ?? DEFAULT_SCORE_THRESHOLD;
    this.nmsThreshold = options.nmsThreshold ?? DEFAULT_NMS_THRESHOLD;
    this.requireWebpMagic = options.requireWebpMagic ?? true;
  }

  private getYuNetSession(): Promise<ort.InferenceSession> {
    if (!this.yunetSessionPromise) {
      this.yunetSessionPromise = ort.InferenceSession.create(this.yunetModelPath, {
        executionProviders: ['cpu'],
        intraOpNumThreads: this.intraOpNumThreads,
        logSeverityLevel: 3,
      }).catch((err) => {
        this.yunetSessionPromise = null;
        throw err;
      });
    }
    return this.yunetSessionPromise;
  }

  private getSFaceSession(): Promise<ort.InferenceSession> {
    if (!this.sfaceSessionPromise) {
      this.sfaceSessionPromise = ort.InferenceSession.create(this.sfaceModelPath, {
        executionProviders: ['cpu'],
        intraOpNumThreads: this.intraOpNumThreads,
        logSeverityLevel: 3,
      }).catch((err) => {
        this.sfaceSessionPromise = null;
        throw err;
      });
    }
    return this.sfaceSessionPromise;
  }

  async detectFaces(img: DecodedRgbImage): Promise<DetectedFace[]> {
    return this.semaphore.run(async () => {
      const session = await this.getYuNetSession();
      const { tensor, scale, padX, padY } = await letterboxForYuNet(img);
      const inputName = session.inputNames[0]!;
      const outputs = await session.run({ [inputName]: tensor });
      return decodeYuNetOutputs(
        outputs,
        { scale, padX, padY, origWidth: img.width, origHeight: img.height },
        this.scoreThreshold,
        this.nmsThreshold,
      );
    });
  }

  async extractEmbedding(img: DecodedRgbImage, keypoints: readonly Point2D[]): Promise<number[]> {
    return this.semaphore.run(async () => {
      const session = await this.getSFaceSession();
      const alignedTensor = warpFaceToSfaceTensor(img, keypoints);
      const inputName = session.inputNames[0]!;
      const outputs = await session.run({ [inputName]: alignedTensor });
      const outputName = session.outputNames[0]!;
      const rawEmbedding = outputs[outputName]!.data as Float32Array;
      return l2Normalize(rawEmbedding);
    });
  }

  /**
   * Computes ERP photo embedding strictly on-the-fly (zero permanent biometrics in users table).
   */
  private async extractErpEmbeddingOnTheFly(erpPhotoPath: string): Promise<number[] | null> {
    const erpBuf = await fs.readFile(erpPhotoPath);
    const erpImg = await decodeImageToRgb(erpBuf);
    const erpFaces = await this.detectFaces(erpImg);
    if (erpFaces.length === 0) return null;
    return this.extractEmbedding(erpImg, erpFaces[0]!.keypoints);
  }

  async verifyEnrollment(params: {
    enrollmentWebp: Buffer;
    erpPhotoPath: string;
  }): Promise<EnrollmentVerifyResult> {
    validateClientWebpBuffer(params.enrollmentWebp, 'enrollment', this.requireWebpMagic);

    const enrollImg = await decodeImageToRgb(params.enrollmentWebp);
    const serverMeanLuma = computeMeanLuma(enrollImg);
    const faces = await this.detectFaces(enrollImg);
    const serverFaceCount = faces.length;

    if (serverFaceCount !== 1) {
      return {
        serverFaceCount,
        serverMeanLuma,
        erpMatchCosine: null,
        enrollmentEmbedding: null,
        band: 'INVALID_FACE_COUNT',
      };
    }

    const enrollmentEmbedding = await this.extractEmbedding(enrollImg, faces[0]!.keypoints);
    const erpEmbedding = await this.extractErpEmbeddingOnTheFly(params.erpPhotoPath);

    if (!erpEmbedding) {
      return {
        serverFaceCount,
        serverMeanLuma,
        erpMatchCosine: 0,
        enrollmentEmbedding,
        band: 'MISMATCH_HARD',
      };
    }

    const erpMatchCosine = cosineSimilarity(enrollmentEmbedding, erpEmbedding);
    let band: EnrollmentVerifyResult['band'];
    if (erpMatchCosine >= SCORING_CONFIG_V1.erpMatchVerifiedMin) {
      band = 'VERIFIED';
    } else if (erpMatchCosine >= SCORING_CONFIG_V1.erpMatchAmberMin) {
      band = 'LOW_CONFIDENCE_AMBER';
    } else {
      band = 'MISMATCH_HARD';
    }

    return {
      serverFaceCount,
      serverMeanLuma,
      erpMatchCosine,
      enrollmentEmbedding,
      band,
    };
  }

  async verifySpotCheck(params: {
    primaryWebp: Buffer;
    tintWebp?: Buffer;
    enrollmentEmbedding: number[];
    erpPhotoPath: string;
    livenessType: LivenessType;
  }): Promise<SpotCheckVerifyResult> {
    validateClientWebpBuffer(params.primaryWebp, 'spot-check primary', this.requireWebpMagic);
    if (params.tintWebp) {
      validateClientWebpBuffer(params.tintWebp, 'spot-check tint', this.requireWebpMagic);
    }
    if (params.enrollmentEmbedding.length !== SFACE_EMBEDDING_DIM) {
      throw new Error(
        `Invalid enrollmentEmbedding length: expected ${SFACE_EMBEDDING_DIM}, got ${params.enrollmentEmbedding.length}`,
      );
    }

    const primaryImg = await decodeImageToRgb(params.primaryWebp);
    const faces = await this.detectFaces(primaryImg);
    const serverFaceCount = faces.length;
    const reasons: string[] = [];

    if (serverFaceCount !== 1) {
      reasons.push(`invalid_face_count:${serverFaceCount}`);
      return {
        serverFaceCount,
        serverCosineEnroll: null,
        serverCosineErp: null,
        livenessDeltaFace: null,
        livenessDeltaBg: null,
        status: 'FAIL',
        reasons,
      };
    }

    const spotEmbedding = await this.extractEmbedding(primaryImg, faces[0]!.keypoints);
    const serverCosineEnroll = cosineSimilarity(spotEmbedding, params.enrollmentEmbedding);

    let serverCosineErp: number | null = null;
    try {
      const erpEmbedding = await this.extractErpEmbeddingOnTheFly(params.erpPhotoPath);
      if (erpEmbedding) {
        serverCosineErp = cosineSimilarity(spotEmbedding, erpEmbedding);
      }
    } catch {
      serverCosineErp = null;
    }

    let hardFail = false;
    if (serverCosineEnroll < SCORING_CONFIG_V1.spotCheckEnrollCosineMin) {
      hardFail = true;
      reasons.push(`enroll_cosine_low:${serverCosineEnroll.toFixed(4)}`);
    }

    let livenessDeltaFace: number | null = null;
    let livenessDeltaBg: number | null = null;

    if (params.livenessType === 'SCREEN_LUMINANCE') {
      if (!params.tintWebp) {
        hardFail = true;
        reasons.push('missing_tint_frame');
      } else {
        const tintImg = await decodeImageToRgb(params.tintWebp);
        if (tintImg.width !== primaryImg.width || tintImg.height !== primaryImg.height) {
          hardFail = true;
          reasons.push('tint_dimension_mismatch');
        } else {
          const before = computeFaceAndBgLuma(primaryImg, faces[0]!.bbox);
          const during = computeFaceAndBgLuma(tintImg, faces[0]!.bbox);
          livenessDeltaFace = Math.abs(during.faceLuma - before.faceLuma);
          livenessDeltaBg = Math.abs(during.bgLuma - before.bgLuma);

          if (!(livenessDeltaFace >= MIN_LIVENESS_FACE_LUMA_DELTA && livenessDeltaFace > livenessDeltaBg)) {
            reasons.push('liveness_luminance_low_delta');
          }
        }
      }
    }

    return {
      serverFaceCount,
      serverCosineEnroll,
      serverCosineErp,
      livenessDeltaFace,
      livenessDeltaBg,
      status: hardFail ? 'FAIL' : 'PASS',
      reasons,
    };
  }
}

export type { Point2D } from '@proctor/shared';

export function createServerFaceVerifier(
  options?: ServerFaceVerifierOptions,
): OnnxServerFaceVerifier {
  return new OnnxServerFaceVerifier(options);
}
