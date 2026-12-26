export interface Point2D {
  x: number;
  y: number;
}

/**
 * Canonical SFace 112x112 5-point target coordinates (viewer-left to viewer-right):
 * [viewerLeftEye, viewerRightEye, noseTip, viewerLeftMouth, viewerRightMouth]
 */
export const CANONICAL_SFACE_5PTS: readonly [Point2D, Point2D, Point2D, Point2D, Point2D] = [
  { x: 38.2946, y: 51.6963 },
  { x: 73.5318, y: 51.5014 },
  { x: 56.0252, y: 71.7366 },
  { x: 41.5493, y: 92.3655 },
  { x: 70.7299, y: 92.2041 },
];

export interface SimilarityTransform2D {
  scale: number;
  cosTheta: number;
  sinTheta: number;
  tx: number;
  ty: number;
}

function midpoint(a: Point2D, b: Point2D): Point2D {
  return { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
}

/**
 * Extracts gaze-invariant 5-point alignment landmarks from MediaPipe 478-point mesh.
 * Uses orbital eye-corner midpoints (33/133 and 362/263) — NEVER iris centers 468/473 —
 * and enforces image-space ordering (eye0.x < eye1.x, mouth0.x < mouth1.x).
 */
export function extractMediaPipeOrbital5Points(
  landmarks: readonly Point2D[],
  frameWidth: number,
  frameHeight: number,
): [Point2D, Point2D, Point2D, Point2D, Point2D] {
  const get = (idx: number): Point2D => {
    const pt = landmarks[idx];
    if (!pt) {
      throw new Error(`Missing MediaPipe landmark index ${idx}`);
    }
    return { x: pt.x * frameWidth, y: pt.y * frameHeight };
  };

  let eye0 = midpoint(get(33), get(133));
  let eye1 = midpoint(get(362), get(263));
  const nose = get(1);
  let mouth0 = get(61);
  let mouth1 = get(291);

  if (eye0.x > eye1.x) {
    [eye0, eye1] = [eye1, eye0];
  }
  if (mouth0.x > mouth1.x) {
    [mouth0, mouth1] = [mouth1, mouth0];
  }

  return [eye0, eye1, nose, mouth0, mouth1];
}

/**
 * Closed-form 2D Umeyama similarity transform mapping `src` points -> `dst` points:
 *   x' = scale * (cosTheta * x - sinTheta * y) + tx
 *   y' = scale * (sinTheta * x + cosTheta * y) + ty
 */
export function estimateUmeyama2D(
  src: readonly [Point2D, Point2D, Point2D, Point2D, Point2D],
  dst: readonly [Point2D, Point2D, Point2D, Point2D, Point2D] = CANONICAL_SFACE_5PTS,
): SimilarityTransform2D {
  if (src[0].x >= src[1].x) {
    throw new Error('Umeyama invariant violated: src[0].x (viewer-left eye) must be < src[1].x');
  }
  if (src[3].x >= src[4].x) {
    throw new Error('Umeyama invariant violated: src[3].x (viewer-left mouth) must be < src[4].x');
  }

  const n = src.length;
  let meanSrcX = 0;
  let meanSrcY = 0;
  let meanDstX = 0;
  let meanDstY = 0;

  for (let i = 0; i < n; i++) {
    const s = src[i]!;
    const d = dst[i]!;
    meanSrcX += s.x;
    meanSrcY += s.y;
    meanDstX += d.x;
    meanDstY += d.y;
  }
  meanSrcX /= n;
  meanSrcY /= n;
  meanDstX /= n;
  meanDstY /= n;

  let varSrc = 0;
  let dot = 0;
  let cross = 0;

  for (let i = 0; i < n; i++) {
    const s = src[i]!;
    const d = dst[i]!;
    const sx = s.x - meanSrcX;
    const sy = s.y - meanSrcY;
    const dx = d.x - meanDstX;
    const dy = d.y - meanDstY;
    varSrc += sx * sx + sy * sy;
    dot += sx * dx + sy * dy;
    cross += sx * dy - sy * dx;
  }

  if (varSrc < 1e-9) {
    throw new Error('Degenerate source landmarks: zero variance');
  }

  const norm = Math.hypot(dot, cross) || 1;
  const cosTheta = dot / norm;
  const sinTheta = cross / norm;
  const scale = norm / varSrc;

  const tx = meanDstX - scale * (cosTheta * meanSrcX - sinTheta * meanSrcY);
  const ty = meanDstY - scale * (sinTheta * meanSrcX + cosTheta * meanSrcY);

  return { scale, cosTheta, sinTheta, tx, ty };
}

export function applySimilarityTransform(t: SimilarityTransform2D, p: Point2D): Point2D {
  return {
    x: t.scale * (t.cosTheta * p.x - t.sinTheta * p.y) + t.tx,
    y: t.scale * (t.sinTheta * p.x + t.cosTheta * p.y) + t.ty,
  };
}
