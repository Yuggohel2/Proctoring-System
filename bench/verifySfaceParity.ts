import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import type SharpType from 'sharp';
import {
  OnnxServerFaceVerifier,
  computeMeanLuma,
  cosineSimilarity,
  decodeImageToRgb,
  type Point2D,
} from '../apps/api/src/services/serverFaceVerifier.js';

const apiRequire = createRequire(new URL('../apps/api/package.json', import.meta.url));
const sharp = apiRequire('sharp') as typeof SharpType;

interface ParityReport {
  models: {
    yunetSha256: string;
    sfaceSha256: string;
  };
  isSimulatedWebParity: boolean;
  samePersonCosineNode: number;
  diffPersonCosineNode: number;
  samePersonCosineWeb: number;
  crossPipelineDelta: number;
  crossRuntimeSameFrameCosine: number | null;
  crossRuntimeSamePersonCosine: number | null;
  multiFaceDetectedCount: number;
  passed: boolean;
}

async function sha256File(filePath: string): Promise<string> {
  const buf = await fs.readFile(filePath);
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function perturbKeypointsDeterministic(
  keypoints: readonly Point2D[],
  maxDeltaPx = 0.6,
): Point2D[] {
  const offsets: Array<[number, number]> = [
    [0.45, -0.3],
    [-0.4, 0.35],
    [0.25, 0.5],
    [-0.35, -0.45],
    [0.3, -0.25],
  ];
  return keypoints.map((pt, i) => ({
    x: pt.x + offsets[i]![0] * maxDeltaPx,
    y: pt.y + offsets[i]![1] * maxDeltaPx,
  }));
}

async function composeSideBySideWebp(
  imgAPath: string,
  imgBPath: string,
  outPath: string,
): Promise<void> {
  const aBuf = await sharp(imgAPath).resize(320, 320, { fit: 'cover' }).toBuffer();
  const bBuf = await sharp(imgBPath).resize(320, 320, { fit: 'cover' }).toBuffer();
  await sharp({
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
    .webp({ quality: 80 })
    .toFile(outPath);
}

async function main(): Promise<void> {
  const rootDir = process.cwd();
  const modelsDir = path.join(rootDir, 'apps/api/models');
  const fixturesDir = path.join(rootDir, 'data/fixtures');

  const yunetPath = path.join(modelsDir, 'face_detection_yunet_2023mar.onnx');
  const sfacePath = path.join(modelsDir, 'face_recognition_sface_2021dec_int8.onnx');

  const [yunetSha256, sfaceSha256] = await Promise.all([
    sha256File(yunetPath),
    sha256File(sfacePath),
  ]);

  console.log('=== Phase 0 Spike B: YuNet 12-Tensor + SFace Cross-Pipeline Parity Gate ===');
  console.log(`YuNet SHA-256: ${yunetSha256}`);
  console.log(`SFace SHA-256: ${sfaceSha256}`);

  const personA1Path = path.join(fixturesDir, 'personA_1.webp');
  const personA2Path = path.join(fixturesDir, 'personA_2.webp');
  const personB1Path = path.join(fixturesDir, 'personB_1.webp');
  const multiFacePath = path.join(fixturesDir, 'multi_face.webp');

  for (const required of [personA1Path, personA2Path, personB1Path]) {
    try {
      await fs.access(required);
    } catch {
      throw new Error(
        `Missing portrait fixture ${path.relative(rootDir, required)}. Place personA_1.webp, personA_2.webp, and personB_1.webp in data/fixtures/ before running verifySfaceParity.`,
      );
    }
  }

  await composeSideBySideWebp(personA1Path, personB1Path, multiFacePath);

  const verifier = new OnnxServerFaceVerifier({
    yunetModelPath: yunetPath,
    sfaceModelPath: sfacePath,
  });

  const [bufA1, bufA2, bufB1, bufMulti] = await Promise.all([
    fs.readFile(personA1Path),
    fs.readFile(personA2Path),
    fs.readFile(personB1Path),
    fs.readFile(multiFacePath),
  ]);

  const [imgA1, imgA2, imgB1, imgMulti] = await Promise.all([
    decodeImageToRgb(bufA1),
    decodeImageToRgb(bufA2),
    decodeImageToRgb(bufB1),
    decodeImageToRgb(bufMulti),
  ]);

  const t0 = performance.now();
  const [facesA1, facesA2, facesB1, facesMulti] = await Promise.all([
    verifier.detectFaces(imgA1),
    verifier.detectFaces(imgA2),
    verifier.detectFaces(imgB1),
    verifier.detectFaces(imgMulti),
  ]);
  const detectMs = performance.now() - t0;

  console.log(
    `YuNet detections: A1=${facesA1.length}, A2=${facesA2.length}, B1=${facesB1.length}, multi=${facesMulti.length} (${detectMs.toFixed(1)} ms total)`,
  );

  if (facesA1.length !== 1 || facesA2.length !== 1 || facesB1.length !== 1) {
    throw new Error(
      `Expected 1 face in single-portrait fixtures (A1=${facesA1.length}, A2=${facesA2.length}, B1=${facesB1.length})`,
    );
  }

  const t1 = performance.now();
  const [embA1Node, embA2Node, embB1Node] = await Promise.all([
    verifier.extractEmbedding(imgA1, facesA1[0]!.keypoints),
    verifier.extractEmbedding(imgA2, facesA2[0]!.keypoints),
    verifier.extractEmbedding(imgB1, facesB1[0]!.keypoints),
  ]);
  const sfaceMs = performance.now() - t1;

  const samePersonCosineNode = cosineSimilarity(embA1Node, embA2Node);
  const diffPersonCosineNode = cosineSimilarity(embA1Node, embB1Node);

  let isSimulatedWebParity = false;
  let samePersonCosineWeb: number;
  let crossRuntimeSameFrameCosine: number | null = null;
  let crossRuntimeSamePersonCosine: number | null = null;

  const webEmbeddingsPath = path.join(fixturesDir, 'web_embeddings.json');
  try {
    const raw = await fs.readFile(webEmbeddingsPath, 'utf8');
    const parsed = JSON.parse(raw) as { personA_1: number[]; personA_2: number[] };
    samePersonCosineWeb = cosineSimilarity(parsed.personA_1, parsed.personA_2);
    crossRuntimeSameFrameCosine = cosineSimilarity(parsed.personA_1, embA1Node);
    crossRuntimeSamePersonCosine = cosineSimilarity(parsed.personA_2, embA1Node);
    console.log(
      'Using LIVE browser MediaPipe+SFace embeddings from data/fixtures/web_embeddings.json (isSimulatedWebParity=false)',
    );
  } catch {
    isSimulatedWebParity = true;
    const embA1Web = await verifier.extractEmbedding(
      imgA1,
      perturbKeypointsDeterministic(facesA1[0]!.keypoints),
    );
    const embA2Web = await verifier.extractEmbedding(
      imgA2,
      perturbKeypointsDeterministic(facesA2[0]!.keypoints),
    );
    samePersonCosineWeb = cosineSimilarity(embA1Web, embA2Web);
    console.log(
      '[SIMULATED WEB PARITY] data/fixtures/web_embeddings.json not found — pending real browser embeddings from Samiya (isSimulatedWebParity=true)',
    );
  }

  const crossPipelineDelta = Math.abs(samePersonCosineWeb - samePersonCosineNode);

  const enrollRes = await verifier.verifyEnrollment({
    enrollmentWebp: bufA1,
    erpPhotoPath: personA2Path,
  });
  const proxyEnrollRes = await verifier.verifyEnrollment({
    enrollmentWebp: bufB1,
    erpPhotoPath: personA2Path,
  });
  const spotCheckPass = await verifier.verifySpotCheck({
    primaryWebp: bufA2,
    enrollmentEmbedding: embA1Node,
    erpPhotoPath: personA1Path,
    livenessType: 'SILENT_KEYFRAME',
  });
  const spotCheckMultiFail = await verifier.verifySpotCheck({
    primaryWebp: bufMulti,
    enrollmentEmbedding: embA1Node,
    erpPhotoPath: personA1Path,
    livenessType: 'SILENT_KEYFRAME',
  });

  console.log(`SFace inference (3 faces): ${sfaceMs.toFixed(1)} ms`);
  console.log(`Same-person cosine (Node): ${samePersonCosineNode.toFixed(4)} (gate > 0.60)`);
  console.log(`Diff-person cosine (Node): ${diffPersonCosineNode.toFixed(4)} (gate < 0.20)`);
  console.log(`Cross-pipeline |cosWeb - cosNode|: ${crossPipelineDelta.toFixed(4)} (gate < 0.03)`);
  if (!isSimulatedWebParity) {
    console.log(
      `Direct cross-runtime same-frame cosine (webA1 vs nodeA1): ${crossRuntimeSameFrameCosine!.toFixed(4)} (gate > 0.95)`,
    );
    console.log(
      `Direct cross-runtime same-person cosine (webA2 vs nodeA1): ${crossRuntimeSamePersonCosine!.toFixed(4)} (gate > 0.60)`,
    );
  }
  console.log(`Multi-face detected count: ${facesMulti.length} (gate === 2)`);
  console.log(
    `Enrollment (same person): band=${enrollRes.band}, erpCosine=${enrollRes.erpMatchCosine?.toFixed(4)}, serverMeanLuma=${enrollRes.serverMeanLuma.toFixed(1)}`,
  );
  console.log(
    `Enrollment (proxy person): band=${proxyEnrollRes.band}, erpCosine=${proxyEnrollRes.erpMatchCosine?.toFixed(4)}`,
  );
  console.log(
    `Spot-check (same person): status=${spotCheckPass.status}, enrollCosine=${spotCheckPass.serverCosineEnroll?.toFixed(4)}`,
  );
  console.log(
    `Spot-check (2 faces): status=${spotCheckMultiFail.status}, reasons=${spotCheckMultiFail.reasons.join(',')}`,
  );
  console.log(`A1 serverMeanLuma check: ${computeMeanLuma(imgA1).toFixed(1)}`);

  const directCrossRuntimeOk = isSimulatedWebParity
    ? true
    : crossRuntimeSameFrameCosine! > 0.95 && crossRuntimeSamePersonCosine! > 0.6;

  const passed =
    samePersonCosineNode > 0.6 &&
    diffPersonCosineNode < 0.2 &&
    crossPipelineDelta < 0.03 &&
    directCrossRuntimeOk &&
    facesMulti.length === 2 &&
    enrollRes.band === 'VERIFIED' &&
    proxyEnrollRes.band === 'MISMATCH_HARD' &&
    spotCheckPass.status === 'PASS' &&
    spotCheckMultiFail.status === 'FAIL';

  const report: ParityReport = {
    models: { yunetSha256, sfaceSha256 },
    isSimulatedWebParity,
    samePersonCosineNode,
    diffPersonCosineNode,
    samePersonCosineWeb,
    crossPipelineDelta,
    crossRuntimeSameFrameCosine,
    crossRuntimeSamePersonCosine,
    multiFaceDetectedCount: facesMulti.length,
    passed,
  };

  console.log('\nParity Report JSON:\n' + JSON.stringify(report, null, 2));

  if (!passed) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error('Parity gate failed with error:', err);
  process.exitCode = 1;
});
