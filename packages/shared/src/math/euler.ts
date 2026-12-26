export interface EulerAnglesDeg {
  yawDeg: number;
  pitchDeg: number;
  rollDeg: number;
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

/**
 * Extracts head pose Euler angles from a MediaPipe column-major 4x4
 * facial transformation matrix in OpenGL right-handed coordinates (+X right,
 * +Y up, -Z forward), using intrinsic R = R_y(yaw) * R_x(pitch) * R_z(roll).
 *
 * Sign convention verified by unit test:
 * - Turning head right (CCW from top? No, +yaw about +Y) follows standard RH rule.
 * - Nodding down yields negative pitchDeg (matching Coding Mode -45 deg threshold).
 */
export function extractEulerFromColumnMajor4x4(m: ArrayLike<number>): EulerAnglesDeg {
  if (m.length < 16) {
    throw new Error(`Expected 16 elements for 4x4 matrix, got ${m.length}`);
  }

  // Normalize columns c in {0, 1, 2} to strip any scale component
  const R: [[number, number, number], [number, number, number], [number, number, number]] = [
    [0, 0, 0],
    [0, 0, 0],
    [0, 0, 0],
  ];

  for (let c = 0; c < 3; c++) {
    const x = m[c * 4] ?? 0;
    const y = m[c * 4 + 1] ?? 0;
    const z = m[c * 4 + 2] ?? 0;
    const len = Math.hypot(x, y, z) || 1;
    R[0][c] = x / len;
    R[1][c] = y / len;
    R[2][c] = z / len;
  }

  const RAD_TO_DEG = 180 / Math.PI;
  // Intrinsic R_y(yaw) * R_x(pitch) * R_z(roll): R[1][2] = -sin(pitch)
  const pitchRad = Math.asin(clamp(-R[1][2], -1, 1));
  const cosPitch = Math.cos(pitchRad);

  let yawRad: number;
  let rollRad: number;

  if (Math.abs(cosPitch) > 1e-6) {
    yawRad = Math.atan2(R[0][2], R[2][2]);
    rollRad = Math.atan2(R[1][0], R[1][1]);
  } else {
    // Gimbal lock fallback
    yawRad = Math.atan2(-R[2][0], R[0][0]);
    rollRad = 0;
  }

  return {
    yawDeg: yawRad * RAD_TO_DEG,
    pitchDeg: pitchRad * RAD_TO_DEG,
    rollDeg: rollRad * RAD_TO_DEG,
  };
}
