import { SCORING_CONFIG_V1 } from '../config/scoringConfig.js';

/**
 * Deterministic recursive sorted-key JSON serializer used for per-attempt
 * SHA-256 hash-chained audit_actions so verification never flakes on key order.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const entries = keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${entries.join(',')}}`;
}

/**
 * Validates raw WebP magic bytes ("RIFF" at 0..3, "WEBP" at 8..11) and size cap.
 */
export function isValidWebpBuffer(
  bytes: Uint8Array,
  maxBytes: number = SCORING_CONFIG_V1.maxWebpBytes,
): boolean {
  if (bytes.byteLength < 12 || bytes.byteLength > maxBytes) {
    return false;
  }
  const riff =
    bytes[0] === 0x52 && // R
    bytes[1] === 0x49 && // I
    bytes[2] === 0x46 && // F
    bytes[3] === 0x46; // F
  const webp =
    bytes[8] === 0x57 && // W
    bytes[9] === 0x45 && // E
    bytes[10] === 0x42 && // B
    bytes[11] === 0x50; // P
  return riff && webp;
}

/**
 * Decodes a base64 WebP string and verifies magic bytes and max decoded size.
 * Works identically in Node.js and browsers (no Node Buffer requirement in shared).
 */
export function decodeAndValidateWebpBase64(
  base64: string,
  maxBytes: number = SCORING_CONFIG_V1.maxWebpBytes,
): { ok: true; bytes: Uint8Array } | { ok: false; reason: string } {
  const cleaned = base64.replace(/^data:image\/webp;base64,/, '').trim();
  if (cleaned.length === 0) {
    return { ok: false, reason: 'Empty base64 payload' };
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned) || cleaned.length % 4 !== 0) {
    return { ok: false, reason: 'Malformed base64 payload' };
  }

  let bytes: Uint8Array;
  try {
    const binary = atob(cleaned);
    if (binary.length > maxBytes) {
      return { ok: false, reason: `Decoded WebP exceeds maxBytes (${binary.length} > ${maxBytes})` };
    }
    bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
  } catch {
    return { ok: false, reason: 'Failed to decode base64 payload' };
  }

  if (!isValidWebpBuffer(bytes, maxBytes)) {
    return { ok: false, reason: 'Invalid RIFF....WEBP magic bytes or byte length' };
  }
  return { ok: true, bytes };
}
