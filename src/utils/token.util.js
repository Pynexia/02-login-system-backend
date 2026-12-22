import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';

export const REFRESH_COOKIE_NAME = 'refresh_token';

export function createOpaqueToken(bytes = 64) {
  return randomBytes(bytes).toString('base64url');
}

export function sha256Hex(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function safeEqualHex(leftHex, rightHex) {
  if (typeof leftHex !== 'string' || typeof rightHex !== 'string') return false;

  const left = Buffer.from(leftHex, 'hex');
  const right = Buffer.from(rightHex, 'hex');

  if (left.length === 0 || left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}
