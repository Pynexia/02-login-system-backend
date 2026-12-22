import fs from 'node:fs';
import path from 'node:path';
import { createPrivateKey, createPublicKey, randomUUID } from 'node:crypto';
import jwt from 'jsonwebtoken';
import { env } from '../config/env.js';

let cachedKeys;

function loadKeyPair() {
  if (cachedKeys) return cachedKeys;

  const privateKeyPath = path.resolve(env.JWT_PRIVATE_KEY_PATH);
  const publicKeyPath = path.resolve(env.JWT_PUBLIC_KEY_PATH);

  if (!fs.existsSync(privateKeyPath) || !fs.existsSync(publicKeyPath)) {
    throw new Error('JWT RSA key pair is missing. Run "npm run keys" before starting the API.');
  }

  const privatePem = fs.readFileSync(privateKeyPath, 'utf8');
  const publicPem = fs.readFileSync(publicKeyPath, 'utf8');

  const privateKey = createPrivateKey(privatePem);
  const publicKey = createPublicKey(publicPem);

  if (privateKey.asymmetricKeyType !== 'rsa' || publicKey.asymmetricKeyType !== 'rsa') {
    throw new Error('JWT keys must be RSA keys');
  }

  const modulusLength = privateKey.asymmetricKeyDetails?.modulusLength ?? 0;
  if (modulusLength < 2048) {
    throw new Error('JWT RSA key must be at least 2048 bits');
  }

  const derivedPublicPem = createPublicKey(privateKey).export({ type: 'spki', format: 'pem' });
  const normalizedPublicPem = publicKey.export({ type: 'spki', format: 'pem' });
  if (derivedPublicPem !== normalizedPublicPem) {
    throw new Error('JWT public key does not match the private key');
  }

  cachedKeys = Object.freeze({ privatePem, publicPem });
  return cachedKeys;
}

export function assertJwtKeysReady() {
  loadKeyPair();
}

export function signAccessToken(user) {
  const { privatePem } = loadKeyPair();

  return jwt.sign(
    {
      type: 'access',
      ver: user.tokenVersion,
    },
    privatePem,
    {
      algorithm: 'RS256',
      keyid: env.JWT_KEY_ID,
      issuer: env.JWT_ISSUER,
      audience: env.JWT_AUDIENCE,
      subject: String(user.id),
      expiresIn: env.ACCESS_TOKEN_TTL_SECONDS,
      jwtid: randomUUID(),
    },
  );
}

const ALLOWED_HEADER_KEYS = new Set(['alg', 'typ', 'kid']);

export function verifyAccessToken(token) {
  if (typeof token !== 'string' || token.length < 20 || token.length > 4096) {
    throw new Error('Invalid token');
  }

  const decoded = jwt.decode(token, { complete: true });
  const header = decoded?.header;
  const payload = decoded?.payload;

  if (!header || !payload || typeof header !== 'object' || typeof payload !== 'object') {
    throw new Error('Invalid token');
  }

  if (
    header.alg !== 'RS256' ||
    header.typ !== 'JWT' ||
    header.kid !== env.JWT_KEY_ID ||
    Object.keys(header).some((key) => !ALLOWED_HEADER_KEYS.has(key))
  ) {
    throw new Error('Invalid token header');
  }

  const { publicPem } = loadKeyPair();
  const verified = jwt.verify(token, publicPem, {
    algorithms: ['RS256'],
    issuer: env.JWT_ISSUER,
    audience: env.JWT_AUDIENCE,
    clockTolerance: 5,
  });

  if (
    typeof verified !== 'object' ||
    verified.type !== 'access' ||
    typeof verified.sub !== 'string' ||
    !Number.isInteger(verified.ver) ||
    typeof verified.jti !== 'string' ||
    verified.iss !== env.JWT_ISSUER ||
    verified.aud !== env.JWT_AUDIENCE ||
    !Number.isInteger(verified.iat) ||
    !Number.isInteger(verified.exp) ||
    verified.exp <= verified.iat
  ) {
    throw new Error('Invalid token payload');
  }

  return verified;
}
