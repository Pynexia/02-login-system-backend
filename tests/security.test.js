import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import jwt from 'jsonwebtoken';

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'login-security-test-'));
const privateKeyPath = path.join(tempDir, 'private.pem');
const publicKeyPath = path.join(tempDir, 'public.pem');

const { privateKey, publicKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicExponent: 0x10001,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});

fs.writeFileSync(privateKeyPath, privateKey, { mode: 0o600 });
fs.writeFileSync(publicKeyPath, publicKey, { mode: 0o644 });

process.env.NODE_ENV = 'test';
process.env.PORT = '3000';
process.env.DB_HOST = 'localhost';
process.env.DB_PORT = '5432';
process.env.DB_NAME = 'login_test';
process.env.DB_USER = 'login_test';
process.env.DB_PASSWORD = 'test_password_123456';
process.env.DB_SSL = 'false';
process.env.BCRYPT_ROUNDS = '10';
process.env.JWT_PRIVATE_KEY_PATH = privateKeyPath;
process.env.JWT_PUBLIC_KEY_PATH = publicKeyPath;
process.env.JWT_KEY_ID = 'test-rs256-key';
process.env.JWT_ISSUER = 'test-issuer';
process.env.JWT_AUDIENCE = 'test-audience';
process.env.ACCESS_TOKEN_TTL_SECONDS = '900';
process.env.REFRESH_TOKEN_TTL_DAYS = '7';
process.env.COOKIE_SECURE = 'false';
process.env.CORS_ORIGINS = 'http://localhost:3000';

const { hashPassword, verifyPassword } = await import('../src/utils/hash.util.js');
const { signAccessToken, verifyAccessToken } = await import('../src/utils/jwt.util.js');

const fakeUser = {
  id: '8f9d1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b',
  tokenVersion: 3,
};

function base64url(value) {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

test('passwords are hashed with bcrypt and verified correctly', async () => {
  const plain = 'StrongPass!12345';
  const hash = await hashPassword(plain);

  assert.notEqual(hash, plain);
  assert.match(hash, /^\$2[aby]\$\d{2}\$/);
  assert.equal(await verifyPassword(plain, hash), true);
  assert.equal(await verifyPassword('WrongPass!12345', hash), false);
});

test('access token is a JWS with RS256 header and expected claims', () => {
  const token = signAccessToken(fakeUser);
  const decoded = jwt.decode(token, { complete: true });

  assert.equal(decoded.header.alg, 'RS256');
  assert.equal(decoded.header.typ, 'JWT');
  assert.equal(decoded.header.kid, 'test-rs256-key');
  assert.equal(decoded.payload.sub, fakeUser.id);
  assert.equal(decoded.payload.type, 'access');
  assert.equal(decoded.payload.ver, 3);
  assert.equal(decoded.payload.iss, 'test-issuer');
  assert.equal(decoded.payload.aud, 'test-audience');

  const verified = verifyAccessToken(token);
  assert.equal(verified.sub, fakeUser.id);
});

test('unsigned alg=none tokens are rejected', () => {
  const now = Math.floor(Date.now() / 1000);
  const token = `${base64url({ alg: 'none', typ: 'JWT', kid: 'test-rs256-key' })}.${base64url({
    sub: fakeUser.id,
    type: 'access',
    ver: 3,
    iss: 'test-issuer',
    aud: 'test-audience',
    jti: 'unsigned-token',
    iat: now,
    exp: now + 900,
  })}.`;

  assert.throws(() => verifyAccessToken(token));
});

test('HS256 algorithm-confusion tokens signed with the public key are rejected', () => {
  const token = jwt.sign({ type: 'access', ver: 3 }, publicKey, {
    algorithm: 'HS256',
    keyid: 'test-rs256-key',
    issuer: 'test-issuer',
    audience: 'test-audience',
    subject: fakeUser.id,
    expiresIn: 900,
    jwtid: 'confused-token',
  });

  assert.throws(() => verifyAccessToken(token));
});

test('tokens with a wrong audience, wrong key id, expiry or tampered signature are rejected', () => {
  const wrongAudience = jwt.sign({ type: 'access', ver: 3 }, privateKey, {
    algorithm: 'RS256',
    keyid: 'test-rs256-key',
    issuer: 'test-issuer',
    audience: 'another-client',
    subject: fakeUser.id,
    expiresIn: 900,
    jwtid: 'wrong-aud',
  });
  assert.throws(() => verifyAccessToken(wrongAudience));

  const noKeyId = jwt.sign({ type: 'access', ver: 3 }, privateKey, {
    algorithm: 'RS256',
    issuer: 'test-issuer',
    audience: 'test-audience',
    subject: fakeUser.id,
    expiresIn: 900,
    jwtid: 'no-kid',
  });
  assert.throws(() => verifyAccessToken(noKeyId));

  const expired = jwt.sign({ type: 'access', ver: 3 }, privateKey, {
    algorithm: 'RS256',
    keyid: 'test-rs256-key',
    issuer: 'test-issuer',
    audience: 'test-audience',
    subject: fakeUser.id,
    expiresIn: -10,
    jwtid: 'expired-token',
  });
  assert.throws(() => verifyAccessToken(expired));

  const valid = signAccessToken(fakeUser);
  const parts = valid.split('.');
  const tamperedSignature = parts[2].split('').reverse().join('');
  assert.throws(() => verifyAccessToken(`${parts[0]}.${parts[1]}.${tamperedSignature}`));

  const wrongType = jwt.sign({ type: 'refresh', ver: 3 }, privateKey, {
    algorithm: 'RS256',
    keyid: 'test-rs256-key',
    issuer: 'test-issuer',
    audience: 'test-audience',
    subject: fakeUser.id,
    expiresIn: 900,
    jwtid: 'wrong-type',
  });
  assert.throws(() => verifyAccessToken(wrongType));
});

test('tokens with wrong issuer, missing expiry, wrong algorithm or foreign key are rejected', () => {
  const wrongIssuer = jwt.sign({ type: 'access', ver: 3 }, privateKey, {
    algorithm: 'RS256',
    keyid: 'test-rs256-key',
    issuer: 'another-issuer',
    audience: 'test-audience',
    subject: fakeUser.id,
    expiresIn: 900,
    jwtid: 'wrong-iss',
  });
  assert.throws(() => verifyAccessToken(wrongIssuer));

  const noExpiry = jwt.sign({ type: 'access', ver: 3 }, privateKey, {
    algorithm: 'RS256',
    keyid: 'test-rs256-key',
    issuer: 'test-issuer',
    audience: 'test-audience',
    subject: fakeUser.id,
    jwtid: 'no-exp',
  });
  assert.throws(() => verifyAccessToken(noExpiry));

  const rs512 = jwt.sign({ type: 'access', ver: 3 }, privateKey, {
    algorithm: 'RS512',
    keyid: 'test-rs256-key',
    issuer: 'test-issuer',
    audience: 'test-audience',
    subject: fakeUser.id,
    expiresIn: 900,
    jwtid: 'rs512-token',
  });
  assert.throws(() => verifyAccessToken(rs512));

  const foreign = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicExponent: 0x10001,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const foreignToken = jwt.sign({ type: 'access', ver: 3 }, foreign.privateKey, {
    algorithm: 'RS256',
    keyid: 'test-rs256-key',
    issuer: 'test-issuer',
    audience: 'test-audience',
    subject: fakeUser.id,
    expiresIn: 900,
    jwtid: 'foreign-key-token',
  });
  assert.throws(() => verifyAccessToken(foreignToken));
});

test('tokens with injected header parameters are rejected', () => {
  const injected = jwt.sign({ type: 'access', ver: 3 }, privateKey, {
    algorithm: 'RS256',
    keyid: 'test-rs256-key',
    issuer: 'test-issuer',
    audience: 'test-audience',
    subject: fakeUser.id,
    expiresIn: 900,
    jwtid: 'jku-injection',
    header: { jku: 'https://attacker.example/jwks.json', x5u: 'https://attacker.example/cert.pem' },
  });
  assert.throws(() => verifyAccessToken(injected));
});

test('malformed, empty, oversized and non-string bearer values are rejected', () => {
  for (const value of ['', 'abc', 'a.b.c', null, undefined, 123, 'x'.repeat(5000), `${'a'.repeat(4096)}.b.c`]) {
    assert.throws(() => verifyAccessToken(value));
  }
});
