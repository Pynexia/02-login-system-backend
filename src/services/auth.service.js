import { randomUUID } from 'node:crypto';
import { env } from '../config/env.js';
import { sequelize, User, RefreshToken } from '../models/index.js';
import { hashPassword, verifyPassword } from '../utils/hash.util.js';
import { signAccessToken } from '../utils/jwt.util.js';
import { createOpaqueToken, safeEqualHex, sha256Hex } from '../utils/token.util.js';
import { ApiError } from '../utils/ApiError.js';

const DUMMY_PASSWORD = 'Not-A-Real-Password-9!';
let dummyHashPromise;

function getDummyHash() {
  if (!dummyHashPromise) dummyHashPromise = hashPassword(DUMMY_PASSWORD);
  return dummyHashPromise;
}

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function sessionExpiryDate() {
  return new Date(Date.now() + env.REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000);
}

async function issueSession(user, { familyId = randomUUID(), transaction } = {}) {
  const refreshToken = createOpaqueToken(64);
  const csrfToken = createOpaqueToken(32);

  await RefreshToken.create(
    {
      userId: user.id,
      tokenHash: sha256Hex(refreshToken),
      csrfTokenHash: sha256Hex(csrfToken),
      familyId,
      expiresAt: sessionExpiryDate(),
    },
    { transaction },
  );

  return {
    user,
    accessToken: signAccessToken(user),
    refreshToken,
    csrfToken,
    expiresIn: env.ACCESS_TOKEN_TTL_SECONDS,
  };
}

export async function register({ name, email, password }) {
  const normalizedEmail = normalizeEmail(email);
  const existing = await User.findOne({ where: { email: normalizedEmail } });

  if (existing) {
    throw new ApiError(409, 'An account with this email already exists');
  }

  const passwordHash = await hashPassword(password);

  let user;
  try {
    user = await User.create({
      name,
      email: normalizedEmail,
      passwordHash,
      role: 'user',
    });
  } catch (error) {
    if (error?.name === 'SequelizeUniqueConstraintError') {
      throw new ApiError(409, 'An account with this email already exists');
    }
    throw error;
  }

  return issueSession(user);
}

export async function login({ email, password }) {
  const normalizedEmail = normalizeEmail(email);
  const user = await User.unscoped().findOne({ where: { email: normalizedEmail } });

  if (!user) {
    await verifyPassword(password, await getDummyHash());
    throw new ApiError(401, 'Invalid email or password');
  }

  if (!user.isActive) {
    await verifyPassword(password, user.passwordHash);
    throw new ApiError(401, 'Invalid email or password');
  }

  const now = new Date();
  if (user.lockedUntil && user.lockedUntil.getTime() > now.getTime()) {
    throw new ApiError(429, 'Too many failed login attempts. Try again later');
  }

  const passwordMatches = await verifyPassword(password, user.passwordHash);

  if (!passwordMatches) {
    user.failedLoginAttempts += 1;
    if (user.failedLoginAttempts >= env.MAX_LOGIN_ATTEMPTS) {
      user.failedLoginAttempts = 0;
      user.lockedUntil = new Date(Date.now() + env.LOCK_MINUTES * 60 * 1000);
    }
    await user.save();
    throw new ApiError(401, 'Invalid email or password');
  }

  user.failedLoginAttempts = 0;
  user.lockedUntil = null;
  user.lastLoginAt = now;
  await user.save();

  return issueSession(user);
}

export async function refreshSession(rawRefreshToken, csrfToken) {
  if (!rawRefreshToken || !csrfToken) {
    throw new ApiError(401, 'Invalid or expired session');
  }

  const tokenHash = sha256Hex(rawRefreshToken);
  const providedCsrfHash = sha256Hex(csrfToken);

  const result = await sequelize.transaction(async (transaction) => {
    const stored = await RefreshToken.findOne({
      where: { tokenHash },
      transaction,
      lock: transaction.LOCK.UPDATE,
    });

    if (!stored) return { status: 'invalid' };

    if (!safeEqualHex(providedCsrfHash, stored.csrfTokenHash)) {
      return { status: 'csrf' };
    }

    if (stored.revokedAt) {
      await RefreshToken.update(
        { revokedAt: new Date() },
        { where: { familyId: stored.familyId, revokedAt: null }, transaction },
      );
      return { status: 'reuse' };
    }

    if (stored.expiresAt.getTime() <= Date.now()) {
      return { status: 'expired' };
    }

    const user = await User.findByPk(stored.userId, { transaction });

    if (!user || !user.isActive) {
      stored.revokedAt = new Date();
      await stored.save({ transaction });
      return { status: 'inactive' };
    }

    stored.revokedAt = new Date();
    await stored.save({ transaction });

    const session = await issueSession(user, { familyId: stored.familyId, transaction });
    return { status: 'ok', session };
  });

  if (result.status === 'ok') return result.session;

  if (result.status === 'csrf') {
    throw new ApiError(403, 'Invalid CSRF token');
  }

  if (result.status === 'reuse') {
    console.warn('[security] Refresh token reuse detected; session family revoked');
  }

  throw new ApiError(401, 'Invalid or expired session');
}

export async function logout(rawRefreshToken, csrfToken) {
  if (!rawRefreshToken) return;

  const stored = await RefreshToken.findOne({ where: { tokenHash: sha256Hex(rawRefreshToken) } });
  if (!stored) return;

  if (!safeEqualHex(sha256Hex(csrfToken), stored.csrfTokenHash)) {
    throw new ApiError(403, 'Invalid CSRF token');
  }

  if (!stored.revokedAt) {
    stored.revokedAt = new Date();
    await stored.save();
  }
}

export async function logoutAll(userId) {
  await sequelize.transaction(async (transaction) => {
    await User.increment('tokenVersion', {
      by: 1,
      where: { id: userId },
      transaction,
    });

    await RefreshToken.update(
      { revokedAt: new Date() },
      { where: { userId, revokedAt: null }, transaction },
    );
  });
}
