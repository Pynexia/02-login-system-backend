import bcrypt from 'bcrypt';
import { env } from '../config/env.js';

export async function hashPassword(plainPassword) {
  return bcrypt.hash(plainPassword, env.BCRYPT_ROUNDS);
}

export async function verifyPassword(plainPassword, passwordHash) {
  if (typeof passwordHash !== 'string') return false;
  return bcrypt.compare(plainPassword, passwordHash);
}
