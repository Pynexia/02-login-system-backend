import { ApiError } from '../utils/ApiError.js';

export function requireJson(req, res, next) {
  const hasBody = Number(req.headers['content-length'] ?? 0) > 0 || req.headers['transfer-encoding'] !== undefined;
  if (hasBody && !req.is('application/json')) {
    return next(new ApiError(415, 'Content-Type must be application/json'));
  }
  return next();
}
