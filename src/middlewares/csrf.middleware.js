import { ApiError } from '../utils/ApiError.js';

export function requireCsrfHeader(req, res, next) {
  const token = req.get('X-CSRF-Token');

  if (typeof token !== 'string' || token.length < 32 || token.length > 256) {
    return next(new ApiError(403, 'Invalid or missing CSRF token'));
  }

  req.csrfToken = token;
  return next();
}
